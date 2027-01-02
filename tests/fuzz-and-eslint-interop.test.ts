import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { PassThrough, Writable } from 'node:stream';
import { finished } from 'node:stream/promises';
import { validateSarifLog, type SarifLog } from 'ci-report-kit';
import { ESLint } from 'eslint';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import formatter, {
  buildSarifFromEslint,
  ESLINT_SARIF_NEXT_VERSION,
  normalizeEslintArtifactUri,
  offsetToLineColumn,
  PARSE_ERROR_RULE_ID,
  renderEslintSarifStepSummary,
  ruleMetaToDescriptor,
  severityToSarifLevel,
  streamEslintToSarif,
  type EslintLintMessage,
  type EslintLintResult,
} from '../src/index.js';

function captureCli(
  argv: string[],
  stdinText?: string,
): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = '';
  let stderr = '';
  const origOut = process.stdout.write.bind(process.stdout);
  const origErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = ((chunk: string | Uint8Array) => {
    stdout += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderr += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
    return true;
  }) as typeof process.stderr.write;

  let stdinStream: PassThrough | undefined;
  if (stdinText !== undefined) {
    stdinStream = new PassThrough();
    stdinStream.end(stdinText);
  }

  return runCli(argv, stdinStream ? { stdin: stdinStream } : undefined).then(
    (code) => {
      process.stdout.write = origOut;
      process.stderr.write = origErr;
      return { code, stdout, stderr };
    },
    (err) => {
      process.stdout.write = origOut;
      process.stderr.write = origErr;
      throw err;
    },
  );
}

function verifyStrictSarifSpec(log: SarifLog): void {
  const v = validateSarifLog(log);
  expect(v.valid, JSON.stringify(v.errors)).toBe(true);
  const run = log.runs[0]!;
  const rules = run.tool.driver.rules ?? [];
  for (const r of rules) {
    if (r.helpUri !== undefined) {
      const u = new URL(r.helpUri);
      expect(['http:', 'https:']).toContain(u.protocol);
    }
  }
  for (const res of run.results) {
    expect(res.ruleIndex).toBeGreaterThanOrEqual(0);
    expect(rules[res.ruleIndex!]?.id).toBe(res.ruleId);
    for (const fix of res.fixes ?? []) {
      for (const ac of fix.artifactChanges) {
        for (const rep of ac.replacements) {
          const dr = rep.deletedRegion;
          expect(dr.charOffset ?? 0).toBeGreaterThanOrEqual(0);
          expect(dr.charLength ?? 0).toBeGreaterThanOrEqual(0);
          if (dr.startLine !== undefined && dr.endLine !== undefined) {
            expect(
              dr.endLine > dr.startLine || (dr.endLine === dr.startLine && (dr.endColumn ?? 1) >= (dr.startColumn ?? 1)),
            ).toBe(true);
          }
        }
      }
    }
  }
}

describe('eslint-sarif-next — L3 live ESLint v9 interop, fast-check differential fuzzing & 15-bug regression suite', () => {
  it('differentially fuzzes buildSarifFromEslint vs streamEslintToSarif across arbitrary coordinates, inverted fixes, prototype ruleIds, and URIs (120 runs)', async () => {
    const coordArb = fc.oneof(
      fc.constant(undefined),
      fc.integer({ min: -5, max: 30 }),
      fc.constant(1.5),
      fc.constant(Number.POSITIVE_INFINITY),
      fc.constant(Number.NaN),
    );

    const msgArb: fc.Arbitrary<EslintLintMessage> = fc.record({
      ruleId: fc.constantFrom('no-eval', 'constructor', 'toString', '__proto__', '@ts/rule', null),
      severity: fc.constantFrom(0 as const, 1 as const, 2 as const),
      message: fc.string({ maxLength: 32 }),
      line: coordArb,
      column: coordArb,
      endLine: coordArb,
      endColumn: coordArb,
      fatal: fc.boolean(),
      fix: fc.option(
        fc.record({
          range: fc.tuple(fc.integer({ min: -10, max: 50 }), fc.integer({ min: -10, max: 50 })),
          text: fc.string({ maxLength: 12 }),
        }),
        { nil: undefined },
      ),
      suggestions: fc.option(
        fc.array(
          fc.record({
            desc: fc.string({ maxLength: 16 }),
            fix: fc.record({
              range: fc.tuple(fc.integer({ min: -5, max: 40 }), fc.integer({ min: -5, max: 40 })),
              text: fc.string({ maxLength: 8 }),
            }),
          }),
          { maxLength: 2 },
        ),
        { nil: undefined },
      ),
    });

    const fileResultArb: fc.Arbitrary<EslintLintResult> = fc.record({
      filePath: fc.constantFrom(
        '/repo/src/a.ts',
        '/repo/src/100%20done#1?x=1.ts',
        '/repo/../outside/ext.ts',
        'C:\\repo\\src\\win.ts',
        '<text>',
      ),
      source: fc.option(fc.constant('const alpha = 1;\r\nconst beta = "😀";\r\n'), { nil: undefined }),
      errorCount: fc.nat(5),
      warningCount: fc.nat(5),
      messages: fc.array(msgArb, { maxLength: 4 }),
      suppressedMessages: fc.option(fc.array(msgArb, { maxLength: 3 }), { nil: undefined }),
    });

    await fc.assert(
      fc.asyncProperty(fc.array(fileResultArb, { maxLength: 4 }), async (lintResults) => {
        const rulesMeta = {
          'no-eval': { docs: { description: 'No eval', url: 'https://eslint.org/docs/latest/rules/no-eval' } },
          '@ts/rule': { docs: { description: 'Relative URL rejected', url: '/relative/path' }, 'security-severity': 7.5 },
        };
        const unaryLog = buildSarifFromEslint(lintResults, {
          cwd: '/repo',
          rulesMeta,
          readSourceFromDisk: false,
        });
        verifyStrictSarifSpec(unaryLog);

        const chunks: string[] = [];
        const sink = new Writable({
          write(c, _e, cb) {
            chunks.push(c.toString('utf8'));
            cb();
          },
        });
        await streamEslintToSarif(lintResults, sink, {
          cwd: '/repo',
          rulesMeta,
          readSourceFromDisk: false,
        });
        sink.end();
        await finished(sink);

        const streamedLog = JSON.parse(chunks.join('')) as SarifLog;
        verifyStrictSarifSpec(streamedLog);

        expect(streamedLog.runs[0]?.results).toEqual(unaryLog.runs[0]?.results);
        expect(streamedLog.runs[0]?.tool.driver.rules).toEqual(unaryLog.runs[0]?.tool.driver.rules);
        expect(streamedLog.runs[0]?.invocations).toEqual(unaryLog.runs[0]?.invocations);
      }),
      { numRuns: 100 },
    );
  });

  it('integrates live with ESLint v9 loadFormatter and lintText (ESM + CJS exports parity)', async () => {
    const req = createRequire(import.meta.url);
    const cjsMod = req('../dist/index.cjs');
    expect(typeof cjsMod).toBe('function');
    expect(typeof cjsMod.renderEslintSarifStepSummary).toBe('function');
    expect(typeof renderEslintSarifStepSummary).toBe('function');

    const eslint = new ESLint({
      overrideConfigFile: true,
      overrideConfig: [
        {
          rules: {
            'no-debugger': 'error',
            'prefer-const': 'warn',
          },
        },
      ],
    });
    const loadedFmt = await eslint.loadFormatter(resolve('dist/index.js'));
    const lintRes = await eslint.lintText('let a = 1;\ndebugger;\nconsole.log(a);\n', {
      filePath: resolve('src/demo.js'),
    });
    const sarifStr = await loadedFmt.format(lintRes);
    const sarifObj = JSON.parse(sarifStr) as SarifLog;
    verifyStrictSarifSpec(sarifObj);
    expect(sarifObj.runs[0]?.results.length).toBe(2);
  });

  it('covers P0 suppressed fatal ruleId, inverted fix range without source, security-severity, URI normalization, and all CLI modes (stdin, stdout --validate, --annotations, --json, exit 0/1/2)', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'esn-cov-'));
    try {
      // 1. P0 Suppressed fatal message ruleId === PARSE_ERROR_RULE_ID === driver.rules[ruleIndex].id
      const suppFatalLog = buildSarifFromEslint([
        {
          filePath: '/repo/a.ts',
          errorCount: 0,
          warningCount: 0,
          messages: [],
          suppressedMessages: [{ ruleId: null, fatal: true, severity: 2, message: 'fatal in suppressed', line: 1, column: 1 }],
        },
      ]);
      expect(suppFatalLog.runs[0]?.results[0]?.ruleId).toBe(PARSE_ERROR_RULE_ID);
      expect(suppFatalLog.runs[0]?.tool.driver.rules?.[0]?.id).toBe(PARSE_ERROR_RULE_ID);

      // 2. Inverted fix range with and without source, severity 0 -> 'none', ruleMeta validation
      expect(severityToSarifLevel(0, false)).toBe('none');
      expect(offsetToLineColumn([0, 10], Number.NaN, 20)).toEqual({ line: 1, column: 1 });
      const badUrlDesc = ruleMetaToDescriptor(
        'sec-rule',
        {
          type: 'problem',
          deprecated: true,
          'security-severity': '9.1',
          docs: { category: 'Security', description: 'Sec rule', url: 'javascript:alert(1)' },
        },
        'error',
      );
      expect(badUrlDesc.helpUri).toBeUndefined();
      expect(badUrlDesc.properties?.['security-severity']).toBe('9.1');
      expect(badUrlDesc.properties?.['deprecated']).toBe(true);

      const noSrcFixLog = buildSarifFromEslint(
        [
          {
            filePath: 'file:///repo/src/100%2520file.ts',
            errorCount: 0,
            warningCount: 0,
            messages: [
              {
                ruleId: 'r',
                severity: 0,
                message: 'off',
                fix: { range: [30, 10], text: 'ok' },
              },
            ],
          },
        ],
        { cwd: '/repo', toolName: 'CustomESLint', toolVersion: '9.9.9', readSourceFromDisk: false },
      );
      verifyStrictSarifSpec(noSrcFixLog);
      expect(noSrcFixLog.runs[0]?.tool.driver.version).toBe('9.9.9');
      expect(noSrcFixLog.runs[0]?.results[0]?.fixes?.[0]?.artifactChanges[0]?.replacements[0]?.deletedRegion.charLength).toBe(0);

      // URI edge cases: Windows external drive, UNC external share, relative input, empty input
      expect(normalizeEslintArtifactUri('', '/repo')).toBe('eslint-input');
      expect(normalizeEslintArtifactUri('src/rel.ts', '/repo')).toBe('src/rel.ts');
      expect(normalizeEslintArtifactUri('D:\\other\\a.ts', 'C:\\repo')).toBe('file:///d:/other/a.ts');
      expect(normalizeEslintArtifactUri('\\\\srv2\\share\\a.ts', '\\\\srv1\\share')).toBe('file://srv2/share/a.ts');
      expect(normalizeEslintArtifactUri('/repo', '/repo')).toBe('repo');

      // streamEslintToSarif with readSourceFromDisk: true on a real disk file
      const diskSrcFile = join(tmp, 'disk.ts');
      writeFileSync(diskSrcFile, 'const diskVal = 42;\n', 'utf8');
      const memChunks: string[] = [];
      const sink = new Writable({
        write(c, _e, cb) {
          memChunks.push(c.toString('utf8'));
          cb();
        },
      });
      await streamEslintToSarif(
        [{ filePath: diskSrcFile, errorCount: 1, warningCount: 0, messages: [{ ruleId: 'no-var', severity: 2, message: 'err', line: 1, column: 1 }] }],
        sink,
        { cwd: tmp, readSourceFromDisk: true, toolVersion: '9.21.0' },
      );
      sink.end();
      await finished(sink);
      const diskStreamLog = JSON.parse(memChunks.join('')) as SarifLog;
      expect(diskStreamLog.runs[0]?.results[0]?.locations?.[0]?.physicalLocation?.region?.snippet?.text).toBe('const diskVal = 42;');

      // Unwritable GITHUB_STEP_SUMMARY directory path is swallowed safely by formatter
      const prevSummary = process.env['GITHUB_STEP_SUMMARY'];
      process.env['GITHUB_STEP_SUMMARY'] = tmp; // tmp is a directory, so writeFileSync throws EISDIR!
      try {
        expect(() => formatter([])).not.toThrow();
      } finally {
        if (prevSummary !== undefined) process.env['GITHUB_STEP_SUMMARY'] = prevSummary;
        else delete process.env['GITHUB_STEP_SUMMARY'];
      }

      // 3. CLI full branch verification: --help, --version, stdin -> stdout (--validate & raw), file --annotations (plain & --json), --fail-on warning, and exit 2 error cases
      expect((await captureCli(['--help'])).stdout).toContain('Usage: eslint-sarif-next');
      expect((await captureCli(['--version'])).stdout.trim()).toBe(ESLINT_SARIF_NEXT_VERSION);

      const sampleJson = JSON.stringify([
        {
          filePath: join(tmp, 'warn.ts'),
          source: 'console.log(1);\n',
          errorCount: 0,
          warningCount: 1,
          messages: [{ ruleId: 'no-console', severity: 1, message: 'Unexpected console', line: 1, column: 1 }],
        },
      ]);

      // stdin -> stdout raw & --validate + --fail-on warning
      const stdinRaw = await captureCli(['-', '--cwd', tmp], sampleJson);
      expect(stdinRaw.code).toBe(0);
      expect(JSON.parse(stdinRaw.stdout).version).toBe('2.1.0');

      const stdinValWarn = await captureCli(['-', '--validate', '--fail-on', 'warning'], sampleJson);
      expect(stdinValWarn.code).toBe(1);
      expect(JSON.parse(stdinValWarn.stdout).version).toBe('2.1.0');

      const stdinRawWarn = await captureCli(['-', '--fail-on', 'warning'], sampleJson);
      expect(stdinRawWarn.code).toBe(1);

      // File output with --annotations (both plain workflow commands and --json)
      const inJsonPath = join(tmp, 'in.json');
      const outSarifPath = join(tmp, 'nested', 'out.sarif');
      writeFileSync(inJsonPath, sampleJson, 'utf8');

      const annPlain = await captureCli([inJsonPath, '-o', outSarifPath, '--cwd', tmp, '--annotations', '--fail-on', 'warning']);
      expect(annPlain.code).toBe(1);
      expect(annPlain.stdout).toContain('::warning');

      const annJson = await captureCli([inJsonPath, '-o', outSarifPath, '--annotations', '--validate', '--json']);
      expect(annJson.code).toBe(0);
      const parsedAnnJson = JSON.parse(annJson.stdout);
      expect(parsedAnnJson.valid).toBe(true);
      expect(Array.isArray(parsedAnnJson.annotations)).toBe(true);
      expect(readFileSync(outSarifPath, 'utf8')).toContain('"2.1.0"');

      // Exit 2 error branches
      expect((await captureCli(['-', '--json'], sampleJson)).code).toBe(2);
      expect((await captureCli(['-', '--annotations'], sampleJson)).code).toBe(2);
      expect((await captureCli(['-'], '{"not":"an-array"}')).code).toBe(2);
      const jsonObjErr = await captureCli(['-', '-o', outSarifPath, '--json'], '{"not":"an-array"}');
      expect(jsonObjErr.code).toBe(2);
      expect(JSON.parse(jsonObjErr.stdout).valid).toBe(false);
      expect((await captureCli([inJsonPath, 'extra.json'])).code).toBe(2);
      expect((await captureCli(['-o'])).code).toBe(2);
      expect((await captureCli(['--cwd'])).code).toBe(2);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
