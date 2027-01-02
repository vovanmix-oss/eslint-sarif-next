import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import { finished } from 'node:stream/promises';
import { test } from 'vitest';
import { validateSarifLog } from 'ci-report-kit';
import formatter, { buildSarifFromEslint, streamEslintToSarif, type EslintLintResult } from '../src/index.js';
import { runCli } from '../src/cli.js';

test('formats ESLint v9/v10 results with rulesMeta, autofixes, and suppressions into valid SARIF 2.1.0', () => {
  const source = 'const a = 1;\neval(userInput);\nconsole.log(a);\n';
  const results: EslintLintResult[] = [
    {
      filePath: '/workspace/packages/api/src/handler.ts',
      source,
      errorCount: 1,
      warningCount: 0,
      messages: [
        {
          ruleId: 'no-eval',
          severity: 2,
          message: 'eval can be harmful.',
          line: 2,
          column: 1,
          endLine: 2,
          endColumn: 16,
          messageId: 'unexpected',
          fix: {
            range: [13, 28],
            text: 'safeParse(userInput)',
          },
        },
      ],
      suppressedMessages: [
        {
          ruleId: 'no-console',
          severity: 1,
          message: 'Unexpected console statement.',
          line: 3,
          column: 1,
          suppressions: [{ kind: 'directive', justification: 'CLI logger output' }],
        },
      ],
    },
  ];

  const jsonText = formatter(results, {
    cwd: '/workspace',
    rulesMeta: {
      'no-eval': {
        type: 'problem',
        docs: {
          description: 'Disallow the use of eval()',
          url: 'https://eslint.org/docs/latest/rules/no-eval',
        },
      },
      'no-console': {
        type: 'suggestion',
        docs: {
          description: 'Disallow the use of console',
          url: 'https://eslint.org/docs/latest/rules/no-console',
        },
      },
    },
  });

  const parsed = JSON.parse(jsonText);
  const validation = validateSarifLog(parsed);
  assert.equal(validation.valid, true, JSON.stringify(validation.errors));

  const run = parsed.runs[0];
  assert.equal(run.invocations[0].executionSuccessful, true);
  assert.equal(run.tool.driver.rules.length, 2);
  assert.equal(run.results.length, 2);

  const evalRes = run.results[0];
  assert.equal(evalRes.ruleId, 'no-eval');
  assert.equal(evalRes.locations[0].physicalLocation.artifactLocation.uri, 'packages/api/src/handler.ts');
  assert.equal(evalRes.locations[0].physicalLocation.region.snippet.text, 'eval(userInput);');
  assert.equal(evalRes.fixes[0].artifactChanges[0].replacements[0].deletedRegion.startLine, 2);
  assert.equal(evalRes.fixes[0].artifactChanges[0].replacements[0].deletedRegion.startColumn, 1);
  assert.equal(evalRes.fixes[0].artifactChanges[0].replacements[0].insertedContent.text, 'safeParse(userInput)');

  const suppRes = run.results[1];
  assert.equal(suppRes.suppressions[0].kind, 'inSource');
  assert.equal(suppRes.suppressions[0].status, 'accepted');
  assert.equal(suppRes.suppressions[0].justification, 'CLI logger output');
});

test('streams 25,000 findings with tight backpressure into valid SARIF 2.1.0 without V8 string blowup', async () => {
  async function* generateMonorepoFindings(): AsyncGenerator<EslintLintResult> {
    for (let f = 0; f < 500; f++) {
      const messages = [];
      for (let m = 0; m < 50; m++) {
        messages.push({
          ruleId: m % 2 === 0 ? '@typescript-eslint/no-explicit-any' : 'no-unused-vars',
          severity: (m % 5 === 0 ? 2 : 1) as 1 | 2,
          message: `Finding ${m} in file ${f}`,
          line: m + 1,
          column: 3,
        });
      }
      yield {
        filePath: `/repo/pkg-${f}/index.ts`,
        errorCount: 10,
        warningCount: 40,
        messages,
      };
    }
  }

  const chunks: string[] = [];
  const sink = new Writable({
    highWaterMark: 1024, // Force frequent drain backpressure events!
    write(chunk, _enc, cb) {
      chunks.push(chunk.toString('utf8'));
      setImmediate(cb);
    },
  });

  const stats = await streamEslintToSarif(generateMonorepoFindings(), sink, { cwd: '/repo' });
  sink.end();
  await finished(sink);
  assert.equal(stats.resultCount, 25000);
  assert.equal(stats.errorCount, 5000);
  assert.equal(stats.warningCount, 20000);

  const fullLog = JSON.parse(chunks.join(''));
  const validation = validateSarifLog(fullLog);
  assert.equal(validation.valid, true, JSON.stringify(validation.errors));
  assert.equal(fullLog.runs[0].results.length, 25000);
  assert.equal(fullLog.runs[0].tool.driver.rules.length, 2);
});

test('CLI converts ESLint JSON file, validates SARIF, and enforces --fail-on exit code', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'esn-test-'));
  try {
    const inFile = join(dir, 'eslint.json');
    const outFile = join(dir, 'out.sarif');
    const payload: EslintLintResult[] = [
      {
        filePath: join(dir, 'broken.ts'),
        errorCount: 1,
        fatalErrorCount: 1,
        warningCount: 0,
        messages: [{ ruleId: null, fatal: true, severity: 2, message: 'Parsing error: Unexpected token', line: 1, column: 5 }],
      },
    ];
    await writeFile(inFile, JSON.stringify(payload), 'utf8');

    const code = await runCli([inFile, '-o', outFile, '--cwd', dir, '--validate', '--fail-on', 'error']);
    assert.equal(code, 1);

    const log = JSON.parse(await readFile(outFile, 'utf8'));
    assert.equal(log.runs[0].invocations[0].executionSuccessful, false);
    assert.equal(log.runs[0].results[0].ruleId, 'eslint/fatal-parse-error');
    const cleanCheck = buildSarifFromEslint([], { cwd: dir });
    assert.equal(cleanCheck.runs[0]?.invocations?.[0]?.executionSuccessful, true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('omits invalid endColumn < startColumn on single-line findings without endLine and clamps negative fix offsets', () => {
  const results: EslintLintResult[] = [
    {
      filePath: '/repo/src/edge.ts',
      source: 'const x = 1;\n',
      errorCount: 1,
      warningCount: 0,
      messages: [
        {
          ruleId: 'custom/rule',
          severity: 2,
          message: 'Bad column order',
          line: 1,
          column: 10,
          endColumn: 4,
          fix: { range: [-3, 5], text: 'let' },
        },
      ],
    },
  ];
  const log = buildSarifFromEslint(results, { cwd: '/repo' });
  const validation = validateSarifLog(log);
  assert.equal(validation.valid, true, JSON.stringify(validation.errors));
  const region = log.runs[0]?.results[0]?.locations?.[0]?.physicalLocation?.region;
  assert.equal(region?.startColumn, 10);
  assert.equal(region?.endColumn, undefined);
  const delRegion = log.runs[0]?.results[0]?.fixes?.[0]?.artifactChanges[0]?.replacements[0]?.deletedRegion;
  assert.equal(delRegion?.charOffset, 0);
});

test('streamEslintToSarif respects SARIF_ESLINT_EMBED=false', async () => {
  const prev = process.env['SARIF_ESLINT_EMBED'];
  process.env['SARIF_ESLINT_EMBED'] = 'false';
  try {
    const chunks: string[] = [];
    const sink = new Writable({
      write(chunk, _enc, cb) {
        chunks.push(chunk.toString('utf8'));
        cb();
      },
    });
    await streamEslintToSarif(
      [
        {
          filePath: '/repo/secret.ts',
          source: 'const secret = "do-not-embed";\n',
          errorCount: 1,
          warningCount: 0,
          messages: [{ ruleId: 'no-secret', severity: 2, message: 'Secret', line: 1, column: 1 }],
        },
      ],
      sink,
      { cwd: '/repo' },
    );
    sink.end();
    await finished(sink);
    const log = JSON.parse(chunks.join(''));
    assert.equal(log.runs[0].results[0].locations[0].physicalLocation.region.snippet, undefined);
  } finally {
    if (prev === undefined) delete process.env['SARIF_ESLINT_EMBED'];
    else process.env['SARIF_ESLINT_EMBED'] = prev;
  }
});

test('CLI returns exit code 2 on unknown flags, invalid --fail-on, or malformed JSON and supports --json summary', async () => {
  assert.equal(await runCli(['--unknown-flag']), 2);
  assert.equal(await runCli(['--fail-on=bogus']), 2);

  const dir = await mkdtemp(join(tmpdir(), 'esn-cli-'));
  try {
    const badFile = join(dir, 'bad.json');
    await writeFile(badFile, '{not-json', 'utf8');
    assert.equal(await runCli([badFile]), 2);

    const goodFile = join(dir, 'good.json');
    const outFile = join(dir, 'out.sarif');
    await writeFile(
      goodFile,
      JSON.stringify([
        {
          filePath: join(dir, 'a.ts'),
          errorCount: 0,
          warningCount: 1,
          messages: [{ ruleId: 'no-console', severity: 1, message: 'Warn', line: 1, column: 1 }],
        },
      ]),
      'utf8',
    );

    const stdoutChunks: string[] = [];
    const origWrite = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string | Uint8Array) => {
      stdoutChunks.push(String(chunk));
      return true;
    }) as typeof process.stdout.write;
    let code = 99;
    try {
      code = await runCli([goodFile, `-o=${outFile}`, `--cwd=${dir}`, '--validate', '--json', '--fail-on=error']);
    } finally {
      process.stdout.write = origWrite;
    }
    assert.equal(code, 0);
    const summary = JSON.parse(stdoutChunks.join(''));
    assert.equal(summary.resultCount, 1);
    assert.equal(summary.warningCount, 1);
    assert.equal(summary.errorCount, 0);
    assert.equal(summary.valid, true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
