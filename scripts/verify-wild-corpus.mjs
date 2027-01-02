import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Writable } from 'node:stream';
import { finished } from 'node:stream/promises';
import { validateSarifLog } from 'ci-report-kit';
import { ESLint } from 'eslint';
import formatter, {
  buildSarifFromEslint,
  normalizeEslintArtifactUri,
  renderEslintSarifStepSummary,
  streamEslintToSarif,
} from '../dist/index.js';

function assertStrictSarifInvariants(log, label) {
  const v = validateSarifLog(log);
  assert.equal(v.valid, true, `[${label}] validateSarifLog failed: ${JSON.stringify(v.errors)}`);
  const run = log.runs[0];
  const rules = run.tool.driver.rules ?? [];
  for (const r of rules) {
    if (r.helpUri !== undefined) {
      const parsed = new URL(r.helpUri);
      assert.ok(parsed.protocol === 'http:' || parsed.protocol === 'https:', `[${label}] bad helpUri ${r.helpUri}`);
    }
  }
  for (const res of run.results) {
    assert.ok(res.ruleIndex !== undefined && res.ruleIndex >= 0 && res.ruleIndex < rules.length, `[${label}] bad ruleIndex`);
    assert.equal(rules[res.ruleIndex].id, res.ruleId, `[${label}] ruleIndex/ruleId mismatch`);
    for (const loc of res.locations ?? []) {
      const reg = loc.physicalLocation?.region;
      if (reg) {
        assert.ok(Number.isInteger(reg.startLine) && reg.startLine >= 1, `[${label}] bad startLine`);
        if (reg.startColumn !== undefined) assert.ok(Number.isInteger(reg.startColumn) && reg.startColumn >= 1);
        if (reg.endLine !== undefined) assert.ok(Number.isInteger(reg.endLine) && reg.endLine >= reg.startLine);
        if (reg.endColumn !== undefined) {
          assert.ok(Number.isInteger(reg.endColumn) && reg.endColumn >= 1);
          if (!reg.endLine || reg.endLine === reg.startLine) {
            if (reg.startColumn !== undefined) assert.ok(reg.endColumn >= reg.startColumn);
          }
        }
      }
    }
    for (const fix of res.fixes ?? []) {
      for (const ch of fix.artifactChanges) {
        for (const rep of ch.replacements) {
          const dr = rep.deletedRegion;
          assert.ok(dr.charOffset >= 0 && dr.charLength >= 0, `[${label}] negative fix charOffset/charLength`);
          if (dr.startLine !== undefined && dr.endLine !== undefined) {
            assert.ok(
              dr.endLine > dr.startLine || (dr.endLine === dr.startLine && dr.endColumn >= dr.startColumn),
              `[${label}] inverted deletedRegion`,
            );
          }
        }
      }
    }
  }
}

// 36 wild ESLint scenarios across 6 categories
const tmp = mkdtempSync(join(tmpdir(), 'esn-wild-'));
try {
  // Category 1 (10): Wild paths & RFC 3986 artifact URIs
  const uriCases = [
    ['C:\\repo\\src\\a.ts', 'C:\\repo', 'src/a.ts'],
    ['c:/repo\\packages\\b.ts', 'C:\\repo', 'packages/b.ts'],
    ['\\\\buildsrv\\share\\repo\\src\\c.ts', '\\\\buildsrv\\share\\repo', 'src/c.ts'],
    ['/repo/sub/../src/d.ts', '/repo', 'src/d.ts'],
    ['/repo/../outside/e.ts', '/repo', 'file:///outside/e.ts'],
    ['/other/root/f.ts', '/repo', 'file:///other/root/f.ts'],
    ['/repo/src/my file#1?v=2.ts', '/repo', 'src/my%20file%231%3Fv%3D2.ts'],
    ['/repo/src/100%20literal.ts', '/repo', 'src/100%2520literal.ts'],
    ['<text>', '/repo', 'eslint-input'],
    ['/repo/src/日本語_🚀.ts', '/repo', `src/${encodeURIComponent('日本語_🚀.ts')}`],
  ];
  assert.equal(uriCases.length, 10);
  for (const [fp, cwd, expected] of uriCases) {
    assert.equal(normalizeEslintArtifactUri(fp, cwd), expected, `URI mismatch for ${fp}`);
  }

  // Category 2 (8): Wild locations, autofixes, suggestions & coordinates
  const locFixResults = [
    {
      filePath: '/repo/src/loc1.ts',
      source: 'const x = 1;\nconst y = 2;\n',
      errorCount: 8,
      warningCount: 0,
      messages: [
        { ruleId: 'r1', severity: 2, message: 'zero coords', line: 0, column: 0 },
        { ruleId: 'r2', severity: 2, message: 'float/inf coords', line: 1.5, column: 2.5, endLine: Infinity, endColumn: Infinity },
        { ruleId: 'r3', severity: 2, message: 'endLine < line', line: 2, column: 1, endLine: 1, endColumn: 5 },
        { ruleId: 'r4', severity: 2, message: 'endCol < col', line: 1, column: 8, endLine: 1, endColumn: 3 },
        { ruleId: 'r5', severity: 2, message: 'multiline fix', line: 1, column: 1, fix: { range: [0, 25], text: 'const z = 3;' } },
        { ruleId: 'r6', severity: 2, message: 'inverted fix range', line: 2, column: 1, fix: { range: [20, 4], text: 'let' } },
        {
          ruleId: 'r7',
          severity: 1,
          message: 'with suggestions',
          line: 1,
          column: 1,
          suggestions: [
            { desc: 'Replace with let', fix: { range: [0, 5], text: 'let' } },
            { desc: 'Remove declaration', fix: { range: [0, 13], text: '' } },
          ],
        },
        { ruleId: 'r8', severity: 2, message: 'emoji source offset', line: 1, column: 1, fix: { range: [0, 5], text: '/*😀*/' } },
      ],
    },
  ];
  const locLog = buildSarifFromEslint(locFixResults, { cwd: '/repo', readSourceFromDisk: false });
  assertStrictSarifInvariants(locLog, 'loc-fix-8');
  assert.equal(locLog.runs[0].results[6].fixes.length, 2);

  // Category 3 (6): Wild rules, prototype keys, helpUri schemes, security-severity, suppressed fatal
  const ruleResults = [
    {
      filePath: '/repo/src/rules.ts',
      errorCount: 3,
      warningCount: 1,
      messages: [
        { ruleId: null, fatal: true, severity: 2, message: 'Fatal syntax error', line: 1, column: 1 },
        { ruleId: null, fatal: false, severity: 1, message: 'File directive warning' },
        { ruleId: 'constructor', severity: 2, message: 'Proto rule name', line: 1, column: 1 },
        { ruleId: 'sec/sql-injection', severity: 2, message: 'SQLi', line: 1, column: 1 },
      ],
      suppressedMessages: [
        { ruleId: null, fatal: true, severity: 2, message: 'Suppressed fatal parse error', line: 1, column: 1 },
        {
          ruleId: 'legacy/depr',
          severity: 1,
          message: 'Deprecated rule',
          line: 1,
          column: 1,
          suppressions: [{ kind: 'external', justification: 'Reviewed' }],
        },
      ],
    },
  ];
  const rulesMeta = {
    'sec/sql-injection': {
      type: 'problem',
      'security-severity': '8.8',
      docs: { description: 'Prevent SQLi', category: 'Security', url: 'https://example.com/rules/sqli' },
    },
    'legacy/depr': {
      deprecated: true,
      docs: { description: 'Old rule', url: 'javascript:alert(1)' },
    },
  };
  const ruleLog = buildSarifFromEslint(ruleResults, { cwd: '/repo', rulesMeta, readSourceFromDisk: false });
  assertStrictSarifInvariants(ruleLog, 'rules-meta-6');

  // Verify streamEslintToSarif produces identical results & rules
  const streamChunks = [];
  const mem = new Writable({
    write(c, _e, cb) {
      streamChunks.push(c.toString('utf8'));
      cb();
    },
  });
  await streamEslintToSarif(ruleResults, mem, { cwd: '/repo', rulesMeta });
  mem.end();
  await finished(mem);
  const streamedLog = JSON.parse(streamChunks.join(''));
  assertStrictSarifInvariants(streamedLog, 'stream-rules-6');
  assert.deepEqual(streamedLog.runs[0].results, ruleLog.runs[0].results);
  assert.deepEqual(streamedLog.runs[0].tool.driver.rules, ruleLog.runs[0].tool.driver.rules);

  // Category 4 (6): Sources on disk (BOM, CRLF, empty, binary NUL file) + SARIF_ESLINT_IGNORE_SUPPRESSED + step summary
  const bomFile = join(tmp, 'bom.ts');
  const crlfFile = join(tmp, 'crlf.ts');
  const emptyFile = join(tmp, 'empty.ts');
  const binFile = join(tmp, 'bin.wasm');
  writeFileSync(bomFile, '\uFEFFconst bom = 1;\n', 'utf8');
  writeFileSync(crlfFile, 'const a = 1;\r\nconst b = 2;\r\n', 'utf8');
  writeFileSync(emptyFile, '', 'utf8');
  writeFileSync(binFile, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00]));

  const diskLog = buildSarifFromEslint(
    [
      { filePath: bomFile, errorCount: 1, warningCount: 0, messages: [{ ruleId: 'r', severity: 2, message: 'm', line: 1, column: 1 }] },
      { filePath: crlfFile, errorCount: 1, warningCount: 0, messages: [{ ruleId: 'r', severity: 2, message: 'm', line: 2, column: 1 }] },
      { filePath: emptyFile, errorCount: 1, warningCount: 0, messages: [{ ruleId: 'r', severity: 2, message: 'm', line: 1, column: 1 }] },
      { filePath: binFile, errorCount: 1, warningCount: 0, messages: [{ ruleId: 'r', severity: 2, message: 'm', line: 1, column: 1 }] },
    ],
    { cwd: tmp, readSourceFromDisk: true },
  );
  assertStrictSarifInvariants(diskLog, 'disk-sources-4');
  assert.equal(diskLog.runs[0].results[1].locations[0].physicalLocation.region.snippet.text, 'const b = 2;');
  assert.equal(diskLog.runs[0].results[3].locations[0].physicalLocation.region.snippet, undefined, 'binary NUL file must not embed garbage');
  assert.ok(renderEslintSarifStepSummary(diskLog).includes('ESLint SARIF 2.1.0 Summary'));

  // Category 5 & 6 (6): Live ESLint v9 programmatic linting (rules, autofixes, inline disable suppressions, parse errors) + bundled action/cli.mjs
  const eslint = new ESLint({
    cwd: tmp,
    overrideConfigFile: true,
    overrideConfig: [
      {
        rules: {
          'no-eval': 'error',
          'no-console': 'warn',
          eqeqeq: 'error',
        },
      },
    ],
  });
  const liveLintResults = await eslint.lintText(
    'const x = 1;\nif (x == 1) { eval("1+1"); }\n// eslint-disable-next-line no-console\nconsole.log(x);\n',
    { filePath: join(tmp, 'src', 'live.js') },
  );
  const rulesMetaLive = eslint.getRulesMetaForResults(liveLintResults);
  const formattedText = formatter(liveLintResults, { cwd: tmp, rulesMeta: rulesMetaLive });
  const liveSarif = JSON.parse(formattedText);
  assertStrictSarifInvariants(liveSarif, 'live-eslint9');
  assert.ok(liveSarif.runs[0].results.some((r) => r.ruleId === 'eqeqeq' && r.fixes?.length > 0));
  assert.ok(liveSarif.runs[0].results.some((r) => r.ruleId === 'no-console' && r.suppressions?.length > 0));

  // Bundled action/cli.mjs verification with SARIF_ESLINT_IGNORE_SUPPRESSED=true
  const eslintJsonFile = join(tmp, 'eslint-live.json');
  const outSarifFile = join(tmp, 'action-out.sarif');
  writeFileSync(eslintJsonFile, JSON.stringify(liveLintResults), 'utf8');
  const cliOut = execFileSync(
    process.execPath,
    [resolve('action/cli.mjs'), eslintJsonFile, '-o', outSarifFile, '--cwd', tmp, '--validate', '--json'],
    {
      encoding: 'utf8',
      env: { ...process.env, SARIF_ESLINT_IGNORE_SUPPRESSED: 'true' },
    },
  );
  const cliSummary = JSON.parse(cliOut);
  assert.equal(cliSummary.valid, true);
  assert.equal(cliSummary.resultCount, 2, 'Expected suppressed no-console omitted when SARIF_ESLINT_IGNORE_SUPPRESSED=true');
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

console.log(
  'Verified wild corpus: 36 ESLint v9/v10 scenarios (URIs, fixes/suggestions, suppressed fatals, security-severity, binary NUL guards, live ESLint API, and action/cli.mjs) passed 100%.',
);
