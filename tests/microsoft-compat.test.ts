import { test } from 'vitest';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import eslintSarifFormatter from '../src/formatter.js';

test('honors @microsoft/eslint-formatter-sarif env vars and GITHUB_STEP_SUMMARY', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'esn-compat-'));
  const summaryFile = join(tmp, 'summary.md');
  const sample = [
    {
      filePath: join(tmp, 'app.ts'),
      errorCount: 1,
      warningCount: 0,
      source: 'const x = 1;\n',
      messages: [{ ruleId: 'no-unused-vars', severity: 2 as const, message: 'unused x', line: 1, column: 7 }],
      suppressedMessages: [
        {
          ruleId: 'no-console',
          severity: 1 as const,
          message: 'suppressed',
          line: 1,
          column: 1,
          suppressions: [{ kind: 'directive', justification: 'ok' }],
        },
      ],
    },
  ];
  try {
    process.env['SARIF_ESLINT_IGNORE_SUPPRESSED'] = 'true';
    process.env['SARIF_ESLINT_EMBED'] = 'false';
    process.env['SARIF_ESLINT_COMPACT'] = 'true';
    process.env['GITHUB_STEP_SUMMARY'] = summaryFile;

    const out = eslintSarifFormatter(sample);
    assert.equal(out.includes('\n'), false, 'compact mode emits single-line JSON');
    const parsed = JSON.parse(out);
    assert.equal(parsed.runs[0].results.length, 1, 'suppressed messages omitted when SARIF_ESLINT_IGNORE_SUPPRESSED=true');
    assert.equal(parsed.runs[0].results[0].locations[0].physicalLocation.region.snippet, undefined);
    const summaryMd = readFileSync(summaryFile, 'utf8');
    assert.match(summaryMd, /ESLint SARIF 2.1.0 Summary/);
    assert.match(summaryMd, /\| 1 \| 0 \| 0 \| 1 \|/);
  } finally {
    delete process.env['SARIF_ESLINT_IGNORE_SUPPRESSED'];
    delete process.env['SARIF_ESLINT_EMBED'];
    delete process.env['SARIF_ESLINT_COMPACT'];
    delete process.env['GITHUB_STEP_SUMMARY'];
    rmSync(tmp, { recursive: true, force: true });
  }
});
