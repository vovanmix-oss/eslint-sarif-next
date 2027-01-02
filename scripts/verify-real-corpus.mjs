import { once } from 'node:events';
import assert from 'node:assert/strict';
import { createWriteStream, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { streamEslintToSarif } from '../dist/index.js';

async function* generateMonorepoLintResults(fileCount = 500, msgsPerFile = 50) {
  for (let f = 0; f < fileCount; f++) {
    const messages = [];
    for (let m = 0; m < msgsPerFile; m++) {
      messages.push({
        ruleId: m % 2 === 0 ? '@typescript-eslint/no-floating-promises' : 'security/detect-object-injection',
        severity: m % 5 === 0 ? 2 : 1,
        message: `Detected issue #${m} in module_${f}.ts`,
        line: m + 1,
        column: 5,
        endLine: m + 1,
        endColumn: 24,
      });
    }
    yield {
      filePath: `/workspace/packages/pkg-${f % 20}/src/module_${f}.ts`,
      messages,
      suppressedMessages: [],
      errorCount: 10,
      fatalErrorCount: 0,
      warningCount: 40,
      fixableErrorCount: 0,
      fixableWarningCount: 0,
    };
  }
}

const dir = mkdtempSync(join(tmpdir(), 'esn-bench-'));
try {
  const outPath = join(dir, 'monorepo-25k.sarif');
  const heapBefore = process.memoryUsage().heapUsed;
  const t0 = performance.now();
  const ws = createWriteStream(outPath);
  await streamEslintToSarif(generateMonorepoLintResults(500, 50), ws, {
    cwd: '/workspace',
    readSourceFromDisk: false,
  });
  ws.end();
  await once(ws, 'finish');
  const elapsed = (performance.now() - t0).toFixed(2);
  const heapDeltaMb = ((process.memoryUsage().heapUsed - heapBefore) / (1024 * 1024)).toFixed(2);
  const parsed = JSON.parse(readFileSync(outPath, 'utf8'));
  assert.equal(parsed.version, '2.1.0');
  assert.equal(parsed.runs[0].results.length, 25_000);
  console.log(
    `Streamed 25,000 ESLint findings across 500 monorepo files into valid SARIF 2.1.0 in ${elapsed} ms (net heap delta: ${heapDeltaMb} MB).`,
  );
} finally {
  rmSync(dir, { recursive: true, force: true });
}
