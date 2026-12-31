
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { existsSync } from 'node:fs';

test('CJS require exports callable ESLint formatter directly + bundled action/cli.mjs exists', () => {
  const req = createRequire(import.meta.url);
  const cjsFormatter = req('../../dist/index.cjs');
  assert.equal(typeof cjsFormatter, 'function');
  assert.equal(typeof cjsFormatter.buildSarifFromEslint, 'function');
  const out = JSON.parse(cjsFormatter([{ filePath: 'a.js', messages: [] }]));
  assert.equal(out.version, '2.1.0');
  assert.equal(existsSync(new URL('../../action/cli.mjs', import.meta.url)), true);
});
