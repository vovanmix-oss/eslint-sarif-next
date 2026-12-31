#!/usr/bin/env node
import { createWriteStream } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { finished } from 'node:stream/promises';
import { sarifToGitHubAnnotations, validateSarifLog } from 'ci-report-kit';
import { streamEslintToSarif } from './stream.js';
import type { EslintLintResult } from './types.js';

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  }
  return Buffer.concat(chunks).toString('utf8');
}

export async function runCli(argv: readonly string[]): Promise<number> {
  let inputPath = '-';
  let outputPath = '-';
  let cwd = process.cwd();
  let validate = false;
  let annotations = false;
  let failOn: 'none' | 'warning' | 'error' = 'none';

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '-h' || arg === '--help') {
      process.stdout.write(
        'Usage: eslint-sarif-next <eslint-json|-> [-o <out.sarif|->] [--cwd <dir>] [--validate] [--annotations] [--fail-on none|warning|error]\n',
      );
      return 0;
    } else if (arg === '-o' || arg === '--output') {
      outputPath = argv[++i] ?? '-';
    } else if (arg === '--cwd') {
      cwd = argv[++i] ?? cwd;
    } else if (arg === '--validate') {
      validate = true;
    } else if (arg === '--annotations') {
      annotations = true;
    } else if (arg === '--fail-on') {
      const val = argv[++i];
      if (val === 'none' || val === 'warning' || val === 'error') failOn = val;
    } else if (!arg.startsWith('-')) {
      inputPath = arg;
    }
  }

  const rawJson = inputPath === '-' ? await readStdin() : await readFile(inputPath, 'utf8');
  const parsed: unknown = JSON.parse(rawJson);
  if (!Array.isArray(parsed)) {
    process.stderr.write('Error: ESLint JSON input must be an array of LintResult objects.\n');
    return 2;
  }
  const results = parsed as EslintLintResult[];

  if (outputPath === '-') {
    const stats = await streamEslintToSarif(results, process.stdout, { cwd });
    if (failOn === 'error' && stats.errorCount > 0) return 1;
    if (failOn === 'warning' && (stats.errorCount > 0 || stats.warningCount > 0)) return 1;
    return 0;
  }

  const ws = createWriteStream(outputPath, { encoding: 'utf8' });
  const stats = await streamEslintToSarif(results, ws, { cwd });
  ws.end();
  await finished(ws);

  if (validate || annotations) {
    const sarifRaw = JSON.parse(await readFile(outputPath, 'utf8'));
    if (validate) {
      const v = validateSarifLog(sarifRaw);
      if (!v.valid) {
        for (const err of v.errors) {
          process.stderr.write(`SARIF Validation Error: ${JSON.stringify(err)}\n`);
        }
        return 2;
      }
    }
    if (annotations) {
      for (const line of sarifToGitHubAnnotations(sarifRaw)) {
        process.stdout.write(line + '\n');
      }
    }
  }

  if (failOn === 'error' && stats.errorCount > 0) return 1;
  if (failOn === 'warning' && (stats.errorCount > 0 || stats.warningCount > 0)) return 1;
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
