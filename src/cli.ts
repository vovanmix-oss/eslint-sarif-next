#!/usr/bin/env node
import { createWriteStream, realpathSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { Writable } from 'node:stream';
import { finished } from 'node:stream/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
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

function normalizeArgv(argv: readonly string[]): string[] {
  const out: string[] = [];
  for (const arg of argv) {
    if (arg.startsWith('--') && arg.includes('=')) {
      const eq = arg.indexOf('=');
      out.push(arg.slice(0, eq), arg.slice(eq + 1));
    } else if (arg.startsWith('-o=')) {
      out.push('-o', arg.slice(3));
    } else {
      out.push(arg);
    }
  }
  return out;
}

export async function runCli(rawArgv: readonly string[]): Promise<number> {
  const argv = normalizeArgv(rawArgv);
  let inputPath = '-';
  let outputPath = '-';
  let cwd = process.cwd();
  let validate = false;
  let annotations = false;
  let asJson = false;
  let failOn: 'none' | 'warning' | 'error' = 'none';

  try {
    for (let i = 0; i < argv.length; i++) {
      const arg = argv[i]!;
      if (arg === '-h' || arg === '--help') {
        process.stdout.write(
          'Usage: eslint-sarif-next <eslint-json|-> [-o <out.sarif|->] [--cwd <dir>] [--validate] [--annotations] [--json] [--fail-on none|warning|error]\n',
        );
        return 0;
      } else if (arg === '-o' || arg === '--output') {
        const next = argv[++i];
        if (!next) throw new Error(`Flag ${arg} requires a value`);
        outputPath = next;
      } else if (arg === '--cwd') {
        const next = argv[++i];
        if (!next) throw new Error('Flag --cwd requires a directory path');
        cwd = next;
      } else if (arg === '--validate') {
        validate = true;
      } else if (arg === '--annotations') {
        annotations = true;
      } else if (arg === '--json') {
        asJson = true;
      } else if (arg === '--fail-on') {
        const val = argv[++i];
        if (val !== 'none' && val !== 'warning' && val !== 'error') {
          throw new Error(`Invalid --fail-on value "${String(val)}"; expected none, warning, or error`);
        }
        failOn = val;
      } else if (arg.startsWith('-') && arg !== '-') {
        throw new Error(`Unknown flag "${arg}"`);
      } else {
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
      if (validate) {
        const chunks: string[] = [];
        const memSink = new Writable({
          write(chunk, _enc, cb) {
            chunks.push(chunk.toString('utf8'));
            cb();
          },
        });
        const stats = await streamEslintToSarif(results, memSink, { cwd });
        memSink.end();
        await finished(memSink);
        const sarifText = chunks.join('');
        const sarifObj = JSON.parse(sarifText);
        const v = validateSarifLog(sarifObj);
        if (!v.valid) {
          for (const err of v.errors) {
            process.stderr.write(`SARIF Validation Error: ${JSON.stringify(err)}\n`);
          }
          return 2;
        }
        process.stdout.write(sarifText);
        if (failOn === 'error' && stats.errorCount > 0) return 1;
        if (failOn === 'warning' && (stats.errorCount > 0 || stats.warningCount > 0)) return 1;
        return 0;
      }

      const stats = await streamEslintToSarif(results, process.stdout, { cwd });
      if (failOn === 'error' && stats.errorCount > 0) return 1;
      if (failOn === 'warning' && (stats.errorCount > 0 || stats.warningCount > 0)) return 1;
      return 0;
    }

    const ws = createWriteStream(outputPath, { encoding: 'utf8' });
    const stats = await streamEslintToSarif(results, ws, { cwd });
    ws.end();
    await finished(ws);

    let valid: boolean | undefined;
    if (validate || annotations) {
      const sarifRaw = JSON.parse(await readFile(outputPath, 'utf8'));
      if (validate) {
        const v = validateSarifLog(sarifRaw);
        valid = v.valid;
        if (!v.valid) {
          if (asJson) {
            process.stdout.write(
              JSON.stringify({ outputPath, ...stats, valid: false, errors: v.errors }, null, 2) + '\n',
            );
          } else {
            for (const err of v.errors) {
              process.stderr.write(`SARIF Validation Error: ${JSON.stringify(err)}\n`);
            }
          }
          return 2;
        }
      }
      if (annotations && !asJson) {
        for (const line of sarifToGitHubAnnotations(sarifRaw)) {
          process.stdout.write(line + '\n');
        }
      }
    }

    if (asJson) {
      process.stdout.write(
        JSON.stringify(
          {
            outputPath,
            resultCount: stats.resultCount,
            errorCount: stats.errorCount,
            warningCount: stats.warningCount,
            hasFatal: stats.hasFatal,
            ...(valid !== undefined ? { valid } : {}),
          },
          null,
          2,
        ) + '\n',
      );
    }

    if (failOn === 'error' && stats.errorCount > 0) return 1;
    if (failOn === 'warning' && (stats.errorCount > 0 || stats.warningCount > 0)) return 1;
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`eslint-sarif-next error: ${msg}\n`);
    return 2;
  }
}

function isDirectCliExecution(metaUrl: string, argv1: string | undefined): boolean {
  if (!argv1) return false;
  try {
    return realpathSync(fileURLToPath(metaUrl)) === realpathSync(resolve(argv1));
  } catch {
    return metaUrl === pathToFileURL(resolve(argv1)).href;
  }
}

if (isDirectCliExecution(import.meta.url, process.argv[1])) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
