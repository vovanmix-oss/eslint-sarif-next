#!/usr/bin/env node
import { createWriteStream, realpathSync } from 'node:fs';
import { mkdir, readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { Writable } from 'node:stream';
import { finished } from 'node:stream/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { sarifToGitHubAnnotations, validateSarifLog } from 'ci-report-kit';
import { ESLINT_SARIF_NEXT_VERSION } from './formatter.js';
import { streamEslintToSarif } from './stream.js';
import type { EslintLintResult } from './types.js';

async function readStreamText(input: NodeJS.ReadableStream): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of input) {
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

export async function runCli(
  rawArgv: readonly string[],
  io?: { stdin?: NodeJS.ReadableStream },
): Promise<number> {
  const argv = normalizeArgv(rawArgv);
  if (argv.includes('--version') || argv.includes('-v')) {
    process.stdout.write(`${ESLINT_SARIF_NEXT_VERSION}\n`);
    return 0;
  }

  let inputPath = '-';
  let sawInputArg = false;
  let outputPath = '-';
  let cwd = process.cwd();
  let validate = false;
  let annotations = false;
  let asJson = false;
  let failOn: 'none' | 'warning' | 'error' = 'none';

  const emitCliError = (msg: string, extra?: Record<string, unknown>): number => {
    if (asJson || argv.includes('--json')) {
      process.stdout.write(JSON.stringify({ valid: false, error: msg, ...extra }, null, 2) + '\n');
    } else {
      process.stderr.write(`eslint-sarif-next error: ${msg}\n`);
    }
    return 2;
  };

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
        if (sawInputArg) {
          throw new Error(`Unexpected extra positional argument "${arg}"`);
        }
        inputPath = arg;
        sawInputArg = true;
      }
    }

    if (outputPath === '-' && (asJson || annotations)) {
      throw new Error('--json and --annotations require -o <out.sarif> so stdout is not mixed with raw SARIF');
    }

    const rawJson =
      inputPath === '-' ? await readStreamText(io?.stdin ?? process.stdin) : await readFile(inputPath, 'utf8');
    const parsed: unknown = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) {
      return emitCliError('ESLint JSON input must be an array of LintResult objects.');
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
          return emitCliError(`SARIF validation failed: ${JSON.stringify(v.errors)}`);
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

    await mkdir(dirname(resolve(outputPath)), { recursive: true });
    const ws = createWriteStream(outputPath, { encoding: 'utf8' });
    const stats = await streamEslintToSarif(results, ws, { cwd });
    ws.end();
    await finished(ws);

    let valid: boolean | undefined;
    let annotationLines: string[] | undefined;
    if (validate || annotations) {
      const sarifRaw = JSON.parse(await readFile(outputPath, 'utf8'));
      if (validate) {
        const v = validateSarifLog(sarifRaw);
        valid = v.valid;
        if (!v.valid) {
          return emitCliError('SARIF validation failed', { outputPath, ...stats, errors: v.errors });
        }
      }
      if (annotations) {
        annotationLines = sarifToGitHubAnnotations(sarifRaw);
        if (!asJson) {
          for (const line of annotationLines) {
            process.stdout.write(line + '\n');
          }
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
            ...(annotationLines !== undefined ? { annotations: annotationLines } : {}),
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
    return emitCliError(msg);
  }
}

/* v8 ignore start */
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
/* v8 ignore stop */
