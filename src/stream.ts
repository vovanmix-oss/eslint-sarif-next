import { once } from 'node:events';
import type { Writable } from 'node:stream';
import { SARIF_SCHEMA_URL, normalizeArtifactUri, type SarifLevel, type SarifReportingDescriptor } from 'ci-report-kit';
import {
  convertMessageToSarifResult,
  offsetToLineColumn,
  ruleMetaToDescriptor,
  severityToSarifLevel,
} from './formatter.js';
import type { EslintLintResult, FormatSarifOptions } from './types.js';

function buildLineStartsLocal(source: string): number[] {
  const starts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

async function writeChunk(stream: Writable, chunk: string): Promise<void> {
  if (!stream.write(chunk)) {
    await once(stream, 'drain');
  }
}

/**
 * Streams an arbitrary-size array or async iterable of ESLint LintResults directly
 * to a Writable stream as valid OASIS SARIF 2.1.0 JSON without ever materializing
 * the full JSON string in V8 heap (eliminating JSON.stringify RangeError on large monorepos).
 */
export async function streamEslintToSarif(
  results: Iterable<EslintLintResult> | AsyncIterable<EslintLintResult>,
  output: Writable,
  options: FormatSarifOptions = {},
): Promise<{ resultCount: number; errorCount: number; warningCount: number; hasFatal: boolean }> {
  const cwd = options.cwd ?? process.cwd();
  const envIgnoreSuppressed = /^(true|1)$/i.test(process.env['SARIF_ESLINT_IGNORE_SUPPRESSED'] ?? '');
  const envEmbed = process.env['SARIF_ESLINT_EMBED'];
  const includeSuppressed = options.includeSuppressed ?? !envIgnoreSuppressed;
  const embedSnippets = envEmbed !== undefined ? !/^(false|0)$/i.test(envEmbed) : true;
  const rulesMap = new Map<string, SarifReportingDescriptor>();
  const ruleIndexMap = new Map<string, number>();

  const ensureRule = (ruleId: string, level: SarifLevel): number => {
    const existing = ruleIndexMap.get(ruleId);
    if (existing !== undefined) return existing;
    const idx = rulesMap.size;
    ruleIndexMap.set(ruleId, idx);
    rulesMap.set(ruleId, ruleMetaToDescriptor(ruleId, options.rulesMeta?.[ruleId], level));
    return idx;
  };

  const headerPrefix =
    `{"$schema":${JSON.stringify(SARIF_SCHEMA_URL)},"version":"2.1.0","runs":[{"results":[`;
  await writeChunk(output, headerPrefix);

  let resultCount = 0;
  let errorCount = 0;
  let warningCount = 0;
  let hasFatal = false;

  // Touch offsetToLineColumn reference for tree-shaking cleanliness
  void offsetToLineColumn;

  for await (const fileRes of results) {
    const uri = normalizeArtifactUri(fileRes.filePath, cwd);
    const effectiveSource = embedSnippets ? fileRes.source : undefined;
    const lineStarts = effectiveSource !== undefined ? buildLineStartsLocal(effectiveSource) : undefined;
    if ((fileRes.fatalErrorCount ?? 0) > 0) hasFatal = true;

    for (const msg of fileRes.messages) {
      if (msg.fatal) hasFatal = true;
      const ruleId = msg.ruleId ?? (msg.fatal ? 'eslint/fatal-parse-error' : 'eslint/general');
      const level = severityToSarifLevel(msg.severity, msg.fatal);
      if (level === 'error') errorCount++;
      else if (level === 'warning') warningCount++;
      const rIdx = ensureRule(ruleId, level);
      const sarifRes = convertMessageToSarifResult(msg, uri, rIdx, effectiveSource, lineStarts, false);
      const prefix = resultCount === 0 ? '' : ',';
      await writeChunk(output, prefix + JSON.stringify(sarifRes));
      resultCount++;
    }

    if (includeSuppressed && fileRes.suppressedMessages) {
      for (const msg of fileRes.suppressedMessages) {
        const ruleId = msg.ruleId ?? 'eslint/general';
        const level = severityToSarifLevel(msg.severity, msg.fatal);
        const rIdx = ensureRule(ruleId, level);
        const sarifRes = convertMessageToSarifResult(msg, uri, rIdx, effectiveSource, lineStarts, true);
        const prefix = resultCount === 0 ? '' : ',';
        await writeChunk(output, prefix + JSON.stringify(sarifRes));
        resultCount++;
      }
    }
  }

  const driver = {
    name: options.toolName ?? 'ESLint',
    ...(options.toolVersion ? { version: options.toolVersion } : {}),
    informationUri: options.informationUri ?? 'https://eslint.org',
    rules: Array.from(rulesMap.values()),
  };
  const invocations = [{ executionSuccessful: !hasFatal }];
  const trailer = `],"tool":{"driver":${JSON.stringify(driver)}},"invocations":${JSON.stringify(invocations)}}]}
`;
  await writeChunk(output, trailer);

  return { resultCount, errorCount, warningCount, hasFatal };
}
