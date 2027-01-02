import { once } from 'node:events';
import type { Writable } from 'node:stream';
import { SARIF_SCHEMA_URL, type SarifLevel, type SarifReportingDescriptor } from 'ci-report-kit';
import {
  buildLineStarts,
  convertMessageToSarifResult,
  lookupOwnRuleMeta,
  normalizeEslintArtifactUri,
  resolveEffectiveRuleId,
  ruleMetaToDescriptor,
  safeReadTextSource,
  severityToSarifLevel,
} from './formatter.js';
import type { EslintLintResult, FormatSarifOptions } from './types.js';

async function writeChunk(stream: Writable, chunk: string): Promise<void> {
  if (!stream.write(chunk)) {
    await once(stream, 'drain');
  }
}

/**
 * Streams an arbitrary-size array or async iterable of ESLint LintResults directly
 * to a Writable stream as valid OASIS SARIF 2.1.0 JSON without ever materializing
 * the full output JSON string in V8 heap (eliminating JSON.stringify RangeError on large monorepos).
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
  const readDisk = options.readSourceFromDisk ?? false;
  const rulesMap = new Map<string, SarifReportingDescriptor>();
  const ruleIndexMap = new Map<string, number>();

  const ensureRule = (ruleId: string, level: SarifLevel): number => {
    const existing = ruleIndexMap.get(ruleId);
    if (existing !== undefined) return existing;
    const idx = rulesMap.size;
    ruleIndexMap.set(ruleId, idx);
    rulesMap.set(ruleId, ruleMetaToDescriptor(ruleId, lookupOwnRuleMeta(options.rulesMeta, ruleId), level));
    return idx;
  };

  const headerPrefix =
    `{"$schema":${JSON.stringify(SARIF_SCHEMA_URL)},"version":"2.1.0","runs":[{"results":[`;
  await writeChunk(output, headerPrefix);

  let resultCount = 0;
  let errorCount = 0;
  let warningCount = 0;
  let hasFatal = false;

  for await (const fileRes of results) {
    const uri = normalizeEslintArtifactUri(fileRes.filePath, cwd);
    let effectiveSource = embedSnippets ? fileRes.source : undefined;
    if (embedSnippets && effectiveSource === undefined && readDisk) {
      effectiveSource = safeReadTextSource(fileRes.filePath);
    }
    const lineStarts = effectiveSource !== undefined ? buildLineStarts(effectiveSource) : undefined;
    if ((fileRes.fatalErrorCount ?? 0) > 0) hasFatal = true;

    for (const msg of fileRes.messages) {
      if (msg.fatal) hasFatal = true;
      const ruleId = resolveEffectiveRuleId(msg);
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
        const ruleId = resolveEffectiveRuleId(msg);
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
  const trailer = `],"tool":{"driver":${JSON.stringify(driver)}},"invocations":${JSON.stringify(invocations)}}]}\n`;
  await writeChunk(output, trailer);

  return { resultCount, errorCount, warningCount, hasFatal };
}
