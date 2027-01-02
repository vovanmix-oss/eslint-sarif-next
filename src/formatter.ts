import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { posix } from 'node:path';
import {
  SARIF_SCHEMA_URL,
  computeLineFingerprint,
  type SarifFix,
  type SarifLevel,
  type SarifLog,
  type SarifReportingDescriptor,
  type SarifResult,
  type SarifSuppression,
} from 'ci-report-kit';
import type {
  EslintEditInfo,
  EslintFormatterContext,
  EslintLintMessage,
  EslintLintResult,
  EslintRuleMetaData,
  EslintSuggestionInfo,
  FormatSarifOptions,
} from './types.js';

export const ESLINT_SARIF_NEXT_VERSION = '0.1.2';
export const PARSE_ERROR_RULE_ID = 'eslint/fatal-parse-error';
const MAX_SOURCE_FILE_BYTES = 5 * 1024 * 1024;

function toPosixNormalized(rawPath: string): { root: string; path: string } {
  let s = rawPath.trim();
  if (s.toLowerCase().startsWith('file://')) {
    try {
      const u = new URL(s);
      s = decodeURIComponent(u.pathname);
      if (/^\/[A-Za-z]:\//.test(s)) s = s.slice(1);
    } catch {
      // keep raw string
    }
  }
  s = s.replace(/\\/g, '/');
  // UNC share `//server/share/...`
  const unc = /^\/\/([^/]+\/[^/]+)(\/.*)?$/.exec(s);
  if (unc) {
    const root = `//${unc[1]!.toLowerCase()}`;
    const rest = posix.normalize(unc[2] || '/');
    return { root, path: rest };
  }
  // Windows drive `C:/...`
  const win = /^([A-Za-z]):(\/.*)?$/.exec(s);
  if (win) {
    const root = `${win[1]!.toLowerCase()}:`;
    const rest = posix.normalize(win[2] || '/');
    return { root, path: rest };
  }
  if (s.startsWith('/')) {
    return { root: '/', path: posix.normalize(s) };
  }
  return { root: '', path: posix.normalize(s) };
}

function encodePathSegments(relPosix: string): string {
  return relPosix
    .split('/')
    .filter((seg) => seg.length > 0 && seg !== '.')
    .map((seg) => (seg === '..' ? '..' : encodeURIComponent(seg)))
    .join('/');
}

/**
 * Normalizes ESLint `filePath` to a deterministic RFC 3986 relative URI (or `file://` URI
 * when outside `cwd`), handling Windows drives, UNC shares, `..` segments, virtual
 * `<text>`/`<input>` buffers, and literal `%` / `#` / `?` / space characters without pre-decoding.
 */
export function normalizeEslintArtifactUri(filePath: string, cwd: string): string {
  const trimmed = (filePath ?? '').trim();
  if (!trimmed || trimmed === '<text>' || trimmed === '<input>') {
    return 'eslint-input';
  }

  const fileNorm = toPosixNormalized(trimmed);
  const cwdNorm = toPosixNormalized(cwd || '/');

  if (fileNorm.root === '') {
    return encodePathSegments(fileNorm.path) || 'eslint-input';
  }

  if (fileNorm.root === cwdNorm.root) {
    const rel = posix.relative(cwdNorm.path, fileNorm.path);
    if (!rel || rel === '.') {
      return encodePathSegments(posix.basename(fileNorm.path)) || 'eslint-input';
    }
    if (!rel.startsWith('..')) {
      return encodePathSegments(rel);
    }
  }

  // File resides outside `cwd` (or on a different Windows drive / UNC share): emit valid RFC 3986 `file://` URI
  const encodedAbs = encodePathSegments(fileNorm.path);
  if (fileNorm.root.startsWith('//')) {
    return `file:${fileNorm.root}/${encodedAbs}`;
  }
  if (fileNorm.root.endsWith(':')) {
    return `file:///${fileNorm.root}/${encodedAbs}`;
  }
  return `file:///${encodedAbs}`;
}

export function safeReadTextSource(filePath: string): string | undefined {
  if (!filePath || filePath === '<text>' || filePath === '<input>' || !existsSync(filePath)) {
    return undefined;
  }
  try {
    const st = statSync(filePath);
    if (!st.isFile() || st.size > MAX_SOURCE_FILE_BYTES) return undefined;
    const buf = readFileSync(filePath);
    if (buf.includes(0)) return undefined; // Skip binary files containing NUL bytes
    return buf.toString('utf8');
  } catch {
    return undefined;
  }
}

export function buildLineStarts(source: string): number[] {
  const starts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

export function offsetToLineColumn(
  lineStarts: readonly number[],
  offset: number,
  sourceLength: number,
): { line: number; column: number } {
  const safeOffset = Number.isFinite(offset) ? Math.trunc(offset) : 0;
  const clamped = Math.max(0, Math.min(safeOffset, sourceLength));
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const start = lineStarts[mid] ?? 0;
    if (start <= clamped) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  const lineIdx = Math.max(0, hi);
  const lineStart = lineStarts[lineIdx] ?? 0;
  return { line: lineIdx + 1, column: clamped - lineStart + 1 };
}

function getSourceLine(
  source: string | undefined,
  lineStarts: readonly number[] | undefined,
  line1: number | undefined,
): string | undefined {
  if (!source || !lineStarts || !line1 || line1 < 1 || line1 > lineStarts.length) {
    return undefined;
  }
  const start = lineStarts[line1 - 1] ?? 0;
  const nextStart = line1 < lineStarts.length ? (lineStarts[line1] ?? source.length) : source.length;
  return source.slice(start, nextStart).replace(/\r?\n$/, '');
}

function editToSarifFix(
  uri: string,
  edit: EslintEditInfo,
  descriptionText: string,
  source: string | undefined,
  lineStarts: readonly number[] | undefined,
): SarifFix {
  const [rawStart, rawEnd] = edit.range;
  const safeStart = Number.isFinite(rawStart) ? Math.max(0, Math.trunc(rawStart)) : 0;
  const safeEnd = Number.isFinite(rawEnd) ? Math.max(safeStart, Math.trunc(rawEnd)) : safeStart;

  if (source !== undefined && lineStarts !== undefined) {
    const s = offsetToLineColumn(lineStarts, safeStart, source.length);
    const e = offsetToLineColumn(lineStarts, safeEnd, source.length);
    return {
      description: { text: descriptionText },
      artifactChanges: [
        {
          artifactLocation: { uri },
          replacements: [
            {
              deletedRegion: {
                startLine: s.line,
                startColumn: s.column,
                endLine: e.line,
                endColumn: e.column,
                charOffset: safeStart,
                charLength: safeEnd - safeStart,
              },
              insertedContent: { text: edit.text },
            },
          ],
        },
      ],
    };
  }
  return {
    description: { text: descriptionText },
    artifactChanges: [
      {
        artifactLocation: { uri },
        replacements: [
          {
            deletedRegion: {
              charOffset: safeStart,
              charLength: safeEnd - safeStart,
            },
            insertedContent: { text: edit.text },
          },
        ],
      },
    ],
  };
}

function convertFixesAndSuggestions(
  uri: string,
  fix: EslintEditInfo | undefined,
  suggestions: readonly EslintSuggestionInfo[] | undefined,
  source: string | undefined,
  lineStarts: readonly number[] | undefined,
): SarifFix[] | undefined {
  const out: SarifFix[] = [];
  if (fix && Array.isArray(fix.range) && fix.range.length >= 2) {
    out.push(editToSarifFix(uri, fix, 'Apply ESLint autofix', source, lineStarts));
  }
  if (Array.isArray(suggestions)) {
    for (const sug of suggestions) {
      if (sug?.fix && Array.isArray(sug.fix.range) && sug.fix.range.length >= 2) {
        out.push(editToSarifFix(uri, sug.fix, sug.desc || 'Apply ESLint suggestion', source, lineStarts));
      }
    }
  }
  return out.length > 0 ? out : undefined;
}

export function severityToSarifLevel(severity: 0 | 1 | 2, fatal?: boolean): SarifLevel {
  if (fatal || severity === 2) return 'error';
  if (severity === 1) return 'warning';
  return 'none';
}

function extractValidHttpHelpUri(rawUrl: string | undefined): string | undefined {
  if (!rawUrl || typeof rawUrl !== 'string') return undefined;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
  } catch {
    // Reject relative or invalid URIs per OASIS SARIF 2.1.0 §3.49.12
  }
  return undefined;
}

function extractSecuritySeverity(meta: EslintRuleMetaData | undefined): string | undefined {
  const raw = meta?.['security-severity'] ?? meta?.docs?.['security-severity'];
  if (raw === undefined || raw === null) return undefined;
  const num = typeof raw === 'number' ? raw : Number(String(raw).trim());
  if (!Number.isFinite(num) || num < 0 || num > 10) return undefined;
  return String(raw).trim();
}

export function ruleMetaToDescriptor(
  ruleId: string,
  meta: EslintRuleMetaData | undefined,
  defaultLevel: SarifLevel,
): SarifReportingDescriptor {
  const desc: SarifReportingDescriptor = {
    id: ruleId,
    defaultConfiguration: { level: defaultLevel },
  };
  if (meta?.docs?.description) {
    desc.shortDescription = { text: meta.docs.description };
  }
  const helpUri = extractValidHttpHelpUri(meta?.docs?.url);
  if (helpUri) {
    desc.helpUri = helpUri;
  }
  const tags: string[] = [];
  if (meta?.type) tags.push(meta.type);
  if (meta?.docs?.category) tags.push(meta.docs.category);
  const secSev = extractSecuritySeverity(meta);
  if (tags.length > 0 || meta?.deprecated || secSev !== undefined) {
    desc.properties = {
      ...(tags.length > 0 ? { tags } : {}),
      ...(meta?.deprecated ? { deprecated: true } : {}),
      ...(secSev !== undefined ? { 'security-severity': secSev } : {}),
    };
  }
  return desc;
}

export function lookupOwnRuleMeta(
  rulesMeta: Record<string, EslintRuleMetaData | undefined> | undefined,
  ruleId: string,
): EslintRuleMetaData | undefined {
  if (!rulesMeta || typeof rulesMeta !== 'object') return undefined;
  return Object.hasOwn(rulesMeta, ruleId) ? rulesMeta[ruleId] : undefined;
}

export function resolveEffectiveRuleId(msg: EslintLintMessage): string {
  return msg.ruleId ?? (msg.fatal ? PARSE_ERROR_RULE_ID : 'eslint/general');
}

function toValidPositiveInt(val: number | undefined): number | undefined {
  return typeof val === 'number' && Number.isInteger(val) && val >= 1 ? val : undefined;
}

export function convertMessageToSarifResult(
  msg: EslintLintMessage,
  uri: string,
  ruleIndex: number,
  source: string | undefined,
  lineStarts: readonly number[] | undefined,
  isSuppressedList: boolean,
): SarifResult {
  const ruleId = resolveEffectiveRuleId(msg);
  const level = severityToSarifLevel(msg.severity, msg.fatal);
  const startLine = toValidPositiveInt(msg.line);
  const startColumn = startLine !== undefined ? toValidPositiveInt(msg.column) : undefined;
  const rawEndLine = toValidPositiveInt(msg.endLine);
  const endLine = rawEndLine !== undefined && startLine !== undefined && rawEndLine >= startLine ? rawEndLine : undefined;
  const sameLine = !endLine || !startLine || endLine === startLine;
  const rawEndCol = toValidPositiveInt(msg.endColumn);
  const endColumn =
    startLine !== undefined &&
    rawEndCol !== undefined &&
    (!sameLine || !startColumn || rawEndCol >= startColumn)
      ? rawEndCol
      : undefined;

  const lineSnippet = getSourceLine(source, lineStarts, startLine);
  const fpBasis = lineSnippet ?? `${uri}:${startLine ?? 0}:${msg.message}`;
  const fp = computeLineFingerprint({ lineContent: fpBasis, ruleId });

  let suppressions: SarifSuppression[] | undefined;
  if (msg.suppressions && msg.suppressions.length > 0) {
    suppressions = msg.suppressions.map((s) => ({
      kind: s.kind === 'external' ? 'external' : 'inSource',
      status: 'accepted',
      ...(s.justification ? { justification: s.justification } : {}),
    }));
  } else if (isSuppressedList) {
    suppressions = [{ kind: 'inSource', status: 'accepted' }];
  }

  const fixes = convertFixesAndSuggestions(uri, msg.fix, msg.suggestions, source, lineStarts);

  const result: SarifResult = {
    ruleId,
    ruleIndex,
    level,
    message: { text: msg.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri },
          ...(startLine !== undefined
            ? {
                region: {
                  startLine,
                  ...(startColumn !== undefined ? { startColumn } : {}),
                  ...(endLine !== undefined ? { endLine } : {}),
                  ...(endColumn !== undefined ? { endColumn } : {}),
                  ...(lineSnippet !== undefined ? { snippet: { text: lineSnippet } } : {}),
                },
              }
            : {}),
        },
      },
    ],
    partialFingerprints: { primaryLocationLineHash: fp },
    ...(suppressions ? { suppressions } : {}),
    ...(fixes ? { fixes } : {}),
    ...(msg.messageId ? { properties: { messageId: msg.messageId } } : {}),
  };
  return result;
}

export function buildSarifFromEslint(
  results: readonly EslintLintResult[],
  options: FormatSarifOptions = {},
): SarifLog {
  const cwd = options.cwd ?? process.cwd();
  const envIgnoreSuppressed = /^(true|1)$/i.test(process.env['SARIF_ESLINT_IGNORE_SUPPRESSED'] ?? '');
  const envEmbed = process.env['SARIF_ESLINT_EMBED'];
  const includeSuppressed = options.includeSuppressed ?? !envIgnoreSuppressed;
  const embedSnippets = envEmbed !== undefined ? !/^(false|0)$/i.test(envEmbed) : true;
  const rulesMap = new Map<string, SarifReportingDescriptor>();
  const ruleIndexMap = new Map<string, number>();
  const sarifResults: SarifResult[] = [];
  let hasFatal = false;

  const ensureRule = (ruleId: string, level: SarifLevel): number => {
    const existing = ruleIndexMap.get(ruleId);
    if (existing !== undefined) return existing;
    const idx = rulesMap.size;
    ruleIndexMap.set(ruleId, idx);
    rulesMap.set(ruleId, ruleMetaToDescriptor(ruleId, lookupOwnRuleMeta(options.rulesMeta, ruleId), level));
    return idx;
  };

  for (const fileRes of results) {
    const uri = normalizeEslintArtifactUri(fileRes.filePath, cwd);
    let resolvedSource = fileRes.source;
    if (!embedSnippets) {
      resolvedSource = undefined;
    } else if (resolvedSource === undefined && (options.readSourceFromDisk ?? true)) {
      resolvedSource = safeReadTextSource(fileRes.filePath);
    }
    const lineStarts = resolvedSource !== undefined ? buildLineStarts(resolvedSource) : undefined;
    if ((fileRes.fatalErrorCount ?? 0) > 0) hasFatal = true;

    for (const msg of fileRes.messages) {
      if (msg.fatal) hasFatal = true;
      const ruleId = resolveEffectiveRuleId(msg);
      const level = severityToSarifLevel(msg.severity, msg.fatal);
      const rIdx = ensureRule(ruleId, level);
      sarifResults.push(convertMessageToSarifResult(msg, uri, rIdx, resolvedSource, lineStarts, false));
    }

    if (includeSuppressed && fileRes.suppressedMessages) {
      for (const msg of fileRes.suppressedMessages) {
        const ruleId = resolveEffectiveRuleId(msg);
        const level = severityToSarifLevel(msg.severity, msg.fatal);
        const rIdx = ensureRule(ruleId, level);
        sarifResults.push(convertMessageToSarifResult(msg, uri, rIdx, resolvedSource, lineStarts, true));
      }
    }
  }

  return {
    $schema: SARIF_SCHEMA_URL,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: options.toolName ?? 'ESLint',
            ...(options.toolVersion ? { version: options.toolVersion } : {}),
            informationUri: options.informationUri ?? 'https://eslint.org',
            rules: Array.from(rulesMap.values()),
          },
        },
        invocations: [{ executionSuccessful: !hasFatal }],
        results: sarifResults,
      },
    ],
  };
}

export function renderEslintSarifStepSummary(log: SarifLog): string {
  const run = log.runs[0];
  const results = run?.results ?? [];
  const errors = results.filter((r) => r.level === 'error' && !r.suppressions?.length).length;
  const warnings = results.filter((r) => r.level === 'warning' && !r.suppressions?.length).length;
  const suppressed = results.filter((r) => (r.suppressions?.length ?? 0) > 0).length;
  return [
    '<!-- vovanmix-oss:eslint-sarif-next -->',
    '### ESLint SARIF 2.1.0 Summary (`eslint-sarif-next`)',
    '',
    '| Errors | Warnings | Suppressed | Total SARIF Results |',
    '| ---: | ---: | ---: | ---: |',
    `| ${errors} | ${warnings} | ${suppressed} | ${results.length} |`,
    '',
  ].join('\n');
}

/**
 * Default export matching ESLint v8, v9, and v10 Formatter signature:
 * `formatter(results, context)` -> SARIF JSON string.
 */
export default function eslintSarifFormatter(
  results: readonly EslintLintResult[],
  context?: EslintFormatterContext,
): string {
  const compact = /^(true|1)$/i.test(process.env['SARIF_ESLINT_COMPACT'] ?? '');
  const log = buildSarifFromEslint(results, {
    cwd: context?.cwd,
    rulesMeta: context?.rulesMeta,
  });
  const summaryPath = process.env['GITHUB_STEP_SUMMARY'];
  if (summaryPath) {
    try {
      writeFileSync(summaryPath, renderEslintSarifStepSummary(log), { encoding: 'utf8', flag: 'a' });
    } catch {
      // ignore summary write errors in restricted sandboxes
    }
  }
  return compact ? JSON.stringify(log) : JSON.stringify(log, null, 2);
}
