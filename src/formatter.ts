import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import {
  SARIF_SCHEMA_URL,
  computeLineFingerprint,
  normalizeArtifactUri,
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
  FormatSarifOptions,
} from './types.js';

const PARSE_ERROR_RULE_ID = 'eslint/fatal-parse-error';

function buildLineStarts(source: string): number[] {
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
  const clamped = Math.max(0, Math.min(offset, sourceLength));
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

function getSourceLine(source: string | undefined, lineStarts: readonly number[] | undefined, line1: number | undefined): string | undefined {
  if (!source || !lineStarts || !line1 || line1 < 1 || line1 > lineStarts.length) {
    return undefined;
  }
  const start = lineStarts[line1 - 1] ?? 0;
  const nextStart = line1 < lineStarts.length ? (lineStarts[line1] ?? source.length) : source.length;
  return source.slice(start, nextStart).replace(/\r?\n$/, '');
}

function convertFix(
  uri: string,
  fix: EslintEditInfo | undefined,
  source: string | undefined,
  lineStarts: readonly number[] | undefined,
): SarifFix[] | undefined {
  if (!fix) return undefined;
  const [startOff, endOff] = fix.range;
  if (source !== undefined && lineStarts !== undefined) {
    const s = offsetToLineColumn(lineStarts, startOff, source.length);
    const e = offsetToLineColumn(lineStarts, endOff, source.length);
    return [
      {
        description: { text: 'Apply ESLint autofix' },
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
                  charOffset: Math.max(0, startOff),
                  charLength: Math.max(0, endOff - Math.max(0, startOff)),
                },
                insertedContent: { text: fix.text },
              },
            ],
          },
        ],
      },
    ];
  }
  return [
    {
      description: { text: 'Apply ESLint autofix' },
      artifactChanges: [
        {
          artifactLocation: { uri },
          replacements: [
            {
              deletedRegion: {
                charOffset: Math.max(0, startOff),
                charLength: Math.max(0, endOff - Math.max(0, startOff)),
              },
              insertedContent: { text: fix.text },
            },
          ],
        },
      ],
    },
  ];
}

export function severityToSarifLevel(severity: 0 | 1 | 2, fatal?: boolean): SarifLevel {
  if (fatal || severity === 2) return 'error';
  if (severity === 1) return 'warning';
  return 'none';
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
  if (meta?.docs?.url) {
    desc.helpUri = meta.docs.url;
  }
  const tags: string[] = [];
  if (meta?.type) tags.push(meta.type);
  if (meta?.docs?.category) tags.push(meta.docs.category);
  if (tags.length > 0 || meta?.deprecated) {
    desc.properties = {
      ...(tags.length > 0 ? { tags } : {}),
      ...(meta?.deprecated ? { deprecated: true } : {}),
    };
  }
  return desc;
}

export function convertMessageToSarifResult(
  msg: EslintLintMessage,
  uri: string,
  ruleIndex: number,
  source: string | undefined,
  lineStarts: readonly number[] | undefined,
  isSuppressedList: boolean,
): SarifResult {
  const ruleId = msg.ruleId ?? (msg.fatal ? PARSE_ERROR_RULE_ID : 'eslint/general');
  const level = severityToSarifLevel(msg.severity, msg.fatal);
  const startLine = msg.line && msg.line >= 1 ? msg.line : undefined;
  const startColumn = msg.column && msg.column >= 1 ? msg.column : undefined;
  const endLine = msg.endLine && startLine && msg.endLine >= startLine ? msg.endLine : undefined;
  const sameLine = !endLine || !startLine || endLine === startLine;
  const endColumn =
    msg.endColumn && msg.endColumn >= 1 && (!sameLine || !startColumn || msg.endColumn >= startColumn)
      ? msg.endColumn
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

  const fixes = convertFix(uri, msg.fix, source, lineStarts);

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
    rulesMap.set(ruleId, ruleMetaToDescriptor(ruleId, options.rulesMeta?.[ruleId], level));
    return idx;
  };

  for (const fileRes of results) {
    const uri = normalizeArtifactUri(fileRes.filePath, cwd);
    let resolvedSource = fileRes.source;
    if (!embedSnippets) {
      resolvedSource = undefined;
    } else if (resolvedSource === undefined && (options.readSourceFromDisk ?? true) && fileRes.filePath && existsSync(fileRes.filePath)) {
      try {
        resolvedSource = readFileSync(fileRes.filePath, 'utf8');
      } catch {
        resolvedSource = undefined;
      }
    }
    const lineStarts = resolvedSource !== undefined ? buildLineStarts(resolvedSource) : undefined;
    if ((fileRes.fatalErrorCount ?? 0) > 0) hasFatal = true;

    for (const msg of fileRes.messages) {
      if (msg.fatal) hasFatal = true;
      const ruleId = msg.ruleId ?? (msg.fatal ? PARSE_ERROR_RULE_ID : 'eslint/general');
      const level = severityToSarifLevel(msg.severity, msg.fatal);
      const rIdx = ensureRule(ruleId, level);
      sarifResults.push(convertMessageToSarifResult(msg, uri, rIdx, resolvedSource, lineStarts, false));
    }

    if (includeSuppressed && fileRes.suppressedMessages) {
      for (const msg of fileRes.suppressedMessages) {
        const ruleId = msg.ruleId ?? 'eslint/general';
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

/**
 * Default export matching ESLint v8, v9, and v10 Formatter signature:
 * `formatter(results, context)` -> SARIF JSON string.
 */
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
