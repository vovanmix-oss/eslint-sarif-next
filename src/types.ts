export interface EslintEditInfo {
  range: readonly [number, number];
  text: string;
}

export interface EslintSuggestionInfo {
  desc: string;
  messageId?: string;
  fix: EslintEditInfo;
}

export interface EslintSuppressionInfo {
  kind: string;
  justification: string;
}

export interface EslintLintMessage {
  ruleId: string | null;
  severity: 0 | 1 | 2;
  message: string;
  line?: number;
  column?: number;
  endLine?: number;
  endColumn?: number;
  nodeType?: string;
  messageId?: string;
  fatal?: boolean;
  fix?: EslintEditInfo;
  suggestions?: EslintSuggestionInfo[];
  suppressions?: EslintSuppressionInfo[];
}

export interface EslintLintResult {
  filePath: string;
  messages: EslintLintMessage[];
  suppressedMessages?: EslintLintMessage[];
  errorCount: number;
  fatalErrorCount?: number;
  warningCount: number;
  fixableErrorCount?: number;
  fixableWarningCount?: number;
  source?: string;
}

export interface EslintRuleMetaData {
  type?: 'problem' | 'suggestion' | 'layout';
  docs?: {
    description?: string;
    category?: string;
    recommended?: boolean | string;
    url?: string;
    'security-severity'?: string | number;
  };
  deprecated?: boolean;
  'security-severity'?: string | number;
}

export interface EslintFormatterContext {
  cwd?: string;
  rulesMeta?: Record<string, EslintRuleMetaData | undefined>;
}

export interface FormatSarifOptions extends EslintFormatterContext {
  toolName?: string;
  toolVersion?: string;
  informationUri?: string;
  includeSuppressed?: boolean;
  /** Lazily read UTF-8 text source files from disk when ESLint omits `result.source` so fingerprints stay line-shift-stable. */
  readSourceFromDisk?: boolean;
  pretty?: boolean;
}
