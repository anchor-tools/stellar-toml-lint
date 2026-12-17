/**
 * Public API for stellar-toml-lint.
 *
 * @example
 * ```ts
 * import { lint, formatText } from 'stellar-toml-lint';
 *
 * const result = lint(await readFile('stellar.toml', 'utf8'));
 * if (!result.ok) console.error(formatText(result));
 * ```
 */
export { lint, lintDomain } from './lint.js';
export { allRules, ruleIds } from './rules/index.js';
export { formatText, formatJson, formatSarif, formatGithub, formatJunit } from './reporters.js';
export type { TextReporterOptions } from './reporters.js';
export { probeTls } from './tls.js';
export type { TlsProbe } from './tls.js';
export type {
  Diagnostic,
  LintOptions,
  LintResult,
  Position,
  Rule,
  RuleCategory,
  RuleContext,
  RuleOverrides,
  Severity,
  TlsSession,
} from './types.js';
export { SPEC_URL } from './spec.js';
export { FeeBumpEnvelopeAuditor, auditFeeBumpEnvelope } from './horizon/feeBumpAuditor.js';
export type {
  FeeBumpAuditOptions,
  FeeBumpAuditResult,
  FeeBumpDecodedEnvelope,
  FeeBumpFinding,
  SignatureSummary,
} from './horizon/feeBumpAuditor.js';
export {
  OrderbookLiquidityAnalyzer,
  analyzeOrderbookSnapshot,
  auditOrderbook,
} from './horizon/orderbookAnalyzer.js';
export type {
  AssetLiquidityReport,
  LiquidityHealth,
  OrderbookAnalyzerOptions,
  OrderbookAuditReport,
  OrderbookFinding,
  OrderbookLevel,
  OrderbookQuoteAsset,
  OrderbookSnapshot,
} from './horizon/orderbookAnalyzer.js';
export { AsyncTxSubmissionVerifier, MockHorizonAsyncSimulator } from './horizon/asyncTxVerifier.js';
export type {
  AsyncSubmissionResponse,
  AsyncSubmissionStatus,
  DecodedOperationResult,
  DecodedTransactionResult,
  HorizonAsyncSupport,
  PollOptions,
  PollOutcome,
  PollState,
  SubmissionDecision,
} from './horizon/asyncTxVerifier.js';
export {
  StellarCoreConfigAuditor,
  auditStellarCoreConfig,
  redactCoreConfigSecrets,
} from './horizon/stellarCoreConfigAuditor.js';
export type {
  CoreConfigAuditOptions,
  CoreConfigAuditReport,
  CoreConfigFinding,
  CoreConfigParityReport,
} from './horizon/stellarCoreConfigAuditor.js';
