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
export { formatText, formatJson, formatSarif, formatGithub } from './reporters.js';
export type { TextReporterOptions } from './reporters.js';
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
} from './types.js';
export { SPEC_URL } from './spec.js';

export {
  RpcFeeVersionMatrixTester,
  analyzeTomlRequirements,
  renderFeeVersionJson,
  renderFeeVersionMarkdown,
  FEE_PERCENTILES,
} from './horizon/rpcFeeVersionTester.js';
export type {
  FeeDistributionSummary,
  FeePercentile,
  FeeStatsSummary,
  RpcFeeVersionMatrixReport,
  RpcFeeVersionTesterOptions,
  RpcMatrixIssue,
  RpcMatrixIssueKind,
  RpcMatrixRunOptions,
  RpcProviderReport,
  RpcProviderSource,
  VersionFieldStyle,
  VersionInfoSummary,
} from './horizon/rpcFeeVersionTester.js';

export {
  HorizonEffectsWatchdog,
  IncidentWebhookDispatcher,
  FileCursorStore,
  MemoryCursorStore,
  collectPrivilegedAccounts,
  classifyEffect,
} from './horizon/effectsWatchdog.js';
export type {
  EffectSeverity,
  EffectsCursorStore,
  HorizonEffect,
  HorizonEffectsWatchResult,
  HorizonEffectsWatchdogOptions,
  IncidentAlertEvent,
  IncidentWebhookDispatcherOptions,
  PrivilegedAccount,
  WatchError,
} from './horizon/effectsWatchdog.js';

export {
  FriendbotSandboxHarness,
  MainnetSafetyGuardError,
  SANDBOX_NETWORKS,
  assertNonMainnet,
  buildSandboxStellarToml,
  resolveSandboxNetwork,
} from './horizon/friendbotSandbox.js';
export type {
  FriendbotSandboxOptions,
  ProvisionOptions,
  SandboxNetwork,
  SandboxNetworkConfig,
  SandboxProvisionResult,
  SandboxTeardownResult,
} from './horizon/friendbotSandbox.js';

export { LedgerHashChainVerifier, RecordMarkingError } from './horizon/ledgerHashChainVerifier.js';
export type {
  LedgerChainInput,
  LedgerChainIssue,
  LedgerChainIssueKind,
  LedgerChainReport,
  LedgerChainVerifyOptions,
} from './horizon/ledgerHashChainVerifier.js';
