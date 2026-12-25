#!/usr/bin/env node
/**
 * Command line entry point.
 *
 * Argument parsing is hand-rolled rather than pulled from a library: the flag
 * set is small and stable, and a linter that anchors run in CI benefits from a
 * dependency tree small enough to audit by eye.
 */
import { mkdir, readFile, readdir, stat, writeFile } from 'node:fs/promises';
import { parse as parseToml } from 'smol-toml';
import { createReadStream, existsSync, readFileSync, statSync, watch } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import process from 'node:process';
import { COMPLIANCE_COMMANDS, COMPLIANCE_USAGE, runComplianceCommand } from './compliance/cli.js';
import {
  HorizonEffectsWatchdog,
  FileCursorStore,
  IncidentWebhookDispatcher as EffectsIncidentWebhookDispatcher,
} from './horizon/effectsWatchdog.js';
import {
  FriendbotSandboxHarness,
  MainnetSafetyGuardError,
  resolveSandboxNetwork,
} from './horizon/friendbotSandbox.js';
import { LedgerHashChainVerifier } from './horizon/ledgerHashChainVerifier.js';
import { BunCompatibilityVerifier, renderBunReport } from './runtime/bunVerifier.js';
import { TerraformHclGenerator, type TerraformCloudProvider } from './generators/terraformHcl.js';
import { JsonRpcLintServer } from './rpc/jsonRpcServer.js';
import { ApiCollectionExporter, type CollectionFormat } from './generators/apiCollection.js';
import { MobileDeepLinkVerifier } from './network/mobileDeepLinkVerifier.js';
import { TomlTimelineForensics, type TimelineFormat } from './analytics/timelineForensics.js';
import {
  DifferentialPrivacyAggregator,
  formatPrivateReportText,
  type AnchorTelemetryRecord,
} from './analytics/differentialPrivacy.js';
import {
  RpcFeeVersionMatrixTester,
  renderFeeVersionJson,
  renderFeeVersionMarkdown,
} from './horizon/rpcFeeVersionTester.js';
import { AUDIT_COMMANDS, runAuditCommand } from './horizon/auditCommands.js';
import { CONFIG_FILENAME, assertKnownRule, loadConfig, parseConfig } from './config.js';
import { Sep11TxrepEngine } from './protocols/sep11Txrep.js';
import {
  IncrementalLintCache,
  computeContentHash,
  computeConfigHash,
  computeMetadataHash,
  isCacheBypassed,
  DEFAULT_CACHE_LOCATION,
  DEFAULT_CACHE_STRATEGY,
  type CacheStrategy,
} from './cli/lintCache.js';
import {
  MonorepoWorkspaceDiscovery,
  formatWorkspaceSummaryTable,
  type WorkspaceDiscoveryResult,
} from './cli/workspaceDiscovery.js';
import { loadPluginRules } from './engine/ruleLoader.js';
import { lint, lintDomain, finalize, followTomlPointers } from './lint.js';
import { checkNetworkAccounts } from './network-checks.js';
import { K8sIngressCertManagerAuditor } from './gitops/k8sIngressAuditor.js';
import { ASSET_CACHE_ENV, createAssetCacheFetch } from './gitops/ciAssetCache.js';
import {
  CiMatrixWorkflowGenerator,
  type CiMatrixWorkflowOptions,
} from './gitops/ciWorkflowGenerator.js';
import {
  checkNetworkIsolation,
  parseCiMatrix,
  resolveCiEnvironment,
} from './gitops/ciEnvironments.js';
import {
  buildCiReport,
  formatCiSarif,
  isCiEnvironmentReport,
  type CiEnvironmentReport,
} from './gitops/ciSarif.js';
import { formatCiScorecard, formatEnvironmentScorecard } from './gitops/ciScorecard.js';
import { VaultSecretEngineVerifier } from './gitops/vaultVerifier.js';
import { checkCorsPreflight } from './network/cors-preflight.js';
import { HarReplayEngine } from './network/harReplay.js';
import { TomlInitWizard, isWizardProfile, WIZARD_PROFILES } from './init/wizard.js';
import {
  ObservabilityDashboardGenerator,
  isDashboardTarget,
  DASHBOARD_TARGETS,
} from './generators/observabilityDashboards.js';
import {
  TypedConfigSchemaExporter,
  isSchemaFormat,
  SCHEMA_FORMATS,
} from './generators/typedConfigSchema.js';
import {
  formatCheckstyle,
  formatGithub,
  formatHtml,
  formatJournald,
  formatJson,
  formatJunit,
  formatMarkdown,
  formatNdjson,
  formatSarif,
  formatSummary,
  formatSyslog,
  formatTableJson,
  formatText,
  formatUnixErrorformat,
} from './reporters.js';
import {
  formatAccessible,
  formatAccessibleBrief,
  formatAccessibleSummary,
} from './reporters/accessible.js';
import { applyFixes } from './fix.js';
import { RuleExplainer } from './cli/ruleExplainer.js';
import {
  INTERACTIVE_TTY_GUIDANCE,
  InteractiveFixReviewer,
  assertInteractiveTTY,
} from './cli/interactiveFixReviewer.js';
import { RULE_CATEGORIES } from './cli/modernCompletions.js';
import { expandGlob, hasMagic } from './glob.js';
import {
  PolicyEffectivenessAnalyzer,
  renderDirectives,
  renderProfile,
  renderTrace,
  type ConfigLayer,
  type PolicyPackRules,
} from './analytics/policyEffectiveness.js';
import {
  ComplianceControlMapper,
  FRAMEWORKS,
  parseFrameworks,
  renderCompliancePacket,
  sha256Hex,
  type AuditCheckResult,
  type EvidenceDiagnostic,
  type Framework,
} from './analytics/complianceControlMapper.js';
import {
  CdnCacheCoherenceDetector,
  assertProbeUrl,
  renderCdnReport,
  type CdnProbeTarget,
} from './resilience/cdnCoherenceDetector.js';
import {
  DEFAULT_DOH_ENDPOINTS,
  SplitHorizonDnsChecker,
  createDohResolver,
  createSystemResolver,
  extractHosts,
  renderSplitHorizonReport,
  type DnsResolver,
  type HostRef,
} from './resilience/splitHorizonDnsChecker.js';
import { checkDisplayDecimals, rpcUrlFor } from './rules/display-decimals-audit.js';
import { checkHorizon } from './rules/horizon-check.js';
import { checkSep38 } from './rules/sep38-endpoints.js';
import { checkRegulatedIssuerFlags } from './rules/currencies.js';
import { checkContracts } from './rules/soroban.js';
import { auditTomlAuthTree } from './soroban/auth-tree-simulator.js';
import { auditTomlEvents } from './soroban/eventVerifier.js';
import { AuthTreeSimulator, renderAuthTreeReport } from './soroban/authTreeSimulator.js';
import { analyzeWasmMemory, renderMemoryHazardReport } from './soroban/wasmMemoryAnalyzer.js';
import {
  auditSignatureReplay,
  renderSignatureReplayReport,
} from './soroban/signatureReplayAuditor.js';
import {
  contractTargetsOf,
  ledgersToDays,
  SorobanTtlAuditor,
  ttlThresholdsOf,
} from './soroban/ttlAuditor.js';
import { checkSep6 } from './cross-sep/sep6.js';
import { checkSep10Replay } from './protocols/sep10-replay.js';
import { checkSep10ClientDomain } from './protocols/sep10-client-domain.js';
import { auditQuoteBinding } from './protocols/quote-binding-auditor.js';
import { auditKycStateMachines, renderKycDiagram } from './protocols/kycTierAuditor.js';
import {
  ClawbackAuditTrailGenerator,
  DEFAULT_HORIZON,
  parseAsset,
  renderClawbackJson,
  renderClawbackMarkdown,
} from './protocols/clawbackAuditGenerator.js';
import { validateUnicode } from './cst/unicodeValidator.js';
import { sortCanonical } from './cst/canonicalSortCodemod.js';
import {
  renderSemanticDiff,
  renderSemanticDiffJson,
  SemanticTomlDiffer,
} from './cst/semanticDiffer.js';
import { SchemaMigrationCodemod } from './cst/migrationCodemod.js';
import type { MigrationOptions } from './cst/migrationCodemod.js';
import { MIGRATION_RULES } from './cst/codemodRules/index.js';
import { OrphanedKeyScanner, pruneOrphans } from './cst/orphanedKeyScanner.js';
import type { OrphanFinding, OrphanScanOptions, PruneAction } from './cst/orphanedKeyScanner.js';
import { formatUnifiedDiff } from './line-diff.js';
import {
  auditConsumerProtection,
  renderScorecard,
} from './protocols/consumerProtectionVerifier.js';
import { auditSep30Recovery } from './protocols/sep30Verifier.js';
import { renderSep29Report, verifySep29Domain } from './protocols/sep29Verifier.js';
import { renderSep46Report, validateSep46ContractMeta } from './protocols/sep46MetaValidator.js';
import { renderSep47Report, verifySep47 } from './protocols/sep47Verifier.js';
import { Sep48AbiComparator, renderSep48Diff } from './protocols/sep48AbiComparator.js';
import { auditSep50Nft, renderSep50Report } from './protocols/sep50NftAuditor.js';
import {
  auditMultiTokenBatch,
  renderMultiTokenBatchReport,
} from './protocols/multiTokenBatchValidator.js';
import {
  Sep9FieldValidator,
  buildSep9JsonSchema,
  renderSep9Report,
} from './protocols/sep9FieldValidator.js';
import {
  Sep5DerivationVerifier,
  parseSep5Path,
  renderSep5Report,
} from './protocols/sep5Verifier.js';
import {
  Sep40OracleValidator,
  decodeSep40ContractSpec,
  renderSep40Report,
  validateSep40Feed,
  type Sep40FeedSnapshot,
  type Sep40ValidationReport,
} from './protocols/sep40OracleValidator.js';
import {
  HtlcSafetyVerifier,
  renderHtlcReport,
  type HtlcAccountSnapshot,
} from './classic/htlcSafetyVerifier.js';
import {
  PreAuthTxAuditor,
  fetchAccountForPreAuthAudit,
  parsePreAuthAccountSnapshot,
  renderPreAuthReport,
  type PreSignedEnvelopeInput,
} from './classic/preAuthTxAuditor.js';
import { verifyPromotions } from './protocols/promotionalPricingVerifier.js';
import { verifySep38Volatility } from './protocols/sep38CircuitBreaker.js';
import { auditSep38QuoteDiscrepancies } from './protocols/sep38Discrepancy.js';
import { auditSep6Polling } from './protocols/sep6Polling.js';
import { auditSep10Jwt } from './protocols/sep10JwtAuditor.js';
import { testSep12FileUploads } from './protocols/sep12FileUpload.js';
import { verifyFederationSrv } from './protocols/federationSrvVerifier.js';
import {
  renderSep31Sep12Report,
  Sep31Sep12ConsistencyEngine,
} from './protocols/sep31Sep12Consistency.js';
import { auditEsgDisclosures, renderEsgReport } from './protocols/esgComplianceVerifier.js';
import {
  auditSep10NetworkIsolation,
  renderSep10IsolationReport,
} from './protocols/sep10Isolation.js';
import type { StellarNetwork } from './protocols/sep10Isolation.js';
import { auditSep24WebviewSecurity, renderSep24SecurityReport } from './protocols/sep24Security.js';
import { auditSep24Refunds, renderSep24RefundReport } from './protocols/sep24RefundAuditor.js';
import {
  renderSep38DeliveryReport,
  verifySep38DeliveryMethods,
} from './protocols/sep38Delivery.js';
import { verifyPorFeeds } from './bridges/chainlinkPorVerifier.js';
import { verifySolanaBridges } from './bridges/solanaEscrowVerifier.js';
import { auditErc4626Vaults } from './bridges/erc4626VaultAuditor.js';
import {
  WormholeVaaAuditor,
  parseGuardianSet,
  renderVaaReport,
} from './bridges/wormholeVaaAuditor.js';
import { benchmarkBridgeLatency, renderLatencyReport } from './bridges/latencyBenchmark.js';
import { auditBridgeReplays } from './bridges/eventReplayDetector.js';
import { verifyBankAttestations } from './bridges/bankAttestationVerifier.js';
import { auditBurnRedemptions, renderBurnReport } from './bridges/proofOfBurnValidator.js';
import { auditTlsCiphers, renderCipherReport } from './security/tlsCipherAuditor.js';
import { auditHsts, renderHstsBadges } from './security/hstsVerifier.js';
import { auditEmergencyPause } from './bridges/emergencyPauseValidator.js';
import { auditBridgeQuorum } from './bridges/bridgeQuorumAuditor.js';
import { checkCollateralGovernance } from './security/collateral-governance.js';
import { auditCors, renderCorsReport } from './security/corsAuditor.js';
import { auditAssetSecurity, renderMimeReport } from './security/mimeScanner.js';
import { auditClickjacking, renderClickjackingReport } from './security/clickjackingAuditor.js';
import { auditKeySeparation, renderKeySeparationReport } from './security/keySeparationAuditor.js';
import { checkHistoryPublish } from './history/publish-validator.js';
import { checkDnsIntegrity } from './security/dns-integrity.js';
import {
  scanSubdomainTakeover,
  renderTakeoverReport,
  takeoverDiagnostics,
} from './security/subdomainScanner.js';
import { scanSecrets, renderSecretReport } from './security/secretDetector.js';
import { scanSsrf, renderSsrfReport, ssrfDiagnostics } from './security/ssrfScanner.js';
import { StructuralRefactoringEngine, renderRefactorSummary } from './cst/structuralRefactoring.js';
import { checkOverlayPeers } from './overlay/crawler.js';
import { ArchiveGpgVerifier } from './overlay/archiveGpgVerifier.js';
import { QuorumSetIntersectionAuditor } from './overlay/quorumIntersectionAuditor.js';
import { ScpBallotTracer } from './overlay/scpBallotTracer.js';
import { ArchiveProgressionVerifier } from './overlay/archiveProgressionVerifier.js';
import { GeographicDiversityScorer } from './overlay/diversityScorer.js';
import { parseValidatorEndpoints } from './overlay/handshakeTester.js';
import {
  FloodPropagationVerifier,
  parseBurstProfile,
  renderFloodPolicyReport,
  type OverlayExchange,
  type SubmissionEvent,
} from './overlay/floodVerifier.js';
import {
  ValidatorKeyRotationVerifier,
  renderKeyRotationReport,
  type KeyRotationAttestation,
  type QuorumPeerConfig,
} from './overlay/keyRotationVerifier.js';
import {
  HEARTBEAT_ERRATIC,
  HEARTBEAT_SUDDEN_CLOSURE,
  HEARTBEAT_UNRESPONSIVE,
  OverlayHeartbeatWatchdog,
  renderHeartbeatReport,
} from './overlay/heartbeatWatchdog.js';
import {
  Tier1QuorumAlignmentVerifier,
  renderTier1AlignmentReport,
} from './overlay/tier1AlignmentVerifier.js';
import { DEFAULT_TIER1_CATALOG, parseTier1Catalog } from './overlay/tier1Catalog.js';
import { OpenTelemetryTraceValidator, renderTraceAuditReport } from './telemetry/traceValidator.js';
import { validateOfflinePwa, renderOfflineReport } from './wasm/swValidator.js';
import { verifyEdgeCompatibility, renderEdgeReport } from './wasm/edgeRuntimeVerifier.js';
import { CrossOriginIsolationAuditor, renderIsolationReport } from './wasm/isolationAuditor.js';
import {
  auditErrorTaxonomyCommand,
  auditTlsCommand,
  calculateUptimeCommand,
  probeSlaCommand,
  verifyMetricsCommand,
  verifyRateHeadersCommand,
} from './telemetry/commands.js';
import { LosslessCstFormatter } from './cst/cstFormatter.js';
import {
  BrowserBoundaryVerifier,
  renderBrowserBoundaryReport,
} from './wasm/browserBoundaryVerifier.js';
import {
  auditFederationSecurity,
  renderFederationSecurityReport,
} from './protocols/federationSecurityTester.js';
import {
  renderReverseFederationReport,
  verifyFederationSync,
} from './protocols/reverseFederationVerifier.js';
import {
  IncidentWebhookDispatcher,
  renderIncidentReport,
  type IncidentChannel,
  type IncidentSeverity,
} from './gitops/incidentDispatcher.js';
import { auditDockerfile, renderContainerReport } from './gitops/containerAuditor.js';
import { IacDeploymentValidator } from './gitops/iacValidator.js';
import { DEFAULT_HORIZON_URL, SponsorshipPoolWatchdog } from './gitops/sponsorshipWatchdog.js';
import {
  PaginationContinuityVerifier,
  renderPaginationReport,
  type PaginationOrder,
} from './resilience/paginationVerifier.js';
import {
  ReproducibleBuildVerifier,
  renderReproducibleReport,
} from './supply-chain/reproducibleBuildVerifier.js';
import {
  MaintenanceModeVerifier,
  renderMaintenanceReport,
} from './resilience/maintenanceModeVerifier.js';
import {
  renderProvenanceReport,
  verifySlsaProvenance,
  type SlsaLevel,
} from './gitops/slsaVerifier.js';
import { validateIvms101Payload } from './compliance/ivms101Validator.js';
import { createPrincipalsKeybaseRule } from './protocols/principalsKeybaseVerifier.js';
import { classifyStrkey } from './protocols/sep23StrkeyValidator.js';
import { createSep39Rule } from './protocols/sep39Verifier.js';
import { allRules, IAC_DEPLOYMENT_RULE } from './rules/index.js';
import { PRESETS, resolvePreset, type PresetName } from './presets.js';
import { generateBadgeSvg, generateShieldsEndpoint } from './generators/badge.js';
import {
  generateAnchorPlatformConfig,
  formatAnchorPlatformYaml,
} from './generators/anchor-platform.js';
import { generateOpenApiSpec } from './generators/openapi.js';
import { generateGraphqlSchema } from './generators/graphql.js';
import { generateProtobuf } from './generators/protobuf.js';
import { generateSdkStubs } from './generators/sdkStubs.js';
import { generateAsyncApi } from './generators/asyncapi.js';
import { generateDiagram, type GraphFormat } from './generators/diagram.js';
import { deliverWebhooks, isSupportedWebhookUrl } from './reporters/webhook.js';
import { runHealthCheck, formatHealthCheckTable } from './health-check.js';
import { runDashboard, supportsDashboard } from './ui/dashboard.js';
import { runClockSkewCli } from './resilience/clockSkewAuditor.js';
import { runIdempotencyCli } from './resilience/idempotencyKeyVerifier.js';
import { runGenerateSbomCli } from './supply-chain/sbomGenerator.js';
import { runSriCli } from './supply-chain/sriVerifier.js';
import { loadPolicy, validatePolicy, evaluatePolicy } from './policy/engine.js';
import { createFixtureFetch } from './mock-fixtures.js';
import { runLspServer } from './lsp/server.js';
import { getTomlJsonSchema } from './schema.js';
import { runCloudKmsSignerCheck, type KmsThresholdLevel } from './gitops/kmsSignerCoordinator.js';
import { formatKmsSignerReport } from './gitops/kmsReport.js';
import { KmsError } from './gitops/kmsTypes.js';
import type { Diagnostic, LintOptions, LintResult, RuleOverrides, RuleContext } from './types.js';
import {
  DriftDetectionError,
  GitOpsDriftDetector,
  liveUrlForDomain,
  renderDriftErrorJson,
  renderDriftJson,
  renderDriftLineDiff,
  renderDriftText,
} from './gitops/driftDetector.js';
import { generateCompletion, isCompletionShell } from './completion.js';
import { WasiSandboxRunner } from './wasm/wasiRunner.js';
import { WasiSandboxError } from './wasm/errors.js';
import { WasmHeapProfiler } from './wasm/heapProfiler.js';
import { auditWasmBinary, renderSimdReport } from './wasm/simdAuditor.js';
import { renderStreamingReport, WasmStreamingVerifier } from './wasm/streamingVerifier.js';
import {
  DirectorySyncVerifier,
  parseDirectoryFeed,
  renderDirectorySyncReport,
} from './protocols/directorySyncVerifier.js';
import { isWasmMemory, wasmRuntime } from './wasm/wasmApi.js';
import {
  runSupplyChainCommand,
  SUPPLY_CHAIN_COMMANDS,
  SUPPLY_CHAIN_USAGE,
} from './supply-chain/cli.js';
import type { SemanticRule } from './engine/semanticRuleEngine.js';
import {
  AuditHistoryWarehouse,
  renderTrendText,
  type TrendWindow,
} from './analytics/auditWarehouse.js';
import { ColumnarAnalyticsExporter, type SqlDialect } from './analytics/columnarExporter.js';
import {
  CsvComplianceExporter,
  parseColumnList,
  type CsvTable,
} from './analytics/csvComplianceExporter.js';
import {
  AccountMergeSimulator,
  parseAccountSnapshot,
  renderMergeReport,
} from './classic/accountMergeSimulator.js';
import {
  AmmDepositWithdrawSimulator,
  parseAmount,
  parsePoolSnapshot,
  renderAmmReport,
  type AmmPoolStateInput,
} from './classic/ammDepositWithdrawSimulator.js';
import {
  BumpSequenceAnalyzer,
  parseEnvelopeFile,
  parseSequence,
  resolveNetworkPassphrase,
  type EnvelopeInput,
} from './classic/bumpSequenceAnalyzer.js';
import {
  BUILTIN_TEMPLATES,
  ReportTemplateEngine,
  TemplateError,
  isBuiltinTemplate,
  renderReportTemplate,
} from './reporters/templateEngine.js';
import {
  EcosystemLeaderboardAggregator,
  type AnchorBatchInput,
  type PillarWeights,
} from './analytics/leaderboardAggregator.js';
import { SignedAttestationEngine } from './analytics/signedAttestation.js';
import {
  Sep1VersionMatrixChecker,
  parseCompareRange,
  renderMatrixMarkdown,
  renderMatrixText,
} from './analytics/sep1VersionMatrix.js';
import { DEFAULT_SNAPSHOT_FILE, DiagnosticSnapshotManager } from './analytics/snapshotManager.js';
import { SourceIndex } from './source-index.js';
import { HttpChaosProxy, parseChaosConfig } from './resilience/chaosProxy.js';
import { TlsZeroRttReplayAuditor, renderZeroRttReport } from './resilience/zeroRttAuditor.js';
import {
  RedirectChainInspector,
  renderRedirectTrace,
} from './resilience/redirectChainInspector.js';
import { HttpFramingVerifier, renderFramingReports } from './resilience/httpFramingVerifier.js';
import { CompressionAuditor, renderCompressionReport } from './resilience/decompressionGuard.js';
import {
  NetworkMismatchError,
  RpcFailoverPool,
  RpcPoolExhaustedError,
  parseRpcPool,
  renderPoolSnapshot,
} from './resilience/rpcFailoverPool.js';

const VERSION = '0.1.0';
const DEFAULT_PATH = 'stellar.toml';

type Format =
  | 'text'
  | 'json'
  | 'ndjson'
  | 'sarif'
  | 'github'
  | 'junit'
  | 'html'
  | 'checkstyle'
  | 'markdown'
  | 'unix'
  | 'table-json'
  | 'syslog'
  | 'journald'
  | 'columnar'
  | 'csv'
  | 'template'
  | 'compliance-matrix';

/** A report template chosen with `--template`, already checked for syntax errors. */
interface ReportTemplate {
  source: string;
  escape?: (value: string) => string;
}

interface Cli {
  snapshot?: string;
  updateSnapshots?: boolean;
  noSuggestions?: boolean;
  /** `--framework`: the control frameworks `--format compliance-matrix` covers. */
  framework?: Framework[];
  /** `--columns`: which columns the CSV table has, in order. */
  columns?: string[];
  csvTable?: CsvTable;
  csvBom?: boolean;
  template?: ReportTemplate;
  paths: string[];
  domain?: string;
  format: Format;
  listRules?: boolean;
  category?: string;
  fixableOnly?: boolean;
  explain?: string;
  fix?: boolean;
  fixInteractive?: boolean;
  healthCheck?: boolean;
  strict: boolean;
  watch?: boolean;
  color?: boolean;
  quiet: boolean;
  accessible: boolean;
  accessibleBrief?: boolean;
  cache?: boolean;
  cacheLocation?: string;
  cacheStrategy?: CacheStrategy;
  noCache?: boolean;
  verbose?: boolean;
  workspaces?: boolean;
  workspace?: string;
  showHelp: boolean;
  rules: RuleOverrides;
  rulesDir: string[];
  plugins: string[];
  sandboxPlugins: boolean;
  preset?: PresetName;
  maxWarnings?: number;
  checkNetwork: boolean;
  auditK8sManifests?: string;
  auditIac?: string;
  followLinks: boolean;
  verifySep10: boolean;
  verifyIvms101?: boolean;
  verifyPrincipals?: boolean;
  inspectStrkey?: boolean;
  verifySep39?: boolean;
  auditQuotes: boolean;
  auditUnicodeSecurity: boolean;
  auditConsumerProtection: boolean;
  auditKycFsm: boolean;
  auditFederationSecurity: boolean;
  auditSep30Recovery: boolean;
  auditCors: boolean;
  auditAssetSecurity: boolean;
  auditClickjacking: boolean;
  verifyPromotions: boolean;
  auditSep38Volatility: boolean;
  auditSep38Spreads: boolean;
  auditSep6Polling: boolean;
  auditSep10Jwt: boolean;
  testSep12Upload: boolean;
  sep10Tokens: string[];
  transactionId?: string;
  verifyFederationSrv: boolean;
  auditEsgDisclosures: boolean;
  verifyPorFeed: boolean;
  verifySolanaBridge: boolean;
  auditErc4626Vaults: boolean;
  auditBridgeReplays?: string;
  verifyAttestations: boolean;
  auditBurnRedemptions?: string;
  auditHsts: boolean;
  auditEmergencyPause: boolean;
  auditBridgeQuorum: boolean;
  auditOpenTelemetry: boolean;
  auditOfflinePwa?: string;
  auditEdgeCompatibility?: string;
  crawlPeers: boolean;
  monitorHeartbeat: boolean;
  heartbeatTimeoutSeconds?: number;
  verifyTier1Alignment: boolean;
  tier1Catalog?: string;
  verifyDnssec: boolean;
  auditDnsTakeover: boolean;
  auditSecrets: boolean;
  auditSsrf: boolean;
  auditVaultSecrets: boolean;
  badgeSvg?: string;
  badgeJson?: string;
  exportApConfig?: boolean;
  generateOpenapi?: string;
  webhookSlack?: string;
  webhookDiscord?: string;
  interactive?: boolean;
  checkContracts: boolean;
  auditEvents: boolean;
  auditReentrancy: boolean;
  sorobanRpc?: string;
  graph?: GraphFormat;
  graphIncludeContracts?: boolean;
  graphIncludeValidators?: boolean;
  graphColorByProtocol?: boolean;
  policy?: string;
  mockFixtures?: string;
  recordHar?: string;
  replayHar?: string;
  lsp?: boolean;
  sortKeys?: boolean;
  dryRun?: boolean;
  detectOrphans?: boolean;
  pruneOrphaned?: boolean;
  allowKeys?: string[];
  runSandboxedPlugin?: string;
  sandboxFuel?: number;
  verifyWasmStreaming?: string;
}

const USAGE = `stellar-toml-lint ${VERSION}

Validate a Stellar Info File (stellar.toml) against SEP-1 — offline.

USAGE
  stellar-toml-lint [file...]            Lint local files (default: ./stellar.toml)
  stellar-toml-lint audit-ciphers --domain <domain> [--port <n>]
  stellar-toml-lint spec-matrix [--compare <v1>..<v2>] [--check <stellar.toml>] [--format text|json|markdown]
                                         SEP-1 revision timeline, diff between two
                                         revisions, or VERSION vs fields-in-use check
  stellar-toml-lint chaos-proxy --upstream <url> --config <faults.json> [--port <port>] [--seed <n>]
                                         Fault-injecting reverse proxy on 127.0.0.1
  stellar-toml-lint audit-zero-rtt --domain <domain> [--format text|json]
                                         Audit TLS 1.3 0-RTT replay safety (RFC 8470)
  stellar-toml-lint test-kms-signer --key-id <arn> --envelope <xdr>
                                         Sign a transaction envelope with a cloud
                                         KMS key and verify the signature and
                                         Horizon signer weight threshold
  stellar-toml-lint audit-clawbacks --asset <code:issuer> [--horizon <url>] [--format json|markdown]
                                         Generate a clawback audit trail from Horizon
  stellar-toml-lint dispatch-alert --webhook <url> --type slack|discord|pagerduty
                                   [--severity critical|error|warning|info] [--title <text>]
                                   Dispatch an incident, or --resolve to close it
  stellar-toml-lint "configs/**/*.toml"  Lint a glob — quote it so the shell
                                         passes the pattern through instead of
                                         expanding it (or failing to)
  stellar-toml-lint --domain <domain>    Fetch and lint https://<domain>/.well-known/stellar.toml
  stellar-toml-lint audit-clock-skew --domain <domain>
                                         Audit server clock drift and SEP-10 windows
  stellar-toml-lint audit-idempotency --url <url> [--sandbox]
                                         Verify POST Idempotency-Key behavior
  stellar-toml-lint generate-sbom --format cyclonedx|spdx [--out <file.json>]
                                         Emit a CycloneDX 1.5 or SPDX 2.3 SBOM
  stellar-toml-lint audit-sri --url <interactive_url>
                                         Verify Subresource Integrity on SEP-24 assets
  cat stellar.toml | stellar-toml-lint - Lint stdin
  stellar-toml-lint --sort-keys [file...]
                                         Reorder table keys into canonical order
                                         in place; --dry-run prints the diff
                                         instead of writing
  stellar-toml-lint migrate [file...]    Rewrite deprecated SEP-1 fields into
                                         their current form in place; --dry-run
                                         prints the diff instead of writing, and
                                         exits 1 when a file still needs work
  stellar-toml-lint --detect-orphans [file...]
                                         Report keys and table headers that
                                         configure nothing, and exit 1 if any
  stellar-toml-lint profile-wasm-heap --wasm <plugin.wasm> --iterations <n>
                                         Run a plugin repeatedly and report heap growth
  stellar-toml-lint sync-directory --feed <url|file> [--format text|json]
                                         Diff a multi-tenant anchor directory feed
                                         against each anchor's live stellar.toml
  stellar-toml-lint benchmark-bridge-latency --receipts <file.json> [--corridor <source-dest>]
                                         Benchmark cross-chain bridge settlement latency (p99 SLA)
  stellar-toml-lint verify-attestations --domain <domain>
                                         Verify reserve attestation PDFs, checksums and freshness
  stellar-toml-lint verify-archive-gpg --url <archive-url> --pubkey <key-file>
                                         Verify the latest ledger checkpoint's detached GPG signature
  stellar-toml-lint verify-reproducible --local <dir> --manifest <manifest.json>
                                         [--tarball <file.tgz>] [--json]
                                         Compare a local build with a reference
                                         SHA-256 manifest or npm tarball and scan
                                         for non-deterministic artifacts
  stellar-toml-lint refactor <file> [--deduplicate-assets] [--split]
                                    [--max-bytes <n>] [--out-dir <dir>] [--write]
                                          Deduplicate assets / split a large stellar.toml
                                          and print a diff for review
  stellar-toml-lint audit-wasm-simd --file <path.wasm> [--json]
                                         Audit a WASM binary for SIMD opcodes and
                                         unbounded memory growth
  stellar-toml-lint audit-bun-compat [--root <dir>] [--json] [--strict]
                                         Audit package exports and Node built-in usage
                                         against Bun's runtime compatibility matrix
  stellar-toml-lint forensics --file <stellar.toml> [--dir <snapshots-dir>]
                              [--since <date>] [--format table|markdown|json]
                                         Reconstruct Git or archival timeline forensics
                                         for a stellar.toml file
  stellar-toml-lint aggregate-private --input <batch.json> --epsilon <number>
                                      [--delta <number>] [--seed <number>]
                                      [--format json|text]
                                         Compute differentially private ecosystem
                                         telemetry aggregates with budget accounting
  stellar-toml-lint verify-por-feed --domain <domain>
                                         Check Chainlink Proof of Reserve feeds
  stellar-toml-lint verify-solana-bridge --domain <domain>
                                         Check Solana escrow covers Stellar supply
  stellar-toml-lint audit-wormhole-vaa --vaa <hex|base64> [--guardian-set <file.json>]
                                         [--format text|json]
                                         Verify a Wormhole VAA's guardian quorum
  stellar-toml-lint audit-wasm-memory --file <path.wasm> [--format text|json]
                                         Audit a Soroban contract WASM for memory
                                         growth, recursion, unbounded loops and
                                         large stack frames
  stellar-toml-lint auth-tree --xdr <txEnvelopeXdr> [--network <passphrase>]
                              [--rpc-url <url>] [--format text|json]
                                         Parse a Soroban transaction envelope and
                                         render its authorization call tree
  stellar-toml-lint trace-redirects --url <url> [--method GET|POST] [--max-hops <n>]
                              [--origin <origin>] [--authorization] [--format text|json]
                                         Walk a redirect chain hop by hop and report
                                         loops, downgrades, CORS drops and hazards
  stellar-toml-lint audit-http-framing (--url <url> | --file <stellar.toml>)
                              [--max-header-bytes <n>] [--max-body-bytes <n>] [--format text|json]
                                         Check raw HTTP/1.1 response framing (RFC 9112):
                                         Content-Length vs chunked, chunk syntax
  stellar-toml-lint audit-compression --url <url> [--max-decompressed-bytes <n>]
                              [--max-ratio <n>] [--format text|json]
                                         Verify Content-Encoding and guard against
                                         decompression bombs (stellar.toml cap: 100 KB)
  stellar-toml-lint rpc-pool [--rpc-pool <url1,url2,...>] [--kind horizon|soroban]
                              [--network public|testnet|futurenet] [--format text|json]
                                         Probe a Horizon / Soroban RPC failover pool;
                                         "rpcPool" in .stellartomlrc.json is the default
  stellar-toml-lint simulate-merge --source <G...> --dest <G...> [--horizon <url>]
                              [--source-snapshot <file>] [--dest-snapshot <file>]
                              [--ledger <n>] [--format text|json]
                                         Audit an AccountMergeOp before signing: the
                                         blockers (sub-entries, sponsorships, flags,
                                         destination) with their Horizon result codes
                                         and an ordered cleanup plan. Exit 1 when the
                                         account cannot be merged yet
  stellar-toml-lint simulate-lp-op --xdr <envelope_xdr> --pool-id <id>
                              [--pool-snapshot <file>] [--horizon <url>]
                              [--reserve-a <amount>] [--reserve-b <amount>]
                              [--total-shares <amount>] [--xdr-file <file>]
                              [--format text|json]
                                         Simulate LiquidityPoolDepositOp and
                                         LiquidityPoolWithdrawOp share math against
                                         pool reserves following CAP-38 rounding, and
                                         flag price-bound or zero-minimum sandwich risk
  stellar-toml-lint audit-bump-seq --current-seq <n> --bump-to <m> [--envelopes <glob|dir>]
                              [--account <G...>] [--network public|testnet|futurenet|<passphrase>]
                              [--format text|json]
                                         Show what a BumpSequenceOp does: no-op or
                                         backward bumps, int64 exhaustion, and which
                                         pre-signed envelopes it invalidates, keeps, or
                                         hits exactly on the boundary
  stellar-toml-lint verify-htlc --claim-xdr <xdr> --refund-xdr <xdr>
                              [--network <name|passphrase>] [--preimage-hex <hex>]
                              [--account-snapshot <file>] [--refund-signer <G...>]
                              [--now <unix>] [--format text|json]
                                         Verify an HTLC hash-locked signer (X...),
                                         preimage length and matching, atomic-swap
                                         timeout margins, and escrow account lock
  stellar-toml-lint audit-preauth --account <G...> [--tx-dir <dir>]
                              [--snapshot <file>] [--horizon <url>]
                              [--network <name|passphrase>] [--now <unix>]
                              [--format text|json]
                                         Audit PreAuthTx (T...) signers for expired,
                                         sequence-invalidated or orphaned state, locked
                                         reserve, and SetOptions cleanup
  stellar-toml-lint verify-sep5 --path "m/44'/148'/0'" [--self-test]
                              [--mnemonic-file <file>] [--format text|json]
                                         Verify SEP-5 BIP-39 / SLIP-0010 derivation paths
                                         and the official SEP-5 test vectors without
                                         printing private seeds or secret keys
  stellar-toml-lint verify-sep9 --schema <file.json> [--required <field,...>]
                              [--strict-unknown] [--format text|json]
                                         Validate a SEP-9 KYC payload or anchor field
                                         declaration against the SEP-9 dictionary,
                                         E.164, ISO 8601, ISO 3166-1 and BCP-47 formats
  stellar-toml-lint verify-sep9 --export-schema [--fields <field,...>]
                              [--additional-properties true|false]
                                         Export the SEP-9 field subset as JSON Schema
                                         Draft 2020-12
  stellar-toml-lint verify-sep40 --contract-id <C...> --rpc-url <url>
                              [--history <n>] [--now <unix>] [--format text|json]
                                         Validate a SEP-40 Soroban price-oracle contract
                                         spec, simulated price feed, freshness and TWAP
  stellar-toml-lint audit-config [--preset <name>] [--config <file>] [--policy <file>]
                              [--off|--warn|--error <rule>] [--unused-disables] [--profile-rules]
                              [--slow-ms <n>] [--strict] [--format text|json] [file...]
                                         Trace which layer decides each rule's severity (preset,
                                         config, policy, CLI), flag security rules a layer
                                         silences, find inline stellar-toml-lint-disable
                                         directives that suppress nothing, and profile how often
                                         and how slowly each rule runs. Exit 1 on an error finding
  stellar-toml-lint compliance-evidence --input <report.json> [--framework soc2|iso27001|nist-csf|all]
                              [--format markdown|json] [--timestamp <iso>]
                                         Map a --format json report (and any "checks") onto NIST
                                         CSF 2.0, SOC 2 and ISO 27001 controls as an auditor-ready
                                         evidence packet. Exit 1 when a control fails
  stellar-toml-lint audit-cdn-cache --domain <domain> [--edge-urls <list>] [--edge-host <host>]
                              [--max-ttl <s>] [--timeout <ms>] [--concurrency <n>] [--format text|json]
                                         Fetch stellar.toml from the public name and from each edge,
                                         compare digests, ETags and cache headers, and flag split-brain
                                         edges, long TTLs and CORS cached without Vary: Origin
  stellar-toml-lint audit-split-dns (--domain <domain> | --file <stellar.toml>) [--host <name>]
                              [--doh <name=url>] [--no-system] [--ttl-skew <s>] [--format text|json]
                                         Resolve every stellar.toml hostname through the system
                                         resolver and public DNS-over-HTTPS resolvers, and report
                                         private leaks, CNAME and TXT conflicts and TTL skew
  stellar-toml-lint verify-sep29 --domain <domain> [--horizon <url>] [--no-info]
                              [--mock-fixtures <dir>] [--format text|json]
                                         Check that declared accounts set the SEP-29
                                         config.memo_required data entry to exactly "1"
  stellar-toml-lint verify-sep46 --wasm <file.wasm> [--domain <domain>]
                              [--contract-id <C...>] [--mock-fixtures <dir>] [--format text|json]
                                         Validate a contract's SEP-46 contractmetav0
                                         metadata and prove its home_domain ownership
  stellar-toml-lint verify-sep47 --wasm <file.wasm> [--format text|json]
                                         Discover and cross-verify SEP-47 interface tags
                                         against the contract's exported spec
  stellar-toml-lint verify-sep50 --wasm <file.wasm> [--metadata-url <url>]
                              [--format text|json]
                                         Audit a SEP-50 NFT contract interface, standard
                                         events and token_uri metadata JSON
  stellar-toml-lint verify-batch-token --wasm <file.wasm> [--format text|json]
                                         Validate a Soroban multi-token batch-transfer
                                         interface, payload invariants and event indexing
  stellar-toml-lint sep48 export --wasm <file.wasm>
  stellar-toml-lint sep48 diff <old.wasm> <new.wasm> [--format text|json]
                                         Export contractspecv0 as canonical SEP-48 JSON ABI
                                         or diff two ABIs; diff exits 1 on breaking changes
  stellar-toml-lint audit-signature-replay --file <path.wasm> [--format text|json]
                                         Detect signature verification that lacks
                                         nonce, domain separation or expiration
  stellar-toml-lint verify-metrics --url <metrics_url> [--format text|json]
                                         Scrape a Prometheus/OpenMetrics endpoint and
                                         validate names, TYPE/HELP and anchor gauges
                                         (--domain discovers it from stellar.toml)
  stellar-toml-lint probe-sla --domain <domain> [--samples <n>] [--threshold-ms <ms>]
                                         Probe SEP /info endpoints read-only and report
                                         p50/p95/p99 TTFB against the SLA (500 ms)
  stellar-toml-lint --audit-error-taxonomy --domain <domain>
                                         Send invalid read-only requests to SEP
                                         endpoints; check RFC 7807 / SEP error JSON
                                         and flag leaked stack traces or secrets
  stellar-toml-lint calculate-uptime --log-file <path> [--format text|markdown|json]
                                         Availability over 24h/7d/30d, incidents and
                                         downtime streaks from JSON/CSV health logs
  stellar-toml-lint format --file <file> [--write]
                                         Format stellar.toml losslessly preserving comments
  stellar-toml-lint verify-rate-headers --url <url> [--burst <n>] [--format text|json]
                                         Verify API rate-limit headers (RFC 6585)
  stellar-toml-lint detect-drift --domain <domain> [--git-path <path>] [--ref <ref>]
                                         [--format text|json|diff] [--timeout <ms>]
                                         [--url <live-url>] [--max-history <n>]
                                         Compare the stellar.toml in Git with the live
                                         one; report unreleased commits and out-of-band
                                         production edits (exit 0 in sync, 1 drift,
                                         2 on fetch/git errors)
  stellar-toml-lint soroban-ttl --domain <domain> [--min-buffer-ledgers <n>]
                                         Audit the remaining TTL of every storage
                                         entry behind the contracts in the file;
                                         exit 1 when any entry is expiring,
                                         critical, or archived
  stellar-toml-lint audit-tls --domain <domain> [--format text|json]
  stellar-toml-lint audit-flood-policy --host <host> [--admin-port <port>] [--format text|json]
                                         Audit SSL/TLS renewal and OCSP stapling health
  stellar-toml-lint audit-pagination --url <endpoint> [--limit 5] [--order asc|desc]
                                         [--max-pages 50] [--timeout <ms>] [--json]
                                         Walk a paginated SEP-6/24 or Horizon endpoint
                                         and verify cursor continuity across page sizes
  stellar-toml-lint audit-maintenance --domain <domain> [--endpoint <url>]...
                                         [--status-page <url>] [--timeout <ms>]
                                         [--cors-origin <origin>] [--json]
                                         Verify SEP maintenance HTTP 503,
                                         Retry-After, CORS, no-store and
                                         stellar.toml availability
  stellar-toml-lint audit-key-separation --domain <domain> [--horizon <url>]
                                         [--format text|json]
                                         Map every public key in the file to its roles
                                         and report reused signing, issuer, account and
                                         validator keys
  stellar-toml-lint audit-sep10-isolation --domain <domain>
                                         [--network public|testnet] [--format text|json]
                                         Verify the SEP-10 challenge commits to the target
                                         network passphrase
  stellar-toml-lint audit-sep24-security --domain <domain> --sep10-token <jwt>
                                         Audit the SEP-24 interactive webview CSP, frame
                                         ancestors, HSTS, referrer policy and SRI
  stellar-toml-lint verify-refund --domain <domain> --tx-id <id> --sep10-token <jwt>
                                         [--horizon <url>] [--format text|json]
                                         Validate SEP-24 refund schemas and match each
                                         refund payment against Horizon
  stellar-toml-lint verify-delivery-methods --domain <domain> [--format text|json]
                                         Validate SEP-38 buy/sell delivery methods and
                                         check quotes itemise delivery fees
  stellar-toml-lint audit-validator-rotation --domain <domain>
                                         [--previous-signature <sig>]
                                         [--replacement-signature <sig>]
                                         [--peers <quorum.json>] [--format text|json]
                                         Verify a coordinated validator key rotation:
                                         markers, cross-signatures and peer quorum adoption
  stellar-toml-lint diff <a> <b> [--json]
                                         Compare two stellar.toml files, URLs or
                                         - (stdin) by value rather than by line;
                                         exit 1 on a breaking change

AUDIT COMMANDS
  audit-feebump --xdr <envelope_xdr> [--max-fee-xlm <n>]
                          Verify a CAP-15 fee-bump envelope, signatures and fee cap
  audit-orderbook --domain <domain> [--quote XLM]
                          Analyze SDEX depth, spread and liquidity for declared assets
  audit-horizon-async --horizon-url <url> [--result-xdr <b64>]
                          Check /transactions_async support and decode result XDR
  audit-core-cfg --core-cfg <stellar-core.cfg> --toml <stellar.toml>
                          Cross-check stellar-core.cfg against stellar.toml
  audit-path-payment --xdr <envelope_xdr> [--toml <stellar.toml>]
                          Verify path-payment hops, bounds, issuers and optional snapshots
  audit-claimables [--xdr <predicate_xdr>] [--sponsor <account>] [--toml <file>]
                          Find contradictory or expired claim predicates and stuck balances
  audit-amm-pools --domain <domain> [--usd-price <asset>=<price>]
                          Audit AMM pool reserves, fee tier, price impact and LP concentration
  audit-sdex-offers --account <pubkey> [--xdr <envelope_xdr>] [--max-spread-bps <n>]
                          Check SDEX offer prices, crossed books, dust and spread limits

OPTIONS
  -d, --domain <domain>   Domain serving the file. Enables CORS, content-type and
                          ORG_URL same-domain checks. Fetches unless files are given.
  -f, --format <fmt>      text (default), json, ndjson, sarif, github, junit, html,
                          checkstyle, markdown (for GitHub step summaries),
                          csv (RFC 4180, safe to open in Excel), syslog (RFC 5424),
                          or journald (JSON lines for systemd)
      --columns <list>    With --format csv: columns to write, in order, e.g.
                          file,line,severity,rule,message
      --csv-table <name>  With --format csv: diagnostics (default), assets, or validators
      --csv-bom           With --format csv: start with a UTF-8 byte order mark (Excel)
      --template <t>      Render each report with a Mustache template: a file path, or
                          asciidoc, confluence, or slack for a built-in one
                          checkstyle, markdown, unix (Vim/Emacs errorformat),
                          table-json, syslog (RFC 5424), journald (JSON lines for systemd),
                          columnar (Arrow JSON), or compliance-matrix (SOC 2 /
                          ISO 27001 / NIST CSF evidence)
      --framework <list>  With --format compliance-matrix: soc2, iso27001, nist-csf, a
                          comma list, or all (default)
      --strict            Treat warnings as errors
      --max-warnings <n>  Fail if warnings exceed n
      --snapshot <file>   Fail only on findings not in this committed baseline
                          (default file: .stellartoml-snapshots.json)
      --update-snapshots  Write the current findings as the new baseline
      --off <rule>        Disable a rule (repeatable)
      --error <rule>      Raise a rule to error (repeatable)
      --warn <rule>       Lower a rule to warning (repeatable)
      --preset <name>     Start from a role's rule bundle: validator, anchor-sep24,
                          or issuer (see PRESETS)
      --rules-dir <dir>   Load rule plugins from a directory of .js/.mjs/.cjs
                          modules (repeatable). Each module exports one rule as
                          its default export, or a list of rules as "rules".
      --plugin <spec>     Load a rule plugin from a module specifier — a path or
                          an installed package name (repeatable)
      --sandbox-plugins   Evaluate rule plugins in the node:vm capability
                          sandbox. Deny-all unless plugin.capabilities.json is
                          present beside the plugin; unacceptable imports and
                          hooks are rejected explicitly
  -i, --interactive       Full-screen dashboard to walk the findings. Needs a TTY;
                          without one the text reporter is used instead
      --lsp               Run as a Language Server on stdio (diagnostics,
                          quick-fix code actions, and SEP-1 hover docs)
      --sort-keys         Rewrite files into canonical key order: SEP-1 fields in
                          spec order inside each table, [[CURRENCIES]] sorted by
                          code, [[VALIDATORS]] by public_key, and keys this tool
                          does not know pushed to the end of their table. Leading
                          comments travel with the key they describe.
      --dry-run           With --sort-keys, --prune-orphaned, or the migrate
                          subcommand, print a unified diff and change nothing.
                          Exits 1 when a file is not already in the shape asked
                          for, so CI can check ordering, orphaned keys, and
                          deprecated fields without writing to the tree.
      --detect-orphans    Report every key and table header that matches no
                          field any SEP defines, with a "did you mean" spelling
                          when the name is a near-miss. Exits 1 when a file has
                          any. A near-miss in the wrong table is reported as a
                          move for migrate, not a deletion.
      --prune-orphaned    Apply those findings: rename the near-miss spellings,
                          delete what nothing defines (with the comments
                          attached to it), and leave anything that needs a
                          schema move in place with a warning.
      --allow-key <name>  Accept a name as intentional (repeatable): a bare key
                          (X_ACME_ID), a dotted path (DOCUMENTATION.ORG_NAME),
                          a table name, or a PREFIX_* glob that blesses a whole
                          vendor section. Also read from "knownKeys" in
                          .stellartomlrc.json.
  -q, --quiet             Report errors only
      --accessible        Screen-reader friendly output: plain prose with no
                          box-drawing characters, emoji, or colour-only
                          severity cues. On when ACCESSIBLE=1 is set
      --accessible-brief  --accessible without suggestion or spec lines
      --cache             Enable the incremental content-hash lint cache
                          (stored in .stellartomllintcache)
      --cache-location <path>
                          Path to the cache file (default: .stellartomllintcache)
      --cache-strategy <s>
                          Cache strategy: content (SHA-256 of file, default) or
                          metadata (file size and mtime)
      --no-cache          Disable the lint cache entirely (also bypassed for
                          --domain and --check-network)
      --verbose           Report cache hit/miss counts on stderr
      --workspaces        Auto-discover workspace packages from pnpm-workspace.yaml,
                          package.json workspaces, or Cargo.toml [workspace],
                          lint every stellar.toml / *.stellar.toml in parallel,
                          and print a per-package summary table
      --workspace <name>  Limit --workspaces to packages matching name or path
      --show-help-urls    Print the spec link for each finding
      --no-suggestions    Hide diagnostic suggestions in the output
      --health-check      Ping declared endpoint URLs to ensure they are live
      --check-network     Verify SIGNING_KEY, ACCOUNTS, HORIZON_URL, SEP-8
                          regulated issuer flags, and ANCHOR_QUOTE_SERVER
                          against the network
      --audit-iac <path>   Audit Terraform and Ansible anchor deployment files
      --audit-k8s-manifests <path>
                          Audit Kubernetes Ingress, Certificate, Issuer, and
                          ClusterIssuer YAML for cert-manager renewal issues
      --verify-sep10      Verify SEP-10 nonce uniqueness and replay resistance
      --audit-quotes      Book an ANCHOR_QUOTE_SERVER SEP-38 quote and execute it on
                          TRANSFER_SERVER to verify atomic price and fee execution
      --audit-unicode-security
                          Detect bidi overrides, invisible characters, homoglyph
                          spoofing, and malformed language tags in string values
      --audit-consumer-protection
                          Verify complaints, dispute, jurisdiction and license
                          disclosures and print a scorecard (add --check-network
                          to probe the dispute URL)
      --audit-sep30-recovery
                          Verify RECOVERY_SERVER and recovery signing keys, and
                          (with --check-network) probe /accounts/{address} for
                          unauthenticated recovery
      --verify-promotions Compare promotional fee claims against SEP-38 quote
                          fees (with --check-network); also available as
                          'verify-promotions --domain <domain>'
  stellar-toml-lint verify-sep31-sep12 --domain <domain> [--format text|json]
                                         Cross-check the fields advertised by SEP-31
                                         /info against the SEP-12 customer schemas
      --audit-sep38-volatility
                          Sample GET /prices and POST /quote through simulated
                          SDEX shocks; flag quote windows over the 60s volatility
                          buffer, stale rates and missing circuit breakers; also
                          available as 'sep38-volatility --domain <domain>'
      --audit-sep38-spreads
                          Price small, medium and large trades through both
                          GET /prices and POST /quote, flag firm spreads beyond
                          the configured tolerance or disclosed fees, and verify
                          expired quotes are refused; also available as
                          'sep38-spreads --domain <domain>'
      --audit-sep6-polling
                          Repeat GET /transaction at 2s/5s/10s cadences to check
                          idempotency, cache headers and rate-limit signals (use
                          with --transaction-id and --sep10-token)
      --audit-sep10-jwt   Decode --sep10-token JWTs and verify claims, lifetime,
                          signature algorithm and client_domain binding
      --test-sep12-upload Send executable, oversized and MIME-spoofed documents
                          to PUT /customer/verification and check rejection (use
                          with --sep10-token)
      --sep10-token <jwt> SEP-10 token for the SEP-6, SEP-10 and SEP-12 audits
                          (repeatable)
      --transaction-id <id>
                          Existing SEP-6 transfer to poll with --audit-sep6-polling
      --verify-federation-srv
                          Check _stellar-federation._tcp.<domain> SRV records
                          against FEDERATION_SERVER (use with --domain)
      --audit-bridge-replays <evidence.json>
                          Match EVM lock event logs to Stellar mints and flag
                          duplicate, unrecorded or replayable events
      --verify-attestations
                          Verify DOCUMENTATION.ATTESTATIONS checksums and age
                          (downloads PDFs with --check-network)
      --audit-burn-redemptions <evidence.json>
                          Verify wrapped-asset redemptions burn supply
      --audit-esg-disclosures
                          Verify DOCUMENTATION.ORG_ESG disclosures, check the
                          attestation signature with --check-network, and print
                          a sustainability rating
      --verify-por-feed   Check Chainlink Proof of Reserve feeds declared in
                          DOCUMENTATION.PROOF_OF_RESERVES for freshness and
                          collateralization (queries with --check-network)
      --verify-solana-bridge
                          Check that Solana escrow balances cover the Stellar
                          supply of CURRENCIES[].solana_bridge assets
      --audit-erc4626-vaults
                          Audit CURRENCIES[].collateral_vaults ERC-4626 share
                          prices and NAV backing (queries with --check-network)
      --audit-hsts        Check Strict-Transport-Security on the domain and every
                          host stellar.toml declares, against the Chromium
                          preload criteria (use with --domain)
      --audit-emergency-pause
                          Check [[BRIDGES]] export pause methods, restrict pause
                          authority and publish a 24/7 security contact
      --audit-bridge-quorum
                          Check [[BRIDGES]] relayer thresholds against the 2/3 BFT
                          supermajority and staking evidence; also available as
                          'audit-bridge-quorum --domain <domain>'
      --audit-opentelemetry
                          Probe declared SEP-6, SEP-24, SEP-31 and SEP-38 /info
                          endpoints with W3C trace context and inspect response evidence
      --audit-offline-pwa <path>
                          Audit a Service Worker script (or manifest.json) for offline
                          precaching, cache versioning, and PWA manifest requirements
      --audit-edge-compatibility <path>
                          Check a bundle for Node-only APIs and measure its cold start
                          and heap against Cloudflare Workers limits
      --audit-kyc-fsm     Audit SEP-12 customer status state machines advertised by
                          KYC_SERVER and DIRECT_PAYMENT_SERVER (use with --domain)
      --audit-federation-security
                          Probe FEDERATION_SERVER with non-destructive injection
                          payloads and check for leaked internals (use with --domain)
      --audit-cors        Send browser-shaped pre-flight and actual requests to every
                          declared endpoint and report wildcard-with-credentials CORS
                          policies and unvalidated Origin echoing
      --audit-asset-security
                          Check the Content-Type and X-Content-Type-Options of every
                          linked logo, image and document, and scan SVG payloads for
                          scripts and entity declarations
      --audit-clickjacking
                          Probe interactive endpoints for Content-Security-Policy
                          frame-ancestors and X-Frame-Options framing defenses
      --crawl-peers       Discover overlay peers with GET_PEERS and check connectivity
      --monitor-heartbeat  Establish an overlay session with every advertised validator
                          and report ping/pong latency, jitter and keepalive state
      --timeout <seconds> Monitoring window for --monitor-heartbeat (default: 10)
      --verify-tier1-alignment
                          Cross-reference the [QUORUM_SET] (or QUALITY-rated
                          [[VALIDATORS]]) against the Tier-1 validator catalog and
                          flag slices that can agree without the consensus core
      --tier1-catalog <file.json>
                          Tier-1 catalog for --verify-tier1-alignment (default:
                          bundled snapshot; see docs/schemas/tier1-catalog.schema.json)
      --verify-dnssec     Compare A/AAAA answers across DNSSEC-validating DoH resolvers
       --audit-dns-takeover
                           Query CNAME/NS records for every referenced domain and
                           flag dangling pointers to claimable cloud resources
       --audit-secrets     Halt with exit 1 on leaked Stellar seeds, cloud keys,
                           bearer tokens or PEM blocks; output is always redacted
       --audit-vault-secrets
                           Halt with exit 1 on misconfigured Vault secret engine
                           paths, exposed tokens, and TTL misconfigurations
       --audit-ssrf        Flag advertised URLs resolving to private, loopback,
                           link-local or multicast IPs, including DNS rebinding
      --follow-links      Fetch and lint the toml pointers in CURRENCIES
                          (implied by --domain)
      --check-contracts   Verify Soroban contract and WASM TTL liveliness
      --audit-reentrancy  Statically audit each contract's WASM for missing
                          reentrancy guards, non-atomic cross-contract writes,
                          and recursive call graphs
      --audit-events      Verify the event schema and indexing topics of every
                          contract the file advertises, via its WASM spec and
                          simulated emissions
      --soroban-rpc <url> Soroban RPC endpoint to use with --check-contracts
                          and --audit-events
      --mock-fixtures <dir>
                          Serve network checks from recorded JSON responses under
                          <dir> instead of the network. A URL with no fixture
                          fails instead of making a request (hermetic CI)
      --webhook-slack <url>
                          POST a Slack Block Kit card with the run summary
      --webhook-discord <url>
                          POST a Discord embed with the run summary
      --badge-svg <file>  Generate an SVG compliance badge
      --badge-json <file> Generate a Shields.io JSON endpoint
      --export-ap-config  Export Anchor Platform YAML config to stdout
      --generate-openapi <file>
                          Generate an OpenAPI 3.1 spec (json or yaml extension)
      --graph <fmt>       Generate architecture diagram: mermaid or dot
      --graph-contracts   Include Soroban contracts in diagram
      --graph-validators  Include validators in diagram
      --graph-color       Color nodes by protocol type
      --policy <file>     Evaluate enterprise policy file (JSON or YAML)
      --verify-wasm-streaming <url>
                          Check that a .wasm URL is served as application/wasm and
                          benchmark instantiateStreaming against buffered compile
      verify-archive-gpg --url <archive-url> --pubkey <key-file>
                          [--signature-url <url>] [--trusted-fingerprint <hex>]
                          [--format text|json] [--timeout <ms>]
                          Checks the latest ledger checkpoint's optional .sig sidecar
      --run-sandboxed-plugin <file.wasm>
                          Run a third-party validator plugin inside the WASI
                          preview 1 capability sandbox: in-memory files only,
                          no host filesystem, fuel-metered execution
      --sandbox-fuel <n>  Instruction budget for --run-sandboxed-plugin
                          (default 5000000)
      --json-schema       Print a JSON Schema (Draft 2020-12) for stellar.toml
                          to stdout, for editor autocompletion via schema
                          associations
      --color / --no-color
      --list-rules [--category <cat>] [--fixable-only]
                          Print every rule (or a filtered subset) and exit
      --explain <rule-id> Explain one rule with severity, spec link, and
                          invalid/valid examples; --format json|markdown
                          renders machine-readable documentation
      --fix               Apply every mechanically safe autofix in place
      --fix-interactive   Review each autofix hunk before writing changes
                          (requires an interactive terminal)

test-kms-signer OPTIONS
  --key-id <id>       AWS KMS ARN, GCP Cloud KMS resource name, or Azure Key
                      Vault key URL. Credentials come from the provider's
                      standard environment variables only
  --envelope <xdr>    Base64 transaction envelope to sign
  --network <name>    Network passphrase (default: Stellar public network)
  --horizon <url>     Horizon base URL for the signer weight audit
  --account <G...>    Account to audit (default: the envelope source)
  --signer-key <G...> Override the Stellar signer matched to the KMS key
  --threshold <level> low, medium (default), or high
  --no-quorum         Skip the Horizon signer weight audit
  --no-verify         Skip local signature verification
  --mock-fixtures <dir>
                      Serve the Horizon audit from recorded JSON fixtures
  --json              Emit the report as JSON

      --completion <sh>   Print a shell completion script for bash, zsh, fish,
                          powershell, nushell, or elvish
                          (e.g. eval "$(stellar-toml-lint --completion zsh)")
  -v, --version
  -h, --help

init-ci OPTIONS
  --matrix <envs>     Comma-separated environments: development, staging,
                      testnet, public (aliases: dev, stage, prod, mainnet).
                      Default: testnet,public
  --node <versions>   Comma-separated Node.js versions; the first is primary
                      and uploads SARIF and the scorecard. Default: 20,22
  --file-pattern <p>  Tenant file path; {environment} is substituted.
                      Default: environments/{environment}/stellar.toml
  --file <env>=<path> Override one environment's path (repeatable)
  --output <path>     Default: .github/workflows/stellar-toml-lint-matrix.yml
  --check-network / --no-check-network
                      Force live link, TLS and Horizon checks on or off for
                      every environment (default: on for testnet and public)
  --strict            Treat warnings as failures
  --no-sarif          Skip code scanning upload
  --no-pr-comment     Skip the pull request scorecard bot
  --no-cache          Skip tool and remote asset caching
  --stdout            Print the workflow instead of writing it
  --force             Overwrite an existing workflow file

ENVIRONMENT
  STELLAR_TOML_LINT_ASSET_CACHE=<dir>
                      Cache fetched logos, JSON schemas and IPFS content under
                      <dir> for 24 hours (set automatically by init-ci workflows)

CONFIG
  .stellartomlrc.json    Project defaults, discovered upward from the linted
                         file's directory (from the current directory for stdin
                         and --domain), stopping at the filesystem root.
                         Recognises "rules", "strict", "maxWarnings", and
                         "knownKeys" (the same names as --allow-key).
                         CLI flags always override the file; a malformed config
                         or an unknown rule id exits with code 2.

PRESETS
  --preset <name>        Apply a role's rule bundle before anything else, so a
                         team that is only half an ecosystem does not have to
                         copy a long --off chain into every workflow:

    validator            [[VALIDATORS]] and general file checks stay on; the
                         currency issuance and anchor service rules are off.
                         Duplicate validator hosts and aliases fail the build.
    anchor-sep24         SEP-24, SEP-10, and currency requirements at error
                         (a transfer server with no [[CURRENCIES]], an
                         incomplete SEP-45 pair, an undescribed anchored
                         asset). Validator rules are off — an anchor runs no
                         validator nodes.
    issuer               Currency, collateral, and documentation completeness
                         at error. Anchor service rules are off — a standalone
                         issuer runs no servers.

                         A preset is a baseline, not a policy: an explicit
                         --off, --warn, or --error on the same command line
                         still wins, whatever order the flags appear in. For the
                         same reason a preset overrides .stellartomlrc.json.
                         An unknown name lists the available presets and exits
                         with code 2.

EXIT CODES
  0  no errors     1  errors found     2  bad usage, unmatched glob, or I/O failure

EXAMPLES
  stellar-toml-lint public/.well-known/stellar.toml
  stellar-toml-lint "accounts/*/stellar.toml"
  stellar-toml-lint --domain example.com --strict
  stellar-toml-lint --preset validator public/.well-known/stellar.toml
  stellar-toml-lint -f sarif > results.sarif
  stellar-toml-lint --graph mermaid > diagram.mmd
  stellar-toml-lint --graph dot --graph-contracts > diagram.dot
  stellar-toml-lint --policy policy.yaml public/.well-known/stellar.toml
  stellar-toml-lint --sort-keys --dry-run          # show the reorder, change nothing
  stellar-toml-lint --sort-keys                    # apply it
  stellar-toml-lint public/.well-known/stellar.toml --check-network \\\\
    --mock-fixtures ./test/fixtures/network

HORIZON COMMANDS
  stellar-toml-lint audit-reserves --account <pubkey> [--format json]
  stellar-toml-lint audit-rpc-feestats --urls <u1,u2>
                          Compare getFeeStats and getVersionInfo across RPC providers
  stellar-toml-lint audit-horizon-assets <stellar.toml>
  stellar-toml-lint watch-effects --domain <domain> [--once]
                          Watch privileged accounts for governance changes
  stellar-toml-lint audit-rpc-events --rpc-url <url> --contract-id <C...>
  stellar-toml-lint sandbox provision --network testnet|futurenet
                          Fund an ephemeral Friendbot sandbox account
  stellar-toml-lint audit-rpc-parity --urls <u1,u2,u3>
  stellar-toml-lint verify-ledger-chain --file <ledger.xdr.gz>
                          Verify LedgerHeaderHistoryEntry hash-chain continuity

${COMPLIANCE_USAGE}
${SUPPLY_CHAIN_USAGE}`;

const SUBCOMMANDS = new Set([
  ...COMPLIANCE_COMMANDS,
  'txrep',
  'audit-reserves',
  'audit-rpc-feestats',
  'audit-horizon-assets',
  'watch-effects',
  'audit-rpc-events',
  'sandbox',
  'audit-rpc-parity',
  'verify-ledger-chain',
  'history',
  'export-ddl',
  'leaderboard',
  'attest',
  'spec-matrix',
  'chaos-proxy',
  'audit-zero-rtt',
  'precompute-contract-id',
  'decode-trace',
  'audit-storage-keys',
  'audit-timelock',
  'audit-vault-inflation',
  'audit-paymaster',
  'audit-scval',
  'audit-oracle-median',
  'plan-restore',
  'verify-passkey',
  'estimate-bls-budget',
  ...SUPPLY_CHAIN_COMMANDS,
]);

/** Opt-in audits that run on the parsed document, on top of the standard rules. */
async function runExtraAudits(
  cli: Cli,
  parsed: Record<string, unknown>,
  fetchImpl: typeof fetch,
  rules: RuleOverrides,
  domain?: string,
): Promise<Diagnostic[]> {
  const out: Diagnostic[] = [];
  if (cli.auditUnicodeSecurity) out.push(...validateUnicode(parsed, { rules }));
  if (cli.auditConsumerProtection) {
    const result = await auditConsumerProtection(parsed, fetchImpl, {
      rules,
      checkReachability: cli.checkNetwork,
    });
    out.push(...result.diagnostics);
    // stderr keeps machine-readable stdout formats parseable.
    process.stderr.write(renderScorecard(result.scorecard));
  }
  if (cli.auditKycFsm) {
    const result = await auditKycStateMachines(parsed, fetchImpl, { rules });
    out.push(...result.diagnostics);
    for (const model of result.models) process.stderr.write(renderKycDiagram(model));
  }
  if (cli.auditFederationSecurity) {
    const result = await auditFederationSecurity(parsed, fetchImpl, { rules });
    out.push(...result.diagnostics);
    process.stderr.write(renderFederationSecurityReport(result.report));
  }
  if (cli.auditSep30Recovery) {
    const result = await auditSep30Recovery(parsed, fetchImpl, { rules, probe: cli.checkNetwork });
    out.push(...result.diagnostics);
  }
  if (cli.auditCors) {
    const result = await auditCors(parsed, fetchImpl, {
      rules,
      ...(domain === undefined ? {} : { domain }),
    });
    out.push(...result.diagnostics);
    process.stderr.write(renderCorsReport(result.report));
  }
  if (cli.auditAssetSecurity) {
    const result = await auditAssetSecurity(parsed, fetchImpl, { rules });
    out.push(...result.diagnostics);
    process.stderr.write(renderMimeReport(result.report));
  }
  if (cli.auditClickjacking) {
    const result = await auditClickjacking(parsed, fetchImpl, { rules });
    out.push(...result.diagnostics);
    process.stderr.write(renderClickjackingReport(result.report));
  }
  if (cli.verifyPromotions) {
    const result = await verifyPromotions(parsed, fetchImpl, {
      rules,
      checkQuotes: cli.checkNetwork,
    });
    out.push(...result.diagnostics);
  }
  if (cli.auditSep38Volatility) {
    const result = await verifySep38Volatility(parsed, fetchImpl, { rules });
    out.push(...result.diagnostics);
  }
  if (cli.auditSep38Spreads && (cli.checkNetwork || domain !== undefined)) {
    const result = await auditSep38QuoteDiscrepancies(parsed, fetchImpl, { rules });
    out.push(...result.diagnostics);
  }
  if (cli.auditSep6Polling) {
    const result = await auditSep6Polling(parsed, fetchImpl, {
      rules,
      ...(cli.transactionId === undefined ? {} : { transactionId: cli.transactionId }),
      ...(cli.sep10Tokens[0] === undefined ? {} : { token: cli.sep10Tokens[0] }),
    });
    out.push(...result.diagnostics);
  }
  if (cli.auditSep10Jwt) {
    const result = await auditSep10Jwt(parsed, fetchImpl, {
      rules,
      tokens: cli.sep10Tokens,
      ...(domain === undefined ? {} : { expectedDomain: domain }),
    });
    out.push(...result.diagnostics);
  }
  if (cli.testSep12Upload) {
    const result = await testSep12FileUploads(parsed, fetchImpl, {
      rules,
      ...(cli.sep10Tokens[0] === undefined ? {} : { token: cli.sep10Tokens[0] }),
    });
    out.push(...result.diagnostics);
  }
  if (cli.verifyFederationSrv && domain !== undefined) {
    const result = await verifyFederationSrv(parsed, fetchImpl, {
      rules,
      domain,
      probe: cli.checkNetwork,
    });
    out.push(...result.diagnostics);
  }
  if (cli.auditEsgDisclosures) {
    const result = await auditEsgDisclosures(parsed, fetchImpl, {
      rules,
      checkAttestation: cli.checkNetwork,
    });
    out.push(...result.diagnostics);
    process.stderr.write(renderEsgReport(result.report));
  }
  if (cli.verifyPorFeed) {
    const result = await verifyPorFeeds(parsed, fetchImpl, { rules, probe: cli.checkNetwork });
    out.push(...result.diagnostics);
  }
  if (cli.verifySolanaBridge) {
    const result = await verifySolanaBridges(parsed, fetchImpl, {
      rules,
      probe: cli.checkNetwork,
    });
    out.push(...result.diagnostics);
  }
  if (cli.auditErc4626Vaults) {
    const result = await auditErc4626Vaults(parsed, fetchImpl, {
      rules,
      probe: cli.checkNetwork,
    });
    out.push(...result.diagnostics);
  }
  if (cli.auditBridgeReplays !== undefined) {
    out.push(
      ...auditBridgeReplays(await readEvidence(cli.auditBridgeReplays), { rules }).diagnostics,
    );
  }
  if (cli.verifyAttestations) {
    const result = await verifyBankAttestations(parsed, fetchImpl, {
      rules,
      download: cli.checkNetwork,
    });
    out.push(...result.diagnostics);
  }
  if (cli.auditBurnRedemptions !== undefined) {
    const result = auditBurnRedemptions(parsed, await readEvidence(cli.auditBurnRedemptions), {
      rules,
    });
    out.push(...result.diagnostics);
    process.stderr.write(renderBurnReport(result));
  }
  if (cli.auditHsts) {
    const result = await auditHsts(parsed, fetchImpl, { rules, ...(domain ? { domain } : {}) });
    out.push(...result.diagnostics);
    process.stderr.write(renderHstsBadges(result));
  }
  if (cli.auditEmergencyPause) out.push(...auditEmergencyPause(parsed, { rules }).diagnostics);
  if (cli.auditBridgeQuorum) {
    const result = await auditBridgeQuorum(parsed, fetchImpl, { rules, probe: cli.checkNetwork });
    out.push(...result.diagnostics);
  }
  if (cli.auditDnsTakeover) {
    const report = await scanSubdomainTakeover(parsed, { rules, fetchImpl, domain });
    out.push(...takeoverDiagnostics(report, rules));
    process.stderr.write(renderTakeoverReport(report));
  }
  if (cli.auditSsrf) {
    const report = await scanSsrf(parsed, { rules, fetchImpl, domain });
    out.push(...ssrfDiagnostics(report, rules));
    process.stderr.write(renderSsrfReport(report));
  }
  if (cli.auditOpenTelemetry) {
    const verifier = new OpenTelemetryTraceValidator(
      // Recorded fixture transport is explicitly requested; ordinary network
      // probes use the verifier's DNS-pinned HTTPS transport.
      cli.mockFixtures === undefined ? {} : { fetchImpl },
    );
    const result = await verifier.verify(parsed, rules);
    out.push(...result.diagnostics);
    process.stderr.write(renderTraceAuditReport(result));
  }
  if (cli.verifyTier1Alignment) {
    const catalog =
      cli.tier1Catalog === undefined
        ? DEFAULT_TIER1_CATALOG
        : parseTier1Catalog(JSON.parse(await readFile(cli.tier1Catalog, 'utf8')) as unknown);
    const report = new Tier1QuorumAlignmentVerifier({ rules, catalog }).verify(parsed);
    out.push(...report.diagnostics);
    process.stderr.write(renderTier1AlignmentReport(report));
  }
  if (cli.monitorHeartbeat) {
    const endpoints = parseValidatorEndpoints(parsed);
    const timeoutMs = (cli.heartbeatTimeoutSeconds ?? 10) * 1000;
    if (endpoints.length === 0) {
      process.stderr.write(
        '--monitor-heartbeat: no [[VALIDATORS]] endpoints with HOST/PORT were advertised.\n',
      );
    }
    for (const endpoint of endpoints) {
      const report = await new OverlayHeartbeatWatchdog({ timeoutMs }).watch({
        host: endpoint.host,
        port: endpoint.port,
        ...(endpoint.publicKey === '' ? {} : { publicKey: endpoint.publicKey }),
      });
      // Monitoring output goes to stderr so --format json stays parseable.
      process.stderr.write(renderHeartbeatReport(report));
      if (report.ok) continue;

      const where = endpoint.path === undefined ? 'VALIDATORS' : `${endpoint.path}.HOST`;
      if (report.suddenClosure !== undefined) {
        out.push({
          rule: HEARTBEAT_SUDDEN_CLOSURE,
          severity: 'error',
          category: 'network',
          message: `Overlay session with ${endpoint.rawEndpoint} closed before a heartbeat was acknowledged: ${report.suddenClosure}`,
          path: where,
          suggestion:
            'Check middlebox idle timeouts and the peer logs, then reconnect and verify the peer is still in the validator set before routing consensus traffic through it.',
        });
      } else if (report.metrics.probesAcknowledged === 0) {
        out.push({
          rule: HEARTBEAT_UNRESPONSIVE,
          severity: 'error',
          category: 'network',
          message: `Advertised validator ${endpoint.rawEndpoint} did not acknowledge a single heartbeat within ${timeoutMs}ms`,
          path: where,
          suggestion:
            'Confirm the overlay port is reachable from your network and that the peer accepts heartbeat probes; remove it from rotation until it answers.',
        });
      } else if (report.metrics.erratic) {
        out.push({
          rule: HEARTBEAT_ERRATIC,
          severity: 'warning',
          category: 'network',
          message: `Validator ${endpoint.rawEndpoint} returned erratic heartbeat responses (${report.metrics.probesMissed} missed, jitter ${report.metrics.jitterMs?.toFixed(1) ?? 'n/a'}ms)`,
          path: where,
          suggestion:
            'Check the network path for packet loss before relying on this peer for quorum; stable latency matters more than the absolute value.',
        });
      }
    }
  }
  return out;
}

/** Recorded evidence files are JSON; an unreadable one is reported by the audit as invalid. */
async function readEvidence(path: string): Promise<unknown> {
  try {
    return JSON.parse(await readFile(resolve(path), 'utf8'));
  } catch {
    return undefined;
  }
}

/** `stellar-toml-lint benchmark-bridge-latency --receipts <file> [--corridor <s-d>]` */
async function benchmarkBridgeLatencyCommand(args: string[]): Promise<number> {
  let receipts: string | undefined;
  let corridor: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--receipts') receipts = requireValue(args, ++i, arg);
    else if (arg === '--corridor') corridor = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for benchmark-bridge-latency\n`);
      return 2;
    }
  }
  if (receipts === undefined) {
    process.stderr.write(
      'Usage: stellar-toml-lint benchmark-bridge-latency --receipts <file.json> [--corridor <source-dest>]\n',
    );
    return 2;
  }
  const result = benchmarkBridgeLatency(await readEvidence(receipts), { corridor });
  process.stdout.write(renderLatencyReport(result.corridors));
  for (const d of result.diagnostics)
    process.stderr.write(`${d.severity}: ${d.message} [${d.rule}]\n`);
  return result.diagnostics.some((d) => d.severity === 'error') ? 1 : 0;
}

/** `stellar-toml-lint audit-ciphers --domain <domain> [--port <n>]` */
async function auditCiphersCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  let port: number | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--domain') domain = requireValue(args, ++i, arg);
    else if (arg === '--port') port = Number(requireValue(args, ++i, arg));
    else {
      process.stderr.write(`Unknown option ${arg} for audit-ciphers\n`);
      return 2;
    }
  }
  if (domain === undefined || (port !== undefined && !Number.isInteger(port))) {
    process.stderr.write('Usage: stellar-toml-lint audit-ciphers --domain <domain> [--port <n>]\n');
    return 2;
  }
  const host = domain.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  const result = await auditTlsCiphers(host, port === undefined ? {} : { port });
  process.stdout.write(renderCipherReport(result.report));
  for (const d of result.diagnostics) {
    process.stdout.write(`${d.severity}: ${d.message} [${d.rule}]\n`);
  }
  return result.report.grade === 'F' || result.report.grade === null ? 1 : 0;
}

/**
 * Secrets are the one audit that halts the whole run: a leaked credential must
 * never reach a reporter (SARIF embeds source snippets) and no further network
 * work should happen with a compromised key in hand. All output is masked.
 */
async function auditSecretsOrHalt(
  parsed: Record<string, unknown> | undefined,
  source: string | undefined,
  rules: RuleOverrides,
): Promise<number | undefined> {
  const result = scanSecrets(source ?? '', parsed, { rules });
  if (!result.halt) return undefined;
  process.stderr.write(renderSecretReport(result));
  return 1;
}

/** `stellar-toml-lint audit-clawbacks --asset CODE:ISSUER [--horizon <url>] [--format json|markdown]` */
async function auditClawbacks(args: string[]): Promise<number> {
  let asset: string | undefined;
  let horizon = DEFAULT_HORIZON;
  let format = 'markdown';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--asset') asset = requireValue(args, ++i, arg);
    else if (arg === '--horizon') horizon = requireValue(args, ++i, arg);
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for audit-clawbacks\n`);
      return 2;
    }
  }
  if (asset === undefined || (format !== 'json' && format !== 'markdown')) {
    process.stderr.write(
      'Usage: stellar-toml-lint audit-clawbacks --asset <code:issuer> [--horizon <url>] [--format json|markdown]\n',
    );
    return 2;
  }
  try {
    const report = await new ClawbackAuditTrailGenerator(fetch, horizon).generate(
      parseAsset(asset),
    );
    process.stdout.write(
      format === 'json' ? renderClawbackJson(report) : renderClawbackMarkdown(report),
    );
    return report.unreferenced > 0 ? 1 : 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint dispatch-alert --webhook <url> --type slack|discord|pagerduty ...` */
async function dispatchAlert(args: string[]): Promise<number> {
  let webhook: string | undefined;
  let type: IncidentChannel | undefined;
  let severity: IncidentSeverity = 'warning';
  let title = 'stellar-toml-lint alert';
  let summary: string | undefined;
  let source: string | undefined;
  let rule: string | undefined;
  let dedupKey: string | undefined;
  let routingKey: string | undefined;
  let throttleMs: number | undefined;
  let resolved = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--webhook') webhook = requireValue(args, ++i, arg);
    else if (arg === '--type') type = requireValue(args, ++i, arg) as IncidentChannel;
    else if (arg === '--severity') severity = requireValue(args, ++i, arg) as IncidentSeverity;
    else if (arg === '--title') title = requireValue(args, ++i, arg);
    else if (arg === '--summary') summary = requireValue(args, ++i, arg);
    else if (arg === '--source') source = requireValue(args, ++i, arg);
    else if (arg === '--rule') rule = requireValue(args, ++i, arg);
    else if (arg === '--dedup-key') dedupKey = requireValue(args, ++i, arg);
    else if (arg === '--routing-key') routingKey = requireValue(args, ++i, arg);
    else if (arg === '--throttle-ms') throttleMs = Number(requireValue(args, ++i, arg));
    else if (arg === '--resolve') resolved = true;
    else {
      process.stderr.write(`Unknown option ${arg} for dispatch-alert\n`);
      return 2;
    }
  }

  if (webhook === undefined || type === undefined) {
    process.stderr.write(
      'Usage: stellar-toml-lint dispatch-alert --webhook <url> --type slack|discord|pagerduty ' +
        '[--severity critical|error|warning|info] [--title <text>] [--resolve]\n',
    );
    return 2;
  }
  if (type !== 'slack' && type !== 'discord' && type !== 'pagerduty') {
    process.stderr.write(`Unknown alert type "${type}". Expected slack, discord, or pagerduty.\n`);
    return 2;
  }

  const dispatcher = new IncidentWebhookDispatcher({
    ...(throttleMs !== undefined ? { throttleMs } : {}),
  });
  const targets = {
    ...(type === 'slack'
      ? { slack: webhook }
      : type === 'discord'
        ? { discord: webhook }
        : { pagerduty: webhook }),
    ...(routingKey !== undefined ? { pagerdutyRoutingKey: routingKey } : {}),
  };
  const incident = {
    title,
    severity,
    ...(summary !== undefined ? { summary } : {}),
    ...(source !== undefined ? { source } : {}),
    ...(rule !== undefined ? { rule } : {}),
    ...(dedupKey !== undefined ? { dedupKey } : {}),
  };

  const deliveries = resolved
    ? await dispatcher.resolve(incident, targets)
    : await dispatcher.dispatch(incident, targets, { force: true });
  process.stdout.write(renderIncidentReport(deliveries));
  return deliveries.every((delivery) => delivery.ok) ? 0 : 1;
}

/** `stellar-toml-lint --audit-offline-pwa <sw.js|manifest.json>` */
async function auditOfflinePwa(input: string): Promise<number> {
  const path = resolve(input);
  const readOptional = async (candidate: string): Promise<string | undefined> => {
    try {
      return await readFile(candidate, 'utf8');
    } catch {
      return undefined;
    }
  };

  try {
    const source = await readFile(path, 'utf8');
    const isManifest = path.toLowerCase().endsWith('.json');
    const serviceWorkerSource = isManifest
      ? ((await readOptional(resolve(dirname(path), 'sw.js'))) ??
        (await readOptional(resolve(dirname(path), 'service-worker.js'))) ??
        '')
      : source;
    const manifestSource = isManifest
      ? source
      : ((await readOptional(resolve(dirname(path), 'manifest.json'))) ?? '{}');

    const result = validateOfflinePwa(serviceWorkerSource, manifestSource);
    process.stdout.write(renderOfflineReport(result));
    return result.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint --audit-edge-compatibility <bundle.js>` */
async function auditEdgeCompatibility(input: string): Promise<number> {
  try {
    const source = await readFile(resolve(input), 'utf8');
    const result = verifyEdgeCompatibility(source);
    process.stdout.write(renderEdgeReport(result));
    return result.compatible ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint sync-directory --feed <url|file> [--format text|json]` */
async function syncDirectory(args: string[]): Promise<number> {
  let feed: string | undefined;
  let format: 'text' | 'json' = 'text';
  let concurrency = 8;
  let timeoutMs = 10_000;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--feed') feed = requireValue(args, ++i, arg);
    else if (arg === '--format') {
      const value = requireValue(args, ++i, arg);
      if (value !== 'text' && value !== 'json') {
        process.stderr.write(`Unknown format "${value}". Expected text or json.\n`);
        return 2;
      }
      format = value;
    } else if (arg === '--concurrency') {
      const value = Number(requireValue(args, ++i, arg));
      if (!Number.isInteger(value) || value < 1) {
        process.stderr.write('--concurrency expects a positive integer.\n');
        return 2;
      }
      concurrency = value;
    } else if (arg === '--timeout') {
      const value = Number(requireValue(args, ++i, arg));
      if (!Number.isFinite(value) || value <= 0) {
        process.stderr.write('--timeout expects a positive number of milliseconds.\n');
        return 2;
      }
      timeoutMs = value;
    } else {
      process.stderr.write(`Unknown option ${arg} for sync-directory\n`);
      return 2;
    }
  }

  if (feed === undefined) {
    process.stderr.write(
      'Usage: stellar-toml-lint sync-directory --feed <url|file> [--format text|json] ' +
        '[--concurrency <n>] [--timeout <ms>]\n',
    );
    return 2;
  }

  try {
    let payload: unknown;
    if (/^https?:\/\//i.test(feed)) {
      const response = await fetch(feed);
      if (!response.ok) throw new Error(`Could not fetch ${feed}: HTTP ${response.status}`);
      payload = await response.json();
    } else {
      payload = JSON.parse(await readFile(resolve(feed), 'utf8'));
    }

    const parsedFeed = parseDirectoryFeed(payload);
    const report = await new DirectorySyncVerifier({ concurrency, timeoutMs }).verify(
      parsedFeed.anchors,
      feed,
    );
    process.stdout.write(
      format === 'json'
        ? `${JSON.stringify(report, null, 2)}\n`
        : renderDirectorySyncReport(report),
    );
    for (const problem of parsedFeed.problems) process.stderr.write(`feed: ${problem}\n`);
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

async function readArchivePublicKey(input: string): Promise<string> {
  const maxBytes = 1024 * 1024;
  if (input.includes('-----BEGIN PGP PUBLIC KEY BLOCK-----')) {
    if (Buffer.byteLength(input, 'utf8') > maxBytes) {
      throw new Error('The supplied public key exceeds the 1 MiB size limit');
    }
    return input;
  }

  const stream = createReadStream(resolve(input));
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for await (const chunk of stream) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += bytes.length;
      if (size > maxBytes) {
        throw new Error('The public key file exceeds the 1 MiB size limit');
      }
      chunks.push(bytes);
    }
  } finally {
    stream.destroy();
  }
  return Buffer.concat(chunks, size).toString('utf8');
}

/** `stellar-toml-lint verify-archive-gpg --url <archive-url> --pubkey <key-file>` */
async function verifyArchiveGpgCommand(args: string[]): Promise<number> {
  let archiveUrl: string | undefined;
  let publicKeyInput: string | undefined;
  let signatureUrl: string | undefined;
  let trustedFingerprint: string | undefined;
  let format: 'text' | 'json' = 'text';
  let timeoutMs = 10_000;

  try {
    for (let index = 0; index < args.length; index++) {
      const arg = args[index] as string;
      if (arg === '--url') archiveUrl = requireValue(args, ++index, arg);
      else if (arg === '--pubkey') publicKeyInput = requireValue(args, ++index, arg);
      else if (arg === '--signature-url') signatureUrl = requireValue(args, ++index, arg);
      else if (arg === '--trusted-fingerprint') {
        trustedFingerprint = requireValue(args, ++index, arg);
      } else if (arg === '--format') {
        const value = requireValue(args, ++index, arg);
        if (value !== 'text' && value !== 'json') {
          process.stderr.write(`Unknown format "${value}". Expected text or json.\n`);
          return 2;
        }
        format = value;
      } else if (arg === '--timeout') {
        timeoutMs = Number(requireValue(args, ++index, arg));
        if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000) {
          process.stderr.write('--timeout expects an integer from 1 to 120000 milliseconds.\n');
          return 2;
        }
      } else {
        process.stderr.write(`Unknown option ${arg} for verify-archive-gpg\n`);
        return 2;
      }
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }

  if (archiveUrl === undefined || publicKeyInput === undefined) {
    process.stderr.write(
      'Usage: stellar-toml-lint verify-archive-gpg --url <archive-url> --pubkey <key-file> ' +
        '[--signature-url <url>] [--trusted-fingerprint <hex>] [--format text|json]\n',
    );
    return 2;
  }

  try {
    const publicKey = await readArchivePublicKey(publicKeyInput);
    const verifier = new ArchiveGpgVerifier({ timeoutMs });
    const result = await verifier.verifyArchive({
      archiveUrl,
      publicKey,
      ...(signatureUrl === undefined ? {} : { signatureUrl }),
      ...(trustedFingerprint === undefined ? {} : { trustedFingerprint }),
    });
    if (format === 'json') {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      process.stdout.write(`Archive GPG verification: ${result.status.toUpperCase()}\n`);
      if (result.checkpointSequence !== undefined) {
        process.stdout.write(`Checkpoint ledger: ${result.checkpointSequence}\n`);
      }
      if (result.payloadUrl !== undefined) process.stdout.write(`Payload: ${result.payloadUrl}\n`);
      if (result.signatureUrl !== undefined) {
        process.stdout.write(`Signature: ${result.signatureUrl}\n`);
      }
      for (const signer of result.signers) {
        process.stdout.write(
          `Signing key: ${signer.fingerprint} (${signer.algorithm}${signer.keyBits === undefined ? '' : `, ${signer.keyBits} bits`})\n`,
        );
        process.stdout.write(`Primary key: ${signer.primaryFingerprint}\n`);
      }
      process.stdout.write(
        `Cryptographic verification: ${result.cryptographicallyValid ? 'VALID' : 'FAILED'}\n`,
      );
      process.stdout.write(`Operator identity trust: ${result.identityTrust.toUpperCase()}\n`);
      if (result.error !== undefined) process.stdout.write(`Result: ${result.error}\n`);
    }
    return result.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint audit-wasm-simd --file <path.wasm> [--json]` */
async function auditWasmSimd(args: string[]): Promise<number> {
  let file: string | undefined;
  let json = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--file') file = requireValue(args, ++i, arg);
    else if (arg === '--json') json = true;
    else {
      process.stderr.write(`Unknown option ${arg} for audit-wasm-simd\n`);
      return 2;
    }
  }

  if (file === undefined) {
    process.stderr.write('Usage: stellar-toml-lint audit-wasm-simd --file <path.wasm> [--json]\n');
    return 2;
  }

  try {
    const bytes = new Uint8Array(await readFile(resolve(file)));
    const report = auditWasmBinary(bytes, { file });
    process.stdout.write(json ? `${JSON.stringify(report, null, 2)}\n` : renderSimdReport(report));
    return report.findings.some((finding) => finding.severity === 'error') ? 1 : 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}
const AUDIT_MAINTENANCE_USAGE = `stellar-toml-lint audit-maintenance --domain <domain> [options]

Verify anchor maintenance-mode responses: HTTP 503, RFC 9110 Retry-After,
Cache-Control: no-store, preserved CORS headers, structured JSON body and
continued /.well-known/stellar.toml availability.

OPTIONS
      --domain <domain>      Anchor domain or base URL (required)
      --endpoint <url>       Maintenance endpoint to probe (repeatable)
      --status-page <url>    Status page URL to check
      --timeout <ms>         Per-request timeout in milliseconds (default: 5000)
      --cors-origin <origin> Expected Access-Control-Allow-Origin value
      --json                 Print the structured report as JSON
`;

/** `stellar-toml-lint audit-maintenance --domain <domain>` */
async function auditMaintenanceCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  const endpoints: string[] = [];
  let statusPageUrl: string | undefined;
  let timeoutMs: number | undefined;
  let corsOrigin: string | undefined;
  let json = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '-h' || arg === '--help') {
      process.stdout.write(AUDIT_MAINTENANCE_USAGE);
      return 0;
    } else if (arg === '--domain') domain = requireValue(args, ++i, arg);
    else if (arg === '--endpoint') endpoints.push(requireValue(args, ++i, arg));
    else if (arg === '--status-page') statusPageUrl = requireValue(args, ++i, arg);
    else if (arg === '--timeout') {
      const value = Number(requireValue(args, ++i, arg));
      if (!Number.isInteger(value) || value < 1) {
        process.stderr.write('--timeout expects a positive integer number of milliseconds.\n');
        return 2;
      }
      timeoutMs = value;
    } else if (arg === '--cors-origin') corsOrigin = requireValue(args, ++i, arg);
    else if (arg === '--json') json = true;
    else {
      process.stderr.write(`Unknown option ${arg} for audit-maintenance\n`);
      return 2;
    }
  }

  if (domain === undefined) {
    process.stderr.write(AUDIT_MAINTENANCE_USAGE);
    return 2;
  }

  try {
    const verifier = new MaintenanceModeVerifier(fetch, {
      ...(endpoints.length > 0 ? { endpoints } : {}),
      ...(statusPageUrl !== undefined ? { statusPageUrl } : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      ...(corsOrigin !== undefined ? { corsOrigin } : {}),
    });
    const report = await verifier.verify(domain);
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : renderMaintenanceReport(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

const AUDIT_PAGINATION_USAGE = `stellar-toml-lint audit-pagination --url <endpoint> [options]

Walk a paginated SEP-6/SEP-24 /transactions or Horizon endpoint and verify
cursor continuity, duplicate-free pages, monotonic ordering and total counts.

OPTIONS
      --url <endpoint>    Paginated transactions endpoint (required)
      --limit <n>         Page size to walk (default: 2, 5 and 10)
      --order asc|desc    Expected ordering (default: URL order or asc)
      --max-pages <n>     Hard page-walk cap per page size (default: 50)
      --timeout <ms>      Per-request timeout in milliseconds (default: 5000)
      --token <jwt>       SEP-10 Bearer token for authenticated endpoints
      --json              Print the structured report as JSON
`;

/** `stellar-toml-lint audit-pagination --url <endpoint> [--limit 5]` */
async function auditPaginationCommand(args: string[]): Promise<number> {
  let url: string | undefined;
  let limit: number | undefined;
  let order: PaginationOrder | undefined;
  let maxPages: number | undefined;
  let timeoutMs: number | undefined;
  let token: string | undefined;
  let json = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '-h' || arg === '--help') {
      process.stdout.write(AUDIT_PAGINATION_USAGE);
      return 0;
    } else if (arg === '--url') url = requireValue(args, ++i, arg);
    else if (arg === '--limit') {
      const value = Number(requireValue(args, ++i, arg));
      if (!Number.isInteger(value) || value < 1) {
        process.stderr.write('--limit expects a positive integer.\n');
        return 2;
      }
      limit = value;
    } else if (arg === '--order') {
      const value = requireValue(args, ++i, arg);
      if (value !== 'asc' && value !== 'desc') {
        process.stderr.write('--order expects asc or desc.\n');
        return 2;
      }
      order = value;
    } else if (arg === '--max-pages') {
      const value = Number(requireValue(args, ++i, arg));
      if (!Number.isInteger(value) || value < 1) {
        process.stderr.write('--max-pages expects a positive integer.\n');
        return 2;
      }
      maxPages = value;
    } else if (arg === '--timeout') {
      const value = Number(requireValue(args, ++i, arg));
      if (!Number.isInteger(value) || value < 1) {
        process.stderr.write('--timeout expects a positive integer number of milliseconds.\n');
        return 2;
      }
      timeoutMs = value;
    } else if (arg === '--token') token = requireValue(args, ++i, arg);
    else if (arg === '--json') json = true;
    else {
      process.stderr.write(`Unknown option ${arg} for audit-pagination\n`);
      return 2;
    }
  }

  if (url === undefined) {
    process.stderr.write(AUDIT_PAGINATION_USAGE);
    return 2;
  }

  try {
    const verifier = new PaginationContinuityVerifier(fetch, {
      ...(limit !== undefined ? { pageSizes: [limit] } : {}),
      ...(order !== undefined ? { order } : {}),
      ...(maxPages !== undefined ? { maxPages } : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      ...(token !== undefined ? { token } : {}),
    });
    const report = await verifier.verify(url);
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : renderPaginationReport(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

const VERIFY_REPRODUCIBLE_USAGE = `stellar-toml-lint verify-reproducible --local <dir> [options]

Compare a local build directory against a reference SHA-256 manifest or an npm
.tgz tarball. Paths and line endings are normalised; extra, missing and modified
files plus embedded timestamps, absolute paths and volatile source maps fail.

OPTIONS
      --local <dir>          Local build directory, e.g. dist (required)
      --manifest <file>      Reference SHA-256 manifest JSON
      --tarball <file.tgz>   Reference gzipped npm tarball (alternative to manifest)
      --json                 Print the structured report as JSON
`;

/** `stellar-toml-lint verify-reproducible --local <dir> --manifest <manifest.json>` */
async function verifyReproducibleCommand(args: string[]): Promise<number> {
  let localDir: string | undefined;
  let manifestPath: string | undefined;
  let tarballPath: string | undefined;
  let json = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '-h' || arg === '--help') {
      process.stdout.write(VERIFY_REPRODUCIBLE_USAGE);
      return 0;
    } else if (arg === '--local') localDir = requireValue(args, ++i, arg);
    else if (arg === '--manifest') manifestPath = requireValue(args, ++i, arg);
    else if (arg === '--tarball') tarballPath = requireValue(args, ++i, arg);
    else if (arg === '--json') json = true;
    else {
      process.stderr.write(`Unknown option ${arg} for verify-reproducible\n`);
      return 2;
    }
  }

  if (localDir === undefined || (manifestPath === undefined && tarballPath === undefined)) {
    process.stderr.write(VERIFY_REPRODUCIBLE_USAGE);
    return 2;
  }

  try {
    const options: {
      localDir: string;
      manifest?: unknown;
      tarball?: Uint8Array;
    } = { localDir: resolve(localDir) };
    if (manifestPath !== undefined) {
      options.manifest = await readFile(resolve(manifestPath), 'utf8');
    } else if (tarballPath !== undefined) {
      options.tarball = new Uint8Array(await readFile(resolve(tarballPath)));
    }
    const verifier = new ReproducibleBuildVerifier(options);
    const report = await verifier.verify();
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : renderReproducibleReport(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

const BUN_AUDIT_EXTENSIONS = ['.ts', '.mts', '.js', '.mjs'];

/** Source files under `dir`, skipping declarations, tests and dependencies. */
async function collectBunAuditSources(dir: string): Promise<{ path: string; source: string }[]> {
  const files: { path: string; source: string }[] = [];
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== 'node_modules' && !entry.name.startsWith('.')) {
        files.push(...(await collectBunAuditSources(path)));
      }
    } else if (
      BUN_AUDIT_EXTENSIONS.some((extension) => entry.name.endsWith(extension)) &&
      !entry.name.endsWith('.d.ts') &&
      !/\.test\.[cm]?[jt]s$/.test(entry.name)
    ) {
      files.push({ path, source: await readFile(path, 'utf8') });
    }
  }
  return files;
}

/** `stellar-toml-lint audit-bun-compat [--root <dir>] [--json] [--strict]` */
async function auditBunCompatCommand(args: string[]): Promise<number> {
  let root = '.';
  let json = false;
  let strict = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--root') root = requireValue(args, ++i, arg);
    else if (arg === '--json') json = true;
    else if (arg === '--strict') strict = true;
    else {
      process.stderr.write(
        `Unknown option ${arg} for audit-bun-compat\nUsage: stellar-toml-lint audit-bun-compat [--root <dir>] [--json] [--strict]\n`,
      );
      return 2;
    }
  }

  try {
    const base = resolve(root);
    const packageJson = JSON.parse(await readFile(join(base, 'package.json'), 'utf8')) as unknown;
    // Audit the sources when they ship, otherwise the built output Bun will run.
    const sourceDir = (await stat(join(base, 'src')).catch(() => undefined))?.isDirectory()
      ? join(base, 'src')
      : join(base, 'dist');
    const files = (await collectBunAuditSources(sourceDir)).map((file) => ({
      ...file,
      path: file.path.slice(base.length + 1).replace(/\\/g, '/'),
    }));
    const report = new BunCompatibilityVerifier({ strict }).verify({ packageJson, files });
    process.stdout.write(json ? `${JSON.stringify(report, null, 2)}\n` : renderBunReport(report));
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint audit-wasm-memory --file <path.wasm> [--json]` */
async function auditWasmMemory(args: string[]): Promise<number> {
  let file: string | undefined;
  let json = false;
  let maxInitialPages: number | undefined;
  let maxStackSlots: number | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--file') file = requireValue(args, ++i, arg);
    else if (arg === '--json' || arg === '--format') {
      if (arg === '--json') json = true;
      else {
        const format = requireValue(args, ++i, arg);
        if (format !== 'text' && format !== 'json') {
          process.stderr.write(`Unknown format ${format} for audit-wasm-memory\n`);
          return 2;
        }
        json = format === 'json';
      }
    } else if (arg === '--max-initial-pages') {
      maxInitialPages = Number(requireValue(args, ++i, arg));
    } else if (arg === '--max-stack-slots') {
      maxStackSlots = Number(requireValue(args, ++i, arg));
    } else {
      process.stderr.write(`Unknown option ${arg} for audit-wasm-memory\n`);
      return 2;
    }
  }

  if (file === undefined) {
    process.stderr.write(
      'Usage: stellar-toml-lint audit-wasm-memory --file <path.wasm> [--format text|json]\n',
    );
    return 2;
  }

  try {
    const bytes = new Uint8Array(await readFile(resolve(file)));
    const report = analyzeWasmMemory(bytes, {
      file,
      ...(maxInitialPages !== undefined ? { maxInitialPages } : {}),
      ...(maxStackSlots !== undefined ? { maxStackSlots } : {}),
    });
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : renderMemoryHazardReport(report),
    );
    return report.findings.some((finding) => finding.severity === 'error') ? 1 : 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint auth-tree --xdr <txEnvelopeXdr> [--format text|json]` */
async function authTreeCommand(args: string[]): Promise<number> {
  let envelope: string | undefined;
  let file: string | undefined;
  let networkPassphrase: string | undefined;
  let rpcUrl: string | undefined;
  let latestLedger: number | undefined;
  let json = false;
  const authorizedIdentities: string[] = [];
  const allowedContracts: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--xdr') envelope = requireValue(args, ++i, arg);
    else if (arg === '--file') file = requireValue(args, ++i, arg);
    else if (arg === '--network') networkPassphrase = requireValue(args, ++i, arg);
    else if (arg === '--rpc-url') rpcUrl = requireValue(args, ++i, arg);
    else if (arg === '--latest-ledger') latestLedger = Number(requireValue(args, ++i, arg));
    else if (arg === '--signing-key' || arg === '--authorized-identity') {
      authorizedIdentities.push(requireValue(args, ++i, arg));
    } else if (arg === '--allow-contract') allowedContracts.push(requireValue(args, ++i, arg));
    else if (arg === '--json' || arg === '--format') {
      if (arg === '--json') json = true;
      else {
        const format = requireValue(args, ++i, arg);
        if (format !== 'text' && format !== 'json') {
          process.stderr.write(`Unknown format ${format} for auth-tree\n`);
          return 2;
        }
        json = format === 'json';
      }
    } else {
      process.stderr.write(`Unknown option ${arg} for auth-tree\n`);
      return 2;
    }
  }

  if (envelope === undefined && file === undefined) {
    process.stderr.write(
      'Usage: stellar-toml-lint auth-tree --xdr <txEnvelopeXdr> [--network <passphrase>] [--rpc-url <url>] [--format text|json]\n',
    );
    return 2;
  }

  try {
    const source = envelope ?? (await readFile(resolve(file as string), 'utf8')).trim();
    const simulator = new AuthTreeSimulator({
      ...(networkPassphrase !== undefined ? { networkPassphrase } : {}),
      ...(rpcUrl !== undefined ? { rpcUrl } : {}),
      ...(latestLedger !== undefined ? { latestLedger } : {}),
      authorizedIdentities,
      allowedContracts,
    });
    const report = await simulator.simulate(source);
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : renderAuthTreeReport(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/**
 * `stellar-toml-lint simulate-merge --source <G...> --dest <G...> [--horizon <url>]
 * [--source-snapshot <file>] [--dest-snapshot <file>] [--ledger <n>] [--format text|json]`
 *
 * Exit 0 when an AccountMergeOp would succeed now, 1 when it would not, 2 for a usage error or
 * an account that cannot be read.
 */
async function simulateMergeCommand(args: string[]): Promise<number> {
  let source: string | undefined;
  let destination: string | undefined;
  let sourceSnapshotPath: string | undefined;
  let destSnapshotPath: string | undefined;
  let horizon: string | undefined;
  let ledger: string | undefined;
  let json = false;

  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--source') source = requireValue(args, ++i, arg);
      else if (arg === '--dest' || arg === '--destination')
        destination = requireValue(args, ++i, arg);
      else if (arg === '--source-snapshot') sourceSnapshotPath = requireValue(args, ++i, arg);
      else if (arg === '--dest-snapshot') destSnapshotPath = requireValue(args, ++i, arg);
      else if (arg === '--horizon') horizon = requireValue(args, ++i, arg);
      else if (arg === '--ledger') ledger = requireValue(args, ++i, arg);
      else if (arg === '--json') json = true;
      else if (arg === '--format') {
        const format = requireValue(args, ++i, arg);
        if (format !== 'text' && format !== 'json') {
          process.stderr.write(`Unknown format ${format} for simulate-merge\n`);
          return 2;
        }
        json = format === 'json';
      } else {
        process.stderr.write(`Unknown option ${arg} for simulate-merge\n`);
        return 2;
      }
    }

    if (source === undefined || destination === undefined) {
      process.stderr.write(
        'Usage: stellar-toml-lint simulate-merge --source <G...> --dest <G...> [--horizon <url>] [--source-snapshot <file>] [--dest-snapshot <file>] [--ledger <n>] [--format text|json]\n',
      );
      return 2;
    }
    if (ledger !== undefined && !/^\d+$/.test(ledger)) {
      process.stderr.write('--ledger must be a ledger sequence number\n');
      return 2;
    }

    const readSnapshot = async (
      path: string,
    ): Promise<ReturnType<typeof parseAccountSnapshot> | null> => {
      const raw: unknown = JSON.parse(await readFile(resolve(path), 'utf8'));
      return raw === null ? null : parseAccountSnapshot(raw, path);
    };
    const sourceSnapshot =
      sourceSnapshotPath !== undefined ? await readSnapshot(sourceSnapshotPath) : undefined;
    if (sourceSnapshot === null)
      throw new Error(`${sourceSnapshotPath}: the source account must exist`);
    const destinationSnapshot =
      destSnapshotPath !== undefined ? await readSnapshot(destSnapshotPath) : undefined;

    const simulator = new AccountMergeSimulator(
      horizon !== undefined ? { horizonUrl: horizon } : {},
    );
    const report = await simulator.run({
      source,
      destination,
      ...(sourceSnapshot !== undefined ? { sourceSnapshot } : {}),
      ...(destinationSnapshot !== undefined ? { destinationSnapshot } : {}),
      ...(ledger !== undefined ? { ledgerSequence: BigInt(ledger) } : {}),
    });
    process.stdout.write(json ? `${JSON.stringify(report, null, 2)}\n` : renderMergeReport(report));
    return report.mergeable ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

async function simulateLpOpCommand(args: string[]): Promise<number> {
  let envelope: string | undefined;
  let envelopeFile: string | undefined;
  let poolId: string | undefined;
  let snapshotPath: string | undefined;
  let horizon: string | undefined;
  let reserveA: string | undefined;
  let reserveB: string | undefined;
  let totalShares: string | undefined;
  let json = false;
  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--xdr') envelope = requireValue(args, ++i, arg);
      else if (arg === '--xdr-file' || arg === '--file')
        envelopeFile = requireValue(args, ++i, arg);
      else if (arg === '--pool-id') poolId = requireValue(args, ++i, arg);
      else if (arg === '--pool-snapshot') snapshotPath = requireValue(args, ++i, arg);
      else if (arg === '--horizon') horizon = requireValue(args, ++i, arg);
      else if (arg === '--reserve-a') reserveA = requireValue(args, ++i, arg);
      else if (arg === '--reserve-b') reserveB = requireValue(args, ++i, arg);
      else if (arg === '--total-shares') totalShares = requireValue(args, ++i, arg);
      else if (arg === '--json') json = true;
      else if (arg === '--format') {
        const format = requireValue(args, ++i, arg);
        if (format !== 'text' && format !== 'json') {
          process.stderr.write(`Unknown format ${format} for simulate-lp-op\n`);
          return 2;
        }
        json = format === 'json';
      } else {
        process.stderr.write(`Unknown option ${arg} for simulate-lp-op\n`);
        return 2;
      }
    }

    if ((envelope === undefined && envelopeFile === undefined) || poolId === undefined) {
      process.stderr.write(
        'Usage: stellar-toml-lint simulate-lp-op --xdr <envelope_xdr> --pool-id <id> [--pool-snapshot <file>] [--horizon <url>] [--reserve-a <amount>] [--reserve-b <amount>] [--total-shares <amount>] [--xdr-file <file>] [--format text|json]\n',
      );
      return 2;
    }
    if (!/^[0-9a-f]{64}$/i.test(poolId)) {
      process.stderr.write(`${poolId} is not a valid 64-character hex liquidity pool id\n`);
      return 2;
    }

    const directProvided = [reserveA, reserveB, totalShares].filter(
      (value) => value !== undefined,
    ).length;
    if (directProvided > 0 && directProvided < 3) {
      process.stderr.write(
        '--reserve-a, --reserve-b and --total-shares must be supplied together\n',
      );
      return 2;
    }

    if (envelope === undefined && envelopeFile !== undefined) {
      envelope = (await readFile(resolve(envelopeFile), 'utf8')).trim();
    }
    let pool: AmmPoolStateInput | undefined;
    if (snapshotPath !== undefined) {
      const raw: unknown = JSON.parse(await readFile(resolve(snapshotPath), 'utf8'));
      pool = parsePoolSnapshot(raw, poolId);
    } else if (directProvided === 3) {
      pool = {
        liquidityPoolId: poolId,
        reserveA: parseAmount(reserveA as string, 'reserveA'),
        reserveB: parseAmount(reserveB as string, 'reserveB'),
        totalPoolShares: parseAmount(totalShares as string, 'totalPoolShares'),
      };
    }

    const simulator = new AmmDepositWithdrawSimulator(
      horizon !== undefined ? { horizonUrl: horizon } : {},
    );
    const report =
      pool !== undefined
        ? simulator.simulate({ envelopeXdr: envelope as string, pool, poolId })
        : await simulator.run({ envelopeXdr: envelope as string, poolId });
    process.stdout.write(json ? `${JSON.stringify(report, null, 2)}\n` : renderAmmReport(report));
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** Files whose envelopes an `--envelopes` argument names: a glob, a directory, or one file. */
async function expandEnvelopePaths(pattern: string): Promise<string[]> {
  if (hasMagic(pattern)) {
    const matches = await expandGlob(pattern);
    if (matches.length === 0) throw new Error(`No files matched "${pattern}".`);
    return matches;
  }
  const info = await stat(resolve(pattern)).catch(() => undefined);
  if (info === undefined) throw new Error(`Cannot read "${pattern}".`);
  if (!info.isDirectory()) return [pattern];
  const entries = await readdir(resolve(pattern), { withFileTypes: true });
  const files = entries
    .filter((e) => e.isFile() && !e.name.startsWith('.'))
    .map((e) => join(pattern, e.name))
    .sort();
  if (files.length === 0) throw new Error(`The directory "${pattern}" holds no files.`);
  return files;
}

/**
 * `stellar-toml-lint audit-bump-seq --current-seq <n> --bump-to <m> [--envelopes <glob|dir>]
 * [--account <G...>] [--network <name|passphrase>] [--warn-headroom <n>] [--format text|json]`
 *
 * Exit 0 when the bump is safe, 1 when it has an error finding (a no-op or backward bump, or
 * one that exhausts the sequence space), 2 for a usage error.
 */
async function auditBumpSeqCommand(args: string[]): Promise<number> {
  let currentSeq: string | undefined;
  let bumpTo: string | undefined;
  let account: string | undefined;
  let network: string | undefined;
  let warnHeadroom: string | undefined;
  const patterns: string[] = [];
  let json = false;

  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      // Sequence numbers are read raw: a "-5" must fail as a bad number, not as a missing value.
      if (arg === '--current-seq') currentSeq = args[++i];
      else if (arg === '--bump-to') bumpTo = args[++i];
      else if (arg === '--warn-headroom') warnHeadroom = requireValue(args, ++i, arg);
      else if (arg === '--account') account = requireValue(args, ++i, arg);
      else if (arg === '--network') network = requireValue(args, ++i, arg);
      else if (arg === '--envelopes') patterns.push(requireValue(args, ++i, arg));
      else if (arg === '--json') json = true;
      else if (arg === '--format') {
        const format = requireValue(args, ++i, arg);
        if (format !== 'text' && format !== 'json') {
          process.stderr.write(`Unknown format ${format} for audit-bump-seq\n`);
          return 2;
        }
        json = format === 'json';
      } else {
        process.stderr.write(`Unknown option ${arg} for audit-bump-seq\n`);
        return 2;
      }
    }

    if (currentSeq === undefined || bumpTo === undefined) {
      process.stderr.write(
        'Usage: stellar-toml-lint audit-bump-seq --current-seq <n> --bump-to <m> [--envelopes <glob|dir>] [--account <G...>] [--network public|testnet|futurenet|<passphrase>] [--format text|json]\n',
      );
      return 2;
    }

    const envelopes: EnvelopeInput[] = [];
    for (const pattern of patterns) {
      for (const path of await expandEnvelopePaths(pattern)) {
        envelopes.push(...parseEnvelopeFile(path, await readFile(resolve(path), 'utf8')));
      }
    }

    const analyzer = new BumpSequenceAnalyzer({
      ...(network !== undefined ? { networkPassphrase: resolveNetworkPassphrase(network) } : {}),
      ...(warnHeadroom !== undefined
        ? { warnHeadroom: parseSequence('--warn-headroom', warnHeadroom) }
        : {}),
    });
    const report = analyzer.analyze({
      currentSeq,
      bumpTo,
      envelopes,
      ...(account !== undefined ? { account } : {}),
    });
    process.stdout.write(json ? `${JSON.stringify(report, null, 2)}\n` : analyzer.render(report));
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** Parses `--format text|json` for the audit subcommands below. */
function readOutputFormat(value: string, command: string): 'text' | 'json' {
  if (value !== 'text' && value !== 'json')
    throw new UsageError(`Unknown format ${value} for ${command}`);
  return value;
}

/** A mistake in how a subcommand was invoked: printed as is, exit code 2. */
class UsageError extends Error {}

/** Looks for `.stellartomlrc.json` in `startDir` and its parents. */
async function findConfigFile(startDir: string): Promise<string | undefined> {
  let dir = resolve(startDir);
  for (;;) {
    const candidate = join(dir, CONFIG_FILENAME);
    if (
      await stat(candidate).then(
        (s) => s.isFile(),
        () => false,
      )
    )
      return candidate;
    const parent = dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
}

/** Reads the `rules` of a config file without rejecting unknown ids, so the audit can report them. */
async function readConfigRules(path: string): Promise<RuleOverrides> {
  let raw: unknown;
  try {
    raw = JSON.parse(await readFile(path, 'utf8'));
  } catch (error) {
    throw new UsageError(`Cannot read ${path}: ${message(error)}`);
  }
  const rules = (raw as { rules?: unknown } | null)?.rules ?? {};
  if (typeof rules !== 'object' || rules === null || Array.isArray(rules)) {
    throw new UsageError(`${path}: "rules" must be an object`);
  }
  const out: RuleOverrides = {};
  for (const [id, setting] of Object.entries(rules)) {
    if (setting !== 'off' && setting !== 'error' && setting !== 'warning' && setting !== 'info') {
      throw new UsageError(`${path}: rule "${id}" must be off, error, warning or info`);
    }
    out[id] = setting;
  }
  return out;
}

/**
 * `stellar-toml-lint audit-config [--preset <name>] [--config <file>] [--policy <file>]
 * [--off|--warn|--error <rule>] [--unused-disables] [--profile-rules] [--slow-ms <n>]
 * [--strict] [--format text|json] [file...]`
 *
 * Exit 1 when a finding is an error (or any finding, with `--strict`), 2 for a usage error.
 */
async function auditConfigCommand(args: string[]): Promise<number> {
  let presetName: PresetName | undefined;
  let configPath: string | undefined;
  const policyPaths: string[] = [];
  const cliRules: RuleOverrides = {};
  let unusedDisables = false;
  let profileRules = false;
  let strict = false;
  let json = false;
  let slowMs: number | undefined;
  const inputs: string[] = [];

  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--preset') presetName = resolvePreset(requireValue(args, ++i, arg)).name;
      else if (arg === '--config') configPath = requireValue(args, ++i, arg);
      else if (arg === '--policy') policyPaths.push(requireValue(args, ++i, arg));
      else if (arg === '--off' || arg === '--warn' || arg === '--error') {
        cliRules[requireValue(args, ++i, arg)] =
          arg === '--off' ? 'off' : arg === '--warn' ? 'warning' : 'error';
      } else if (arg === '--unused-disables' || arg === '--report-unused-disable-directives') {
        unusedDisables = true;
      } else if (arg === '--profile-rules') profileRules = true;
      else if (arg === '--strict') strict = true;
      else if (arg === '--json') json = true;
      else if (arg === '--format')
        json = readOutputFormat(requireValue(args, ++i, arg), 'audit-config') === 'json';
      else if (arg === '--slow-ms') {
        slowMs = Number(requireValue(args, ++i, arg));
        if (!Number.isFinite(slowMs) || slowMs < 0)
          throw new UsageError('--slow-ms expects a non-negative number');
      } else if (arg.startsWith('-')) {
        throw new UsageError(`Unknown option ${arg} for audit-config`);
      } else inputs.push(arg);
    }

    const files =
      unusedDisables || profileRules
        ? await expandInputs(inputs.length > 0 ? inputs : [DEFAULT_PATH])
        : [];

    const layers: ConfigLayer[] = [];
    if (presetName !== undefined) {
      layers.push({
        name: `preset:${presetName}`,
        kind: 'preset',
        rules: PRESETS[presetName].rules,
      });
    }
    const configFile =
      configPath ??
      (await findConfigFile(files[0] !== undefined ? dirname(resolve(files[0])) : process.cwd()));
    if (configFile !== undefined) {
      layers.push({
        name: basename(configFile),
        kind: 'config',
        rules: await readConfigRules(resolve(configFile)),
      });
    }
    const policies: PolicyPackRules[] = [];
    for (const path of policyPaths) {
      const policy = await loadPolicy(path);
      policies.push({
        name: policy.name,
        rules: policy.rules.map((r) => ({ id: r.id, severity: r.severity })),
      });
    }
    if (Object.keys(cliRules).length > 0)
      layers.push({ name: 'command line', kind: 'cli', rules: cliRules });

    const analyzer = new PolicyEffectivenessAnalyzer();
    const trace = analyzer.trace(layers, policies);
    const sources = await Promise.all(
      files.map(async (name) => ({ name, source: await readFile(resolve(name), 'utf8') })),
    );

    const directives = unusedDisables
      ? sources.map((f) => ({
          file: f.name,
          ...analyzer.analyzeDirectives(f.source, { file: f.name, rules: trace.effective }),
        }))
      : undefined;
    const profile = profileRules
      ? analyzer.profile(sources, {
          rules: trace.effective,
          ...(slowMs !== undefined ? { slowMs } : {}),
        })
      : undefined;

    if (json) {
      process.stdout.write(
        `${JSON.stringify({ trace, ...(directives !== undefined ? { directives } : {}), ...(profile !== undefined ? { profile } : {}) }, null, 2)}\n`,
      );
    } else {
      process.stdout.write(renderTrace(trace));
      for (const d of directives ?? [])
        process.stdout.write(`\n${d.file}\n${renderDirectives(d.directives, d.findings)}`);
      if (profile !== undefined) process.stdout.write(`\n${renderProfile(profile)}`);
    }
    const findings = [...trace.findings, ...(directives ?? []).flatMap((d) => d.findings)];
    return findings.some((f) => f.severity === 'error' || (strict && f.severity === 'warning'))
      ? 1
      : 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/**
 * `stellar-toml-lint compliance-evidence --input <report.json> [--framework <list>]
 * [--format markdown|json] [--timestamp <iso>]`
 *
 * The input is a `--format json` report, optionally with a `checks` array of audit results
 * (`{ "id": "audit-ciphers", "status": "pass" }`). Exit 1 when a control fails, 2 for a usage error.
 */
async function complianceEvidenceCommand(args: string[]): Promise<number> {
  let input: string | undefined;
  let frameworks: Framework[] = [...FRAMEWORKS];
  let json = false;
  let timestamp: string | undefined;
  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--input') input = requireValue(args, ++i, arg);
      else if (arg === '--framework') frameworks = parseFrameworks(requireValue(args, ++i, arg));
      else if (arg === '--timestamp') timestamp = requireValue(args, ++i, arg);
      else if (arg === '--format') {
        const format = requireValue(args, ++i, arg);
        if (format !== 'markdown' && format !== 'json')
          throw new UsageError(`Unknown format ${format} for compliance-evidence`);
        json = format === 'json';
      } else throw new UsageError(`Unknown option ${arg} for compliance-evidence`);
    }
    if (input === undefined) {
      process.stderr.write(
        'Usage: stellar-toml-lint compliance-evidence --input <report.json> [--framework soc2|iso27001|nist-csf|all] [--format markdown|json] [--timestamp <iso>]\n',
      );
      return 2;
    }
    if (timestamp !== undefined && Number.isNaN(Date.parse(timestamp))) {
      throw new UsageError('--timestamp must be an ISO 8601 date and time');
    }
    const text = await readFile(resolve(input), 'utf8');
    let raw: { file?: unknown; diagnostics?: unknown; checks?: unknown };
    try {
      raw = JSON.parse(text) as typeof raw;
    } catch (error) {
      throw new UsageError(`${input} is not valid JSON: ${message(error)}`);
    }
    if (typeof raw !== 'object' || raw === null || !Array.isArray(raw.diagnostics)) {
      throw new UsageError(`${input} is not a --format json report: it has no "diagnostics" array`);
    }
    const severities = ['error', 'warning', 'info'];
    const diagnostics: EvidenceDiagnostic[] = raw.diagnostics.map((d: unknown, index: number) => {
      const item = d as {
        rule?: unknown;
        severity?: unknown;
        position?: { line?: unknown; column?: unknown };
      };
      if (
        typeof item?.rule !== 'string' ||
        typeof item.severity !== 'string' ||
        !severities.includes(item.severity)
      ) {
        throw new UsageError(
          `${input}: diagnostics[${index}] needs a "rule" and a severity of error, warning or info`,
        );
      }
      const position = item.position;
      return {
        rule: item.rule,
        severity: item.severity as EvidenceDiagnostic['severity'],
        ...(typeof position?.line === 'number' && typeof position.column === 'number'
          ? { position: { line: position.line, column: position.column } }
          : {}),
      };
    });
    const checks: AuditCheckResult[] = [];
    for (const [index, c] of (Array.isArray(raw.checks) ? raw.checks : []).entries()) {
      const item = c as Partial<AuditCheckResult> | null;
      if (
        typeof item?.id !== 'string' ||
        (item.status !== 'pass' && item.status !== 'fail' && item.status !== 'warning')
      ) {
        throw new UsageError(
          `${input}: checks[${index}] needs an "id" and a status of pass, fail or warning`,
        );
      }
      checks.push({
        id: item.id,
        status: item.status,
        ...(typeof item.detail === 'string' ? { detail: item.detail } : {}),
        ...(typeof item.timestamp === 'string' ? { timestamp: item.timestamp } : {}),
      });
    }
    const mapper = new ComplianceControlMapper({ rules: allRules });
    const packet = mapper.build(
      { file: typeof raw.file === 'string' ? raw.file : input, diagnostics, checks },
      {
        frameworks,
        artifact: { name: input, sha256: sha256Hex(text) },
        generatedAt: timestamp ?? new Date().toISOString(),
      },
    );
    process.stdout.write(
      json ? `${JSON.stringify(packet, null, 2)}\n` : renderCompliancePacket(packet),
    );
    return packet.summary.fail > 0 ? 1 : 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** Splits a comma list, trimming and dropping empty items. */
function splitList(value: string): string[] {
  return value
    .split(',')
    .map((v) => v.trim())
    .filter((v) => v !== '');
}

/** Reads a positive integer option, or throws a usage error. */
function positiveInt(value: string, flag: string): number {
  const n = Number(value);
  if (!Number.isInteger(n) || n <= 0)
    throw new UsageError(`${flag} expects a positive whole number`);
  return n;
}

/**
 * `stellar-toml-lint audit-cdn-cache --domain <domain> [--edge-urls <list>] [--edge-host <host>]
 * [--max-ttl <s>] [--timeout <ms>] [--concurrency <n>] [--format text|json]`
 *
 * Exit 1 when the endpoints disagree or a cache-header error is found, 2 for a usage error.
 */
async function auditCdnCacheCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  let edgeUrls: string[] = [];
  let edgeHost: string | undefined;
  let maxTtl: number | undefined;
  let timeout: number | undefined;
  let concurrency: number | undefined;
  let json = false;
  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--domain') domain = requireValue(args, ++i, arg);
      else if (arg === '--edge-urls') edgeUrls = splitList(requireValue(args, ++i, arg));
      else if (arg === '--edge-host') edgeHost = requireValue(args, ++i, arg);
      else if (arg === '--max-ttl') maxTtl = positiveInt(requireValue(args, ++i, arg), arg);
      else if (arg === '--timeout') timeout = positiveInt(requireValue(args, ++i, arg), arg);
      else if (arg === '--concurrency')
        concurrency = positiveInt(requireValue(args, ++i, arg), arg);
      else if (arg === '--json') json = true;
      else if (arg === '--format')
        json = readOutputFormat(requireValue(args, ++i, arg), 'audit-cdn-cache') === 'json';
      else throw new UsageError(`Unknown option ${arg} for audit-cdn-cache`);
    }
    if (domain === undefined) {
      process.stderr.write(
        'Usage: stellar-toml-lint audit-cdn-cache --domain <domain> [--edge-urls <list>] [--edge-host <host>] [--max-ttl <s>] [--timeout <ms>] [--concurrency <n>] [--format text|json]\n',
      );
      return 2;
    }
    const base = domain.includes('://') ? domain.replace(/\/+$/u, '') : `https://${domain}`;
    const publicUrl = `${base}/.well-known/stellar.toml`;
    assertProbeUrl(publicUrl);
    const targets: CdnProbeTarget[] = [{ name: 'public', url: publicUrl }];
    const used = new Set(['public']);
    for (const url of edgeUrls) {
      const parsed = assertProbeUrl(url);
      let name = parsed.host;
      for (let n = 2; used.has(name); n++) name = `${parsed.host}#${n}`;
      used.add(name);
      targets.push({ name, url, ...(edgeHost !== undefined ? { hostHeader: edgeHost } : {}) });
    }
    const detector = new CdnCacheCoherenceDetector({
      ...(maxTtl !== undefined ? { maxTtlSeconds: maxTtl } : {}),
      ...(timeout !== undefined ? { timeoutMs: timeout } : {}),
      ...(concurrency !== undefined ? { concurrency } : {}),
    });
    const report = await detector.audit(domain, targets);
    process.stdout.write(json ? `${JSON.stringify(report, null, 2)}\n` : renderCdnReport(report));
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/**
 * `stellar-toml-lint audit-split-dns (--domain <domain> | --file <stellar.toml>) [--host <name>]
 * [--doh <name=url>] [--no-system] [--ttl-skew <s>] [--format text|json]`
 *
 * Exit 1 when an inconsistency is an error, 2 for a usage error.
 */
async function auditSplitDnsCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  let file: string | undefined;
  const extraHosts: string[] = [];
  const dohSpecs: string[] = [];
  let useSystem = true;
  let ttlSkew: number | undefined;
  let json = false;
  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--domain') domain = requireValue(args, ++i, arg);
      else if (arg === '--file') file = requireValue(args, ++i, arg);
      else if (arg === '--host') extraHosts.push(requireValue(args, ++i, arg).toLowerCase());
      else if (arg === '--doh') dohSpecs.push(requireValue(args, ++i, arg));
      else if (arg === '--no-system') useSystem = false;
      else if (arg === '--ttl-skew') ttlSkew = positiveInt(requireValue(args, ++i, arg), arg);
      else if (arg === '--json') json = true;
      else if (arg === '--format')
        json = readOutputFormat(requireValue(args, ++i, arg), 'audit-split-dns') === 'json';
      else throw new UsageError(`Unknown option ${arg} for audit-split-dns`);
    }
    if (domain === undefined && file === undefined && extraHosts.length === 0) {
      process.stderr.write(
        'Usage: stellar-toml-lint audit-split-dns (--domain <domain> | --file <stellar.toml>) [--host <name>] [--doh <name=url>] [--no-system] [--ttl-skew <s>] [--format text|json]\n',
      );
      return 2;
    }

    const hosts: HostRef[] = [];
    let text: string | undefined;
    if (file !== undefined) text = await readFile(resolve(file), 'utf8');
    else if (domain !== undefined) {
      const host = domain.replace(/^https?:\/\//u, '').replace(/\/.*$/u, '');
      const response = await fetch(`https://${host}/.well-known/stellar.toml`, {
        signal: AbortSignal.timeout(10_000),
      });
      if (!response.ok)
        throw new UsageError(
          `https://${host}/.well-known/stellar.toml returned HTTP ${response.status}`,
        );
      text = await response.text();
    }
    if (text !== undefined) hosts.push(...extractHosts(parseToml(text) as Record<string, unknown>));
    for (const host of extraHosts) hosts.push({ host, key: '--host', sep: 'n/a' });

    const resolvers: DnsResolver[] = [];
    if (useSystem) resolvers.push(createSystemResolver());
    const endpoints = dohSpecs.length > 0 ? dohSpecs.map(parseDohSpec) : DEFAULT_DOH_ENDPOINTS;
    const names = new Set(resolvers.map((r) => r.name));
    for (const endpoint of endpoints) {
      let name = endpoint.name;
      for (let n = 2; names.has(name); n++) name = `${endpoint.name}#${n}`;
      names.add(name);
      resolvers.push(createDohResolver({ ...endpoint, name }));
    }
    if (resolvers.length < 2)
      throw new UsageError(
        'Comparing needs at least two resolvers: use --doh twice, or leave the system resolver on.',
      );

    const checker = new SplitHorizonDnsChecker({
      resolvers,
      ...(ttlSkew !== undefined ? { ttlSkewSeconds: ttlSkew } : {}),
    });
    const report = await checker.check(hosts);
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : renderSplitHorizonReport(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** Parses `--doh name=https://resolver/path` (or just the URL), https only unless loopback. */
function parseDohSpec(spec: string): { name: string; url: string } {
  const eq = spec.indexOf('=');
  const hasName = eq > 0 && !spec.slice(0, eq).includes('/') && !spec.slice(0, eq).includes(':');
  const url = hasName ? spec.slice(eq + 1) : spec;
  const parsed = assertProbeUrl(url);
  return { name: hasName ? spec.slice(0, eq) : parsed.host, url };
}

/** `stellar-toml-lint audit-signature-replay --file <path.wasm> [--json]` */
async function auditSignatureReplayCommand(args: string[]): Promise<number> {
  let file: string | undefined;
  let json = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--file') file = requireValue(args, ++i, arg);
    else if (arg === '--json' || arg === '--format') {
      if (arg === '--json') json = true;
      else {
        const format = requireValue(args, ++i, arg);
        if (format !== 'text' && format !== 'json') {
          process.stderr.write(`Unknown format ${format} for audit-signature-replay\n`);
          return 2;
        }
        json = format === 'json';
      }
    } else {
      process.stderr.write(`Unknown option ${arg} for audit-signature-replay\n`);
      return 2;
    }
  }

  if (file === undefined) {
    process.stderr.write(
      'Usage: stellar-toml-lint audit-signature-replay --file <path.wasm> [--format text|json]\n',
    );
    return 2;
  }

  try {
    const bytes = new Uint8Array(await readFile(resolve(file)));
    const report = auditSignatureReplay(bytes, { file });
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : renderSignatureReplayReport(report),
    );
    return report.findings.some((finding) => finding.severity === 'error') ? 1 : 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

const VERIFY_PROVENANCE_USAGE = `stellar-toml-lint verify-provenance --artifact <file> --provenance <file> [options]

Verify an in-toto / Sigstore provenance document against an artifact and grade
its SLSA build level.

OPTIONS
      --artifact <file>              Artifact the attestation describes (required)
      --provenance <file>            DSSE envelope, Sigstore bundle, or *.intoto.jsonl (required)
      --expected-builder <id>        Require this builder identity
      --expected-repository <repo>   Require this source repository
      --expected-commit <sha>        Require this source commit
      --expected-trigger <event>     Require this workflow trigger (push, release, …)
      --trusted-key <pem|file>       Public key allowed to sign provenance (repeatable)
      --trusted-certificate <sha256> Allowed signing certificate fingerprint (repeatable)
      --trusted-root <pem|file>      Root CA the bundle chain must terminate in (repeatable)
      --require-level <0|1|2|3>      Minimum SLSA level (default 1)
      --json                         Print the structured report as JSON
`;

/** `stellar-toml-lint verify-provenance --artifact <file> --provenance <file>` */
async function verifyProvenance(args: string[]): Promise<number> {
  let artifactPath: string | undefined;
  let provenancePath: string | undefined;
  let json = false;
  let requiredLevel: SlsaLevel | undefined;
  let expectedBuilderId: string | undefined;
  let expectedSourceRepository: string | undefined;
  let expectedCommitSha: string | undefined;
  let expectedWorkflowTrigger: string | undefined;
  const trustedPublicKeys: string[] = [];
  const trustedCertificateSha256: string[] = [];
  const trustedRootCertificates: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '-h' || arg === '--help') {
      process.stdout.write(VERIFY_PROVENANCE_USAGE);
      return 0;
    } else if (arg === '--artifact') artifactPath = requireValue(args, ++i, arg);
    else if (arg === '--provenance') provenancePath = requireValue(args, ++i, arg);
    else if (arg === '--json') json = true;
    else if (arg === '--expected-builder') expectedBuilderId = requireValue(args, ++i, arg);
    else if (arg === '--expected-repository') {
      expectedSourceRepository = requireValue(args, ++i, arg);
    } else if (arg === '--expected-commit') expectedCommitSha = requireValue(args, ++i, arg);
    else if (arg === '--expected-trigger') {
      expectedWorkflowTrigger = requireValue(args, ++i, arg);
    } else if (arg === '--trusted-key') {
      const value = requireValue(args, ++i, arg);
      trustedPublicKeys.push(
        value.includes('BEGIN PUBLIC KEY') ? value : await readFile(resolve(value), 'utf8'),
      );
    } else if (arg === '--trusted-certificate') {
      trustedCertificateSha256.push(requireValue(args, ++i, arg));
    } else if (arg === '--trusted-root') {
      const value = requireValue(args, ++i, arg);
      trustedRootCertificates.push(
        value.includes('BEGIN CERTIFICATE') ? value : await readFile(resolve(value), 'utf8'),
      );
    } else if (arg === '--require-level') {
      const value = Number(requireValue(args, ++i, arg));
      if (value !== 0 && value !== 1 && value !== 2 && value !== 3) {
        process.stderr.write('--require-level expects 0, 1, 2, or 3.\n');
        return 2;
      }
      requiredLevel = value;
    } else {
      process.stderr.write(`Unknown option ${arg} for verify-provenance\n`);
      return 2;
    }
  }

  if (artifactPath === undefined || provenancePath === undefined) {
    process.stderr.write(VERIFY_PROVENANCE_USAGE);
    return 2;
  }

  try {
    const artifact = new Uint8Array(await readFile(resolve(artifactPath)));
    const provenance = await readFile(resolve(provenancePath), 'utf8');
    const report = verifySlsaProvenance(artifact, provenance, {
      artifactName: basename(artifactPath),
      ...(requiredLevel !== undefined ? { requiredLevel } : {}),
      ...(expectedBuilderId !== undefined ? { expectedBuilderId } : {}),
      ...(expectedSourceRepository !== undefined ? { expectedSourceRepository } : {}),
      ...(expectedCommitSha !== undefined ? { expectedCommitSha } : {}),
      ...(expectedWorkflowTrigger !== undefined ? { expectedWorkflowTrigger } : {}),
      ...(trustedPublicKeys.length > 0 ? { trustedPublicKeys } : {}),
      ...(trustedCertificateSha256.length > 0 ? { trustedCertificateSha256 } : {}),
      ...(trustedRootCertificates.length > 0 ? { trustedRootCertificates } : {}),
    });
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : renderProvenanceReport(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

const AUDIT_DOCKERFILE_USAGE = `stellar-toml-lint audit-dockerfile [options]

Audit the runtime stage of a Dockerfile and its .dockerignore against CKV/CIS
Docker Benchmark hardening rules.

OPTIONS
      --dockerfile <path>      Dockerfile to audit (default: ./Dockerfile)
      --dockerignore <path>    .dockerignore to use (default: next to the Dockerfile)
      --image-size <megabytes> Measured image size, checked against the 100 MB budget
      --json                   Print the report as JSON
`;

/** `stellar-toml-lint audit-dockerfile [--dockerfile <path>]` */
async function auditContainer(args: string[]): Promise<number> {
  let dockerfilePath = 'Dockerfile';
  let dockerignorePath: string | undefined;
  let imageSizeBytes: number | undefined;
  let json = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '-h' || arg === '--help') {
      process.stdout.write(AUDIT_DOCKERFILE_USAGE);
      return 0;
    } else if (arg === '--dockerfile') dockerfilePath = requireValue(args, ++i, arg);
    else if (arg === '--dockerignore') dockerignorePath = requireValue(args, ++i, arg);
    else if (arg === '--image-size') {
      const megabytes = Number(requireValue(args, ++i, arg));
      if (!Number.isFinite(megabytes) || megabytes <= 0) {
        process.stderr.write('--image-size expects a positive number of megabytes.\n');
        return 2;
      }
      imageSizeBytes = Math.round(megabytes * 1024 * 1024);
    } else if (arg === '--json') json = true;
    else {
      process.stderr.write(`Unknown option ${arg} for audit-dockerfile\n`);
      return 2;
    }
  }

  const resolvedDockerfile = resolve(dockerfilePath);
  const readOptional = async (candidate: string): Promise<string | undefined> => {
    try {
      return await readFile(candidate, 'utf8');
    } catch {
      return undefined;
    }
  };

  try {
    const source = await readFile(resolvedDockerfile, 'utf8');
    const dockerignore =
      dockerignorePath !== undefined
        ? await readFile(resolve(dockerignorePath), 'utf8')
        : await readOptional(resolve(dirname(resolvedDockerfile), '.dockerignore'));
    const report = auditDockerfile(source, {
      dockerfilePath,
      ...(dockerignore !== undefined ? { dockerignore } : {}),
      ...(imageSizeBytes !== undefined ? { imageSizeBytes } : {}),
    });
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : renderContainerReport(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint --verify-wasm-streaming <url>` */
async function verifyWasmStreaming(url: string): Promise<number> {
  try {
    const result = await new WasmStreamingVerifier().verify(url);
    process.stdout.write(renderStreamingReport(result));
    return result.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint audit-coop-coep --url <web_app_url>` */
async function auditCoopCoep(args: string[]): Promise<number> {
  let url: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--url') url = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for audit-coop-coep\n`);
      return 2;
    }
  }
  if (url === undefined) {
    process.stderr.write('Usage: stellar-toml-lint audit-coop-coep --url <web_app_url>\n');
    return 2;
  }

  try {
    const report = await new CrossOriginIsolationAuditor().audit(url);
    process.stdout.write(renderIsolationReport(report));
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint audit-quorum [--file <path>] [--format text|json]` */
async function auditQuorumCommand(args: string[]): Promise<number> {
  let file = 'stellar.toml';
  let format: 'text' | 'json' = 'text';

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--file') file = requireValue(args, ++i, arg);
    else if (arg === '--format') {
      const val = requireValue(args, ++i, arg);
      if (val === 'text' || val === 'json') format = val;
      else {
        process.stderr.write('--format expects text or json\n');
        return 2;
      }
    } else if (arg === '--json') format = 'json';
    else {
      process.stderr.write(`Unknown option ${arg} for audit-quorum\n`);
      return 2;
    }
  }

  try {
    const content = await readFile(resolve(file), 'utf8');
    const auditor = new QuorumSetIntersectionAuditor();
    const result = auditor.audit(content);
    if (format === 'json') {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      process.stdout.write(
        `Quorum Intersection: ${result.hasQuorumIntersection ? 'PASS' : 'FAIL'}\n`,
      );
      process.stdout.write(`Minimal Quorums: ${result.minimalQuorums.length}\n`);
      process.stdout.write(`Split-Brain Risk: ${result.hasSplitBrainRisk ? 'DETECTED' : 'NONE'}\n`);
      process.stdout.write(`Fragmentation: ${result.isFragmented ? 'FRAGMENTED' : 'HEALTHY'}\n`);
      if (result.intersectionNodes.length > 0) {
        process.stdout.write(`Common Intersection Nodes: ${result.intersectionNodes.join(', ')}\n`);
      }
      for (const w of result.warnings) {
        process.stdout.write(`Warning: ${w}\n`);
      }
    }
    return result.hasQuorumIntersection && !result.hasSplitBrainRisk ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-archive-lag [--file <path>] [--horizon <url>] [--live-ledger <num>] [--format text|json]` */
async function verifyArchiveLagCommand(args: string[]): Promise<number> {
  let file = 'stellar.toml';
  let horizonUrl: string | undefined;
  let liveLedger: number | undefined;
  let format: 'text' | 'json' = 'text';

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--file') file = requireValue(args, ++i, arg);
    else if (arg === '--horizon') horizonUrl = requireValue(args, ++i, arg);
    else if (arg === '--live-ledger') liveLedger = Number(requireValue(args, ++i, arg));
    else if (arg === '--format') {
      const val = requireValue(args, ++i, arg);
      if (val === 'text' || val === 'json') format = val;
      else {
        process.stderr.write('--format expects text or json\n');
        return 2;
      }
    } else if (arg === '--json') format = 'json';
    else {
      process.stderr.write(`Unknown option ${arg} for verify-archive-lag\n`);
      return 2;
    }
  }

  try {
    const content = await readFile(resolve(file), 'utf8');
    const verifier = new ArchiveProgressionVerifier({
      horizonUrl,
      liveLedger,
    });
    const report = await verifier.verify(content);
    if (format === 'json') {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write(`Archive Progression: ${report.ok ? 'HEALTHY' : 'LAGGING'}\n`);
      if (report.liveLedger !== undefined) {
        process.stdout.write(`Live Ledger: ${report.liveLedger}\n`);
      }
      for (const a of report.archives) {
        process.stdout.write(
          `Archive: ${a.archiveUrl} (current: ${a.currentLedger ?? 'unknown'}, checkpoint: ${a.checkpointHeight ?? 'unknown'}, lag: ${a.checkpointLag ?? 0} cp)\n`,
        );
      }
      for (const err of report.errors) {
        process.stdout.write(`Error: ${err}\n`);
      }
    }
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint score-diversity [--file <path>] [--format text|json]` */
async function scoreDiversityCommand(args: string[]): Promise<number> {
  let file = 'stellar.toml';
  let format: 'text' | 'json' = 'text';

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--file') file = requireValue(args, ++i, arg);
    else if (arg === '--format') {
      const val = requireValue(args, ++i, arg);
      if (val === 'text' || val === 'json') format = val;
      else {
        process.stderr.write('--format expects text or json\n');
        return 2;
      }
    } else if (arg === '--json') format = 'json';
    else {
      process.stderr.write(`Unknown option ${arg} for score-diversity\n`);
      return 2;
    }
  }

  try {
    const content = await readFile(resolve(file), 'utf8');
    const scorer = new GeographicDiversityScorer();
    const report = await scorer.score(content);
    if (format === 'json') {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write(
        `Validators Resolved: ${report.resolvedValidators}/${report.totalValidators}\n`,
      );
      process.stdout.write(
        `ASN Diversity: Simpson=${report.asnDiversity.simpsonIndex}, Shannon=${report.asnDiversity.shannonEntropy}\n`,
      );
      process.stdout.write(
        `Datacenter Diversity: Simpson=${report.datacenterDiversity.simpsonIndex}, Shannon=${report.datacenterDiversity.shannonEntropy}\n`,
      );
      process.stdout.write(
        `Concentration Risk: ASN=${report.hasAsnConcentrationRisk ? 'HIGH' : 'LOW'}, Datacenter=${report.hasDatacenterConcentrationRisk ? 'HIGH' : 'LOW'}\n`,
      );
      for (const w of report.warnings) {
        process.stdout.write(`Warning: ${w}\n`);
      }
    }
    return !report.hasAsnConcentrationRisk && !report.hasDatacenterConcentrationRisk ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint trace-scp --file <xdr-file> [--timeout <ms>] [--format text|json]` */
async function traceScpCommand(args: string[]): Promise<number> {
  let file: string | undefined;
  let timeoutMs: number | undefined;
  let format: 'text' | 'json' = 'text';

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--file') file = requireValue(args, ++i, arg);
    else if (arg === '--timeout') timeoutMs = Number(requireValue(args, ++i, arg));
    else if (arg === '--format') {
      const val = requireValue(args, ++i, arg);
      if (val === 'text' || val === 'json') format = val;
      else {
        process.stderr.write('--format expects text or json\n');
        return 2;
      }
    } else if (arg === '--json') format = 'json';
    else {
      process.stderr.write(`Unknown option ${arg} for trace-scp\n`);
      return 2;
    }
  }

  if (file === undefined) {
    process.stderr.write(
      'Usage: stellar-toml-lint trace-scp --file <xdr-file> [--timeout <ms>] [--format text|json]\n',
    );
    return 2;
  }

  try {
    const raw = await readFile(resolve(file));
    const tracer = new ScpBallotTracer({ stallTimeoutMs: timeoutMs });
    tracer.record(raw);
    const traces = tracer.getAllTraces();
    const stalls = tracer.detectStalls();

    if (format === 'json') {
      process.stdout.write(`${JSON.stringify({ traces, stalls }, null, 2)}\n`);
    } else {
      process.stdout.write(`Slots Traced: ${traces.length}\n`);
      process.stdout.write(`Consensus Stalls: ${stalls.length}\n`);
      for (const stall of stalls) {
        process.stdout.write(`Stall at Slot ${stall.slotIndex}: ${stall.reason}\n`);
      }
    }
    return stalls.length === 0 ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-federation-sync --domain <domain>` */
async function verifyFederationSyncCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--domain') domain = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for verify-federation-sync\n`);
      return 2;
    }
  }
  if (domain === undefined) {
    process.stderr.write('Usage: stellar-toml-lint verify-federation-sync --domain <domain>\n');
    return 2;
  }

  try {
    const url = `https://${domain.replace(/^https?:\/\//, '').replace(/\/+$/, '')}/.well-known/stellar.toml`;
    const response = await fetch(url);
    if (!response.ok) {
      process.stderr.write(`Could not fetch ${url}: HTTP ${response.status}\n`);
      return 2;
    }
    const doc = parseToml(await response.text()) as Record<string, unknown>;
    const result = await verifyFederationSync(doc);
    process.stdout.write(renderReverseFederationReport(result.report));
    return result.report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-sep31-sep12 --domain <domain> [--format text|json] [--timeout <ms>]` */
async function verifySep31Sep12Command(args: string[]): Promise<number> {
  let domain: string | undefined;
  let format: 'text' | 'json' = 'text';
  let timeoutMs: number | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--domain') domain = requireValue(args, ++i, arg);
    else if (arg === '--format') {
      const value = requireValue(args, ++i, arg);
      if (value !== 'text' && value !== 'json') {
        process.stderr.write(`Unknown format "${value}". Expected text or json.\n`);
        return 2;
      }
      format = value;
    } else if (arg === '--timeout') {
      const value = Number(requireValue(args, ++i, arg));
      if (!Number.isInteger(value) || value < 1 || value > 120_000) {
        process.stderr.write('--timeout expects an integer from 1 to 120000 milliseconds.\n');
        return 2;
      }
      timeoutMs = value;
    } else {
      process.stderr.write(`Unknown option ${arg} for verify-sep31-sep12\n`);
      return 2;
    }
  }

  if (domain === undefined) {
    process.stderr.write(
      'Usage: stellar-toml-lint verify-sep31-sep12 --domain <domain> [--format text|json] ' +
        '[--timeout <ms>]\n',
    );
    return 2;
  }

  try {
    const host = domain.replace(/^https?:\/\//, '').replace(/\/+$/, '');
    const url = `https://${host}/.well-known/stellar.toml`;
    const response = await fetch(url);
    if (!response.ok) {
      process.stderr.write(`Could not fetch ${url}: HTTP ${response.status}\n`);
      return 2;
    }
    const doc = parseToml(await response.text()) as Record<string, unknown>;
    const direct = doc.DIRECT_PAYMENT_SERVER;
    const kyc = doc.KYC_SERVER;
    if (typeof direct !== 'string' || typeof kyc !== 'string') {
      process.stderr.write(
        'stellar.toml must declare both DIRECT_PAYMENT_SERVER (SEP-31) and KYC_SERVER (SEP-12)\n',
      );
      return 1;
    }

    const report = await new Sep31Sep12ConsistencyEngine({
      ...(timeoutMs === undefined ? {} : { timeoutMs }),
    }).verify({ directPaymentServer: direct, kycServer: kyc });
    process.stdout.write(
      format === 'json' ? `${JSON.stringify(report, null, 2)}\n` : renderSep31Sep12Report(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** Fetches the well-known document for the audit subcommands. */
async function fetchStellarTomlDocument(domain: string): Promise<Record<string, unknown>> {
  const host = new URL(domain.includes('://') ? domain : 'https://' + domain).host;
  const url = 'https://' + host + '/.well-known/stellar.toml';
  const response = await fetch(url);
  if (!response.ok) throw new Error(`Could not fetch ${url}: HTTP ${response.status}`);
  return parseToml(await response.text()) as Record<string, unknown>;
}

/** `stellar-toml-lint audit-sep10-isolation --domain <domain> [--network public|testnet]` */
async function auditSep10IsolationCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  let network: StellarNetwork | undefined;
  let endpoint: string | undefined;
  let format = 'text';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--domain') domain = requireValue(args, ++i, arg);
    else if (arg === '--network') {
      const value = requireValue(args, ++i, arg).toLowerCase();
      if (value !== 'public' && value !== 'testnet') {
        process.stderr.write('--network expects public or testnet.\n');
        return 2;
      }
      network = value;
    } else if (arg === '--endpoint') endpoint = requireValue(args, ++i, arg);
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for audit-sep10-isolation\n`);
      return 2;
    }
  }
  if (domain === undefined || (format !== 'text' && format !== 'json')) {
    process.stderr.write(
      'Usage: stellar-toml-lint audit-sep10-isolation --domain <domain> [--network public|testnet] [--format text|json]\n',
    );
    return 2;
  }

  try {
    const doc = await fetchStellarTomlDocument(domain);
    const result = await auditSep10NetworkIsolation(doc, domain, fetch, {
      ...(network === undefined ? {} : { network }),
      ...(endpoint === undefined ? {} : { webAuthEndpoint: endpoint }),
    });
    process.stdout.write(
      format === 'json'
        ? `${JSON.stringify({ ...result.report, diagnostics: result.diagnostics }, null, 2)}\n`
        : renderSep10IsolationReport(result.report),
    );
    return result.report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint audit-sep24-security --domain <domain> --sep10-token <jwt>` */
async function auditSep24SecurityCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  let token: string | undefined;
  let transferServer: string | undefined;
  let assetCode: string | undefined;
  let withdraw = false;
  let format = 'text';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--domain') domain = requireValue(args, ++i, arg);
    else if (arg === '--sep10-token') token = requireValue(args, ++i, arg);
    else if (arg === '--token') token = requireValue(args, ++i, arg);
    else if (arg === '--transfer-server') transferServer = requireValue(args, ++i, arg);
    else if (arg === '--asset-code') assetCode = requireValue(args, ++i, arg);
    else if (arg === '--withdraw') withdraw = true;
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for audit-sep24-security\n`);
      return 2;
    }
  }
  if (domain === undefined || (format !== 'text' && format !== 'json')) {
    process.stderr.write(
      'Usage: stellar-toml-lint audit-sep24-security --domain <domain> --sep10-token <jwt> [--format text|json]\n',
    );
    return 2;
  }

  try {
    const doc = await fetchStellarTomlDocument(domain);
    const result = await auditSep24WebviewSecurity(doc, fetch, {
      ...(token === undefined ? {} : { token }),
      ...(transferServer === undefined ? {} : { transferServer }),
      ...(assetCode === undefined ? {} : { assetCode }),
      withdraw,
    });
    process.stdout.write(
      format === 'json'
        ? `${JSON.stringify({ ...result.report, diagnostics: result.diagnostics }, null, 2)}\n`
        : renderSep24SecurityReport(result.report),
    );
    return result.report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-refund --domain <domain> --tx-id <id>` */
async function verifyRefundCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  let transactionId: string | undefined;
  let token: string | undefined;
  let transferServer: string | undefined;
  let horizon: string | undefined;
  let format = 'text';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--domain') domain = requireValue(args, ++i, arg);
    else if (arg === '--tx-id') transactionId = requireValue(args, ++i, arg);
    else if (arg === '--sep10-token') token = requireValue(args, ++i, arg);
    else if (arg === '--token') token = requireValue(args, ++i, arg);
    else if (arg === '--transfer-server') transferServer = requireValue(args, ++i, arg);
    else if (arg === '--horizon') horizon = requireValue(args, ++i, arg);
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for verify-refund\n`);
      return 2;
    }
  }
  if (
    domain === undefined ||
    transactionId === undefined ||
    (format !== 'text' && format !== 'json')
  ) {
    process.stderr.write(
      'Usage: stellar-toml-lint verify-refund --domain <domain> --tx-id <id> --sep10-token <jwt> [--horizon <url>] [--format text|json]\n',
    );
    return 2;
  }

  try {
    const doc = await fetchStellarTomlDocument(domain);
    const result = await auditSep24Refunds(doc, fetch, {
      transactionId,
      ...(token === undefined ? {} : { token }),
      ...(transferServer === undefined ? {} : { transferServer }),
      ...(horizon === undefined ? {} : { horizonUrl: horizon }),
    });
    process.stdout.write(
      format === 'json'
        ? `${JSON.stringify({ ...result.report, diagnostics: result.diagnostics }, null, 2)}\n`
        : renderSep24RefundReport(result.report),
    );
    return result.report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-delivery-methods --domain <domain>` */
async function verifyDeliveryMethodsCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  let quoteServer: string | undefined;
  let token: string | undefined;
  let sellAsset: string | undefined;
  let buyAsset: string | undefined;
  let sellAmount: string | undefined;
  let checkQuotes = true;
  let format = 'text';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--domain') domain = requireValue(args, ++i, arg);
    else if (arg === '--quote-server') quoteServer = requireValue(args, ++i, arg);
    else if (arg === '--sep10-token') token = requireValue(args, ++i, arg);
    else if (arg === '--token') token = requireValue(args, ++i, arg);
    else if (arg === '--sell-asset') sellAsset = requireValue(args, ++i, arg);
    else if (arg === '--buy-asset') buyAsset = requireValue(args, ++i, arg);
    else if (arg === '--sell-amount') sellAmount = requireValue(args, ++i, arg);
    else if (arg === '--no-quote') checkQuotes = false;
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for verify-delivery-methods\n`);
      return 2;
    }
  }
  if (domain === undefined || (format !== 'text' && format !== 'json')) {
    process.stderr.write(
      'Usage: stellar-toml-lint verify-delivery-methods --domain <domain> [--format text|json]\n',
    );
    return 2;
  }

  try {
    const doc = await fetchStellarTomlDocument(domain);
    const result = await verifySep38DeliveryMethods(doc, fetch, {
      checkQuotes,
      ...(quoteServer === undefined ? {} : { quoteServer }),
      ...(token === undefined ? {} : { token }),
      ...(sellAsset === undefined ? {} : { sellAsset }),
      ...(buyAsset === undefined ? {} : { buyAsset }),
      ...(sellAmount === undefined ? {} : { sellAmount }),
    });
    process.stdout.write(
      format === 'json'
        ? `${JSON.stringify({ ...result.report, diagnostics: result.diagnostics }, null, 2)}\n`
        : renderSep38DeliveryReport(result.report),
    );
    return result.report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint audit-key-separation --domain <domain> [--horizon <url>] [--format text|json]` */
async function auditKeySeparationCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  let horizon: string | undefined;
  let format = 'text';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--domain') domain = requireValue(args, ++i, arg);
    else if (arg === '--horizon') horizon = requireValue(args, ++i, arg);
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for audit-key-separation\n`);
      return 2;
    }
  }
  if (domain === undefined || (format !== 'text' && format !== 'json')) {
    process.stderr.write(
      'Usage: stellar-toml-lint audit-key-separation --domain <domain> [--horizon <url>] [--format text|json]\n',
    );
    return 2;
  }

  try {
    const host = domain.replace(/^https?:\/\//, '').replace(/\/+$/, '');
    const url = `https://${host}/.well-known/stellar.toml`;
    const response = await fetch(url);
    if (!response.ok) {
      process.stderr.write(`Could not fetch ${url}: HTTP ${response.status}\n`);
      return 2;
    }
    const doc = parseToml(await response.text()) as Record<string, unknown>;
    const result = await auditKeySeparation(doc, fetch, {
      ...(horizon === undefined ? {} : { horizonUrl: horizon }),
    });
    process.stdout.write(
      format === 'json'
        ? `${JSON.stringify({ ...result.report, diagnostics: result.diagnostics }, null, 2)}\n`
        : renderKeySeparationReport(result.report),
    );
    return result.report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

function parseQuorumPeers(value: unknown): QuorumPeerConfig[] {
  const raw = Array.isArray(value)
    ? value
    : typeof value === 'object' &&
        value !== null &&
        Array.isArray((value as { peers?: unknown }).peers)
      ? (value as { peers: unknown[] }).peers
      : undefined;
  if (raw === undefined) {
    throw new Error('Quorum file must be a JSON array or an object with a "peers" array');
  }

  return raw.map((entry, index) => {
    if (typeof entry !== 'object' || entry === null) {
      throw new Error(`Quorum entry ${index} must be an object with name and validatorKeys`);
    }
    const peer = entry as Record<string, unknown>;
    const name = typeof peer.name === 'string' ? peer.name : undefined;
    const keys = Array.isArray(peer.validatorKeys)
      ? peer.validatorKeys.filter((key): key is string => typeof key === 'string')
      : undefined;
    if (name === undefined || keys === undefined) {
      throw new Error(`Quorum entry ${index} must have a string name and a validatorKeys array`);
    }
    const kind = peer.kind === 'anchor' ? 'anchor' : 'peer';
    return { name, validatorKeys: keys, kind };
  });
}

const AUDIT_FLOOD_POLICY_USAGE = `Usage: stellar-toml-lint audit-flood-policy [--host <host>] [options]

Checks transaction flood propagation and mempool eviction policy. Metrics come
from a stellar-core admin endpoint (--host) or saved files; transaction bursts
are simulated locally against the node's configured queue, never submitted.

Options:
  --host <host>             stellar-core admin host; reads /info and /metrics over HTTP
  --admin-port <port>       Admin HTTP port (default: 11626)
  --metrics-file <file>     Saved stellar-core /metrics JSON (instead of --host)
  --info-file <file>        Saved stellar-core /info JSON (instead of --host)
  --exchanges-file <file>   JSON array of {request, response} base64 StellarMessage XDR
                            (GET_TX_SET / TX_SET / DONT_HAVE / TRANSACTION frames)
  --submissions-file <file> Observed submission log to check for fair queueing
  --profile <spec>          Burst per fee tier, e.g. low=300,medium=150,high=60,priority=15
                            (default: 150% of queue capacity)
  --capacity <ops>          Queue capacity in operations (default: maxTxSetSize x 2)
  --seed <n>                Burst shuffle seed (default: 1)
  --format text|json        Output format (default: text)
`;

function parseSubmissionLog(input: unknown): SubmissionEvent[] {
  if (!Array.isArray(input)) throw new Error('submissions file must be a JSON array');
  return input.map((raw: unknown, index) => {
    const entry = raw as Record<string, unknown>;
    const tx = (entry?.tx ?? {}) as Record<string, unknown>;
    if (
      typeof tx.id !== 'string' ||
      typeof tx.account !== 'string' ||
      typeof tx.operations !== 'number' ||
      (typeof tx.fee !== 'string' && typeof tx.fee !== 'number') ||
      (entry.status !== 'accepted' && entry.status !== 'rejected') ||
      typeof entry.occupancyOps !== 'number'
    ) {
      throw new Error(`submissions[${index}] is not a valid submission event`);
    }
    return {
      tx: {
        id: tx.id,
        account: tx.account,
        operations: tx.operations,
        fee: BigInt(tx.fee),
        ...(typeof tx.tier === 'string' ? { tier: tx.tier as 'low' } : {}),
      },
      status: entry.status,
      ...(typeof entry.reason === 'string' ? { reason: entry.reason as 'insufficient-fee' } : {}),
      evicted: Array.isArray(entry.evicted) ? entry.evicted.map(String) : [],
      ...(typeof entry.replaced === 'string' ? { replaced: entry.replaced } : {}),
      ...(Array.isArray(entry.removed) ? { removed: entry.removed.map(String) } : {}),
      occupancyOps: entry.occupancyOps,
    };
  });
}

async function fetchJson(url: string): Promise<unknown> {
  const response = await fetch(url, { signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw new Error(`HTTP ${response.status} from ${url}`);
  return (await response.json()) as unknown;
}

/** `stellar-toml-lint audit-flood-policy --host <host>` */
async function auditFloodPolicyCommand(args: string[]): Promise<number> {
  let host: string | undefined;
  let adminPort = 11626;
  let format = 'text';
  const files: Record<string, string> = {};
  const options: {
    capacityOps?: number;
    seed?: number;
    profile?: ReturnType<typeof parseBurstProfile>;
  } = {};
  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--host') host = requireValue(args, ++i, arg);
      else if (arg === '--admin-port') adminPort = Number(requireValue(args, ++i, arg));
      else if (arg === '--format') format = requireValue(args, ++i, arg);
      else if (
        arg === '--metrics-file' ||
        arg === '--info-file' ||
        arg === '--exchanges-file' ||
        arg === '--submissions-file'
      ) {
        files[arg] = requireValue(args, ++i, arg);
      } else if (arg === '--profile')
        options.profile = parseBurstProfile(requireValue(args, ++i, arg));
      else if (arg === '--capacity') options.capacityOps = Number(requireValue(args, ++i, arg));
      else if (arg === '--seed') options.seed = Number(requireValue(args, ++i, arg));
      else if (arg === '--help' || arg === '-h') {
        process.stdout.write(AUDIT_FLOOD_POLICY_USAGE);
        return 0;
      } else {
        process.stderr.write(`Unknown option ${arg} for audit-flood-policy\n`);
        return 2;
      }
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
  if (
    (format !== 'text' && format !== 'json') ||
    !Number.isInteger(adminPort) ||
    adminPort < 1 ||
    adminPort > 65535
  ) {
    process.stderr.write(AUDIT_FLOOD_POLICY_USAGE);
    return 2;
  }

  try {
    const readJson = async (flag: string) =>
      files[flag] === undefined
        ? undefined
        : (JSON.parse(await readFile(resolve(files[flag] as string), 'utf8')) as unknown);
    let metrics = await readJson('--metrics-file');
    let info = await readJson('--info-file');
    if (host !== undefined) {
      const base = `http://${host}:${adminPort}`;
      for (const [name, assign] of [
        ['metrics', (value: unknown) => (metrics ??= value)],
        ['info', (value: unknown) => (info ??= value)],
      ] as const) {
        try {
          assign(await fetchJson(`${base}/${name}`));
        } catch (error) {
          process.stderr.write(`Could not read ${base}/${name}: ${message(error)}\n`);
        }
      }
    }
    const exchanges = (await readJson('--exchanges-file')) as OverlayExchange[] | undefined;
    if (exchanges !== undefined && !Array.isArray(exchanges)) {
      throw new Error('exchanges file must be a JSON array of {request, response}');
    }
    const submissions = await readJson('--submissions-file');
    const report = new FloodPropagationVerifier(options).verify({
      ...(metrics === undefined ? {} : { metrics }),
      ...(info === undefined ? {} : { info }),
      ...(exchanges === undefined ? {} : { exchanges }),
      ...(submissions === undefined ? {} : { observed: parseSubmissionLog(submissions) }),
    });
    process.stdout.write(
      format === 'json'
        ? `${JSON.stringify(report, (_key, value: unknown) => (typeof value === 'bigint' ? value.toString() : value), 2)}\n`
        : renderFloodPolicyReport(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint audit-validator-rotation --domain <domain> [--format text|json]` */
async function auditValidatorRotationCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  let format = 'text';
  let peersPath: string | undefined;
  let previousSignature: string | undefined;
  let replacementSignature: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--domain') domain = requireValue(args, ++i, arg);
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else if (arg === '--peers') peersPath = requireValue(args, ++i, arg);
    else if (arg === '--previous-signature') previousSignature = requireValue(args, ++i, arg);
    else if (arg === '--replacement-signature') replacementSignature = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for audit-validator-rotation\n`);
      return 2;
    }
  }
  if (domain === undefined || (format !== 'text' && format !== 'json')) {
    process.stderr.write(
      'Usage: stellar-toml-lint audit-validator-rotation --domain <domain> ' +
        '[--previous-signature <sig>] [--replacement-signature <sig>] ' +
        '[--peers <quorum.json>] [--format text|json]\n',
    );
    return 2;
  }

  try {
    const host = domain.replace(/^https?:\/\//, '').replace(/\/+$/, '');
    const url = `https://${host}/.well-known/stellar.toml`;
    const response = await fetch(url);
    if (!response.ok) {
      process.stderr.write(`Could not fetch ${url}: HTTP ${response.status}\n`);
      return 2;
    }
    const doc = parseToml(await response.text()) as Record<string, unknown>;

    const peers =
      peersPath === undefined
        ? []
        : parseQuorumPeers(JSON.parse(await readFile(resolve(peersPath), 'utf8')) as unknown);
    const attestation: KeyRotationAttestation = {};
    if (previousSignature !== undefined) attestation.previousKeySignature = previousSignature;
    if (replacementSignature !== undefined) {
      attestation.replacementKeySignature = replacementSignature;
    }
    const declaredValidatorKeys = Array.isArray(doc.VALIDATORS)
      ? doc.VALIDATORS.flatMap((entry) => {
          if (typeof entry !== 'object' || entry === null) return [];
          const key = (entry as Record<string, unknown>).PUBLIC_KEY;
          return typeof key === 'string' ? [key] : [];
        })
      : [];

    const verifier = new ValidatorKeyRotationVerifier({
      domain: host,
      attestation,
      peers,
      declaredValidatorKeys,
    });
    const report = verifier.audit(doc);
    process.stdout.write(
      format === 'json' ? `${JSON.stringify(report, null, 2)}\n` : renderKeyRotationReport(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-browser-bundle [--dir dist/browser]` */
async function verifyBrowserBundleCommand(args: string[]): Promise<number> {
  let dir = 'dist/browser';
  let maxBytes: number | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--dir') dir = requireValue(args, ++i, arg);
    else if (arg === '--max-bytes') maxBytes = Number(requireValue(args, ++i, arg));
    else {
      process.stderr.write(`Unknown option ${arg} for verify-browser-bundle\n`);
      return 2;
    }
  }

  try {
    const entries = await readdir(resolve(dir), { withFileTypes: true });
    const files = entries.filter((entry) => entry.isFile() && entry.name.endsWith('.js'));
    const artifacts = await Promise.all(
      files.map(async (entry) => ({
        path: `${dir}/${entry.name}`,
        source: await readFile(resolve(dir, entry.name), 'utf8'),
      })),
    );
    const verifier = new BrowserBoundaryVerifier({
      ...(maxBytes !== undefined && Number.isFinite(maxBytes) ? { maxBundleBytes: maxBytes } : {}),
      requiredFiles: ['index.js'],
    });
    const report = verifier.verify(artifacts);
    process.stdout.write(renderBrowserBoundaryReport(report));
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint audit-wormhole-vaa --vaa <hex|base64> [--guardian-set <file>] [--format text|json]` */
async function auditWormholeVaaCommand(args: string[]): Promise<number> {
  let vaa: string | undefined;
  let setFile: string | undefined;
  let format = 'text';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--vaa') vaa = requireValue(args, ++i, arg);
    else if (arg === '--guardian-set') setFile = requireValue(args, ++i, arg);
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for audit-wormhole-vaa\n`);
      return 2;
    }
  }
  if (vaa === undefined || (format !== 'text' && format !== 'json')) {
    process.stderr.write(
      'Usage: stellar-toml-lint audit-wormhole-vaa --vaa <hex|base64> ' +
        '[--guardian-set <file.json>] [--format text|json]\n',
    );
    return 2;
  }
  let guardianSet;
  if (setFile !== undefined) {
    try {
      guardianSet = parseGuardianSet(JSON.parse(await readFile(resolve(setFile), 'utf8')));
    } catch (error) {
      process.stderr.write(`${message(error)}\n`);
      return 2;
    }
    if (guardianSet === undefined) {
      process.stderr.write('Guardian set must be { "index": n, "keys": ["0x..."] }\n');
      return 2;
    }
  }
  const result = new WormholeVaaAuditor(guardianSet ? { guardianSet } : {}).audit(vaa);
  if (format === 'json') {
    const replacer = (_key: string, value: unknown): unknown =>
      typeof value === 'bigint'
        ? value.toString()
        : value instanceof Uint8Array
          ? `0x${Buffer.from(value).toString('hex')}`
          : value;
    process.stdout.write(`${JSON.stringify(result, replacer, 2)}\n`);
  } else {
    process.stdout.write(renderVaaReport(result));
    for (const d of result.diagnostics) {
      process.stdout.write(`${d.severity}: ${d.message} [${d.rule}]\n`);
    }
  }
  return result.diagnostics.some((d) => d.severity === 'error') ? 1 : 0;
}

/**
 * `--sort-keys` rewrites files into canonical key order; `--dry-run` prints the
 * diff and leaves the tree alone. Both go through this one pass so a preview can
 * never disagree with what the write would have done.
 */
async function sortKeysCommand(cli: Cli, color: boolean): Promise<number> {
  if (cli.domain !== undefined) {
    process.stderr.write(
      '--sort-keys rewrites files on disk, so it cannot be combined with --domain.\n\nRun with --help for usage.\n',
    );
    return 2;
  }

  let wouldChange = 0;
  let unparseable = 0;

  try {
    const paths = await expandInputs(cli.paths.length > 0 ? cli.paths : [DEFAULT_PATH]);
    for (const path of paths) {
      const name = path === '-' ? 'stdin' : path;
      const source = path === '-' ? await readStdin() : await readFile(resolve(path), 'utf8');
      const sorted = sortCanonical(source);
      for (const warning of sorted.warnings) process.stderr.write(`${name}: ${warning}\n`);
      if (!sorted.parsed) unparseable++;
      if (!sorted.changed) continue;

      wouldChange++;
      // A dry run only ever shows the diff; stdin has no file to write back to,
      // so there the sorted text is the output.
      if (cli.dryRun) {
        process.stdout.write(formatUnifiedDiff(name, source, sorted.output, { color }));
      } else if (path === '-') {
        process.stdout.write(sorted.output);
      } else {
        await writeFile(resolve(path), sorted.output);
        process.stdout.write(`${name}: sorted\n`);
      }
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }

  // Only a dry run fails on a change — that is what makes it usable as a CI
  // ordering gate. In apply mode the sort *is* the success, so a file that
  // could not be parsed is the only non-zero exit.
  if (cli.dryRun) {
    if (wouldChange === 0 && unparseable === 0 && !cli.quiet) {
      process.stdout.write('All files are in canonical key order.\n');
    }
    return wouldChange > 0 || unparseable > 0 ? 1 : 0;
  }
  return unparseable > 0 ? 1 : 0;
}

/** `stellar-toml-lint refactor <file> [options]` */
async function refactorCommand(args: string[]): Promise<number> {
  let file: string | undefined;
  let split = false;
  let write = false;
  let json = false;
  let maxBytes: number | undefined;
  let outDir: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--deduplicate-assets') continue;
    else if (arg === '--split') split = true;
    else if (arg === '--write') write = true;
    else if (arg === '--json') json = true;
    else if (arg === '--max-bytes') {
      const value = Number(requireValue(args, ++i, arg));
      if (!Number.isInteger(value) || value <= 0) {
        process.stderr.write('--max-bytes expects a positive integer.\n');
        return 2;
      }
      maxBytes = value;
    } else if (arg === '--out-dir') outDir = requireValue(args, ++i, arg);
    else if (!arg.startsWith('-')) file = arg;
    else {
      process.stderr.write(`Unknown option ${arg} for refactor\n`);
      return 2;
    }
  }

  if (file === undefined) {
    process.stderr.write(
      'Usage: stellar-toml-lint refactor <file> [--deduplicate-assets] [--split] ' +
        '[--max-bytes <n>] [--out-dir <dir>] [--write] [--json]\n',
    );
    return 2;
  }

  try {
    const source = await readFile(resolve(file), 'utf8');
    const engine = new StructuralRefactoringEngine(source);

    if (split) {
      const result = engine.split({
        ...(maxBytes === undefined ? {} : { maxBytes }),
        ...(outDir === undefined ? {} : { baseName: basename(file, '.toml') }),
      });
      if (outDir !== undefined) {
        await mkdir(resolve(outDir), { recursive: true });
        for (const partial of result.files) {
          await writeFile(resolve(outDir, partial.name), partial.source, 'utf8');
        }
      }
      process.stdout.write(
        json
          ? `${JSON.stringify(result, null, 2)}\n`
          : `${result.files.map((partial) => partial.name).join('\n')}\n` +
              `Validation: ${result.validation.ok ? 'passed' : `FAILED: ${result.validation.errors.join('; ')}`}\n`,
      );
      return result.validation.ok ? 0 : 1;
    }

    const result = engine.deduplicateAssets();
    process.stderr.write(renderRefactorSummary(result));
    process.stdout.write(json ? `${JSON.stringify(result, null, 2)}\n` : result.diff);
    if (write && result.validation.ok) await writeFile(resolve(file), result.source, 'utf8');
    return result.validation.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/**
 * `stellar-toml-lint diff <source> <target> [--json]`
 *
 * Compares two documents by value rather than by line, which is what makes it
 * usable as a deployment review gate: `git diff` of a restaged `stellar.toml` is
 * mostly the canonical sort having done its job.
 *
 * The exit code follows the severity mapping the linter already uses — findings
 * that would break a client are errors, everything else is information. So an
 * identical pair and a harmless edit both exit 0, and a run exits 1 only when
 * something a client is already relying on went away. A side that does not parse
 * exits 2, because the comparison could not be made at all.
 */
async function diffCommand(args: string[]): Promise<number> {
  const inputs: string[] = [];
  let json = false;

  for (const arg of args) {
    if (arg === '--json') json = true;
    else if (arg.startsWith('-') && arg !== '-') {
      process.stderr.write(`Unknown option ${arg} for diff\n`);
      return 2;
    } else inputs.push(arg);
  }

  const usage = 'Usage: stellar-toml-lint diff <source> <target> [--json]\n';
  if (inputs.length !== 2) {
    process.stderr.write(usage);
    return 2;
  }
  const [source = '-', target = '-'] = inputs;
  if (source === '-' && target === '-') {
    process.stderr.write('Only one side of a diff can come from stdin.\n');
    return 2;
  }

  try {
    const report = await new SemanticTomlDiffer().diffInputs(source, target);
    process.stdout.write(
      json ? renderSemanticDiffJson(report) : renderSemanticDiff(report, shouldUseColor()),
    );
    if (!report.source.parsed || !report.target.parsed) return 2;
    return report.breaking > 0 ? 1 : 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

async function formatCommand(argv: string[]): Promise<number> {
  let file: string | undefined;
  let write = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--file' || arg === '-f') {
      file = argv[++i];
    } else if (arg === '--write' || arg === '-w') {
      write = true;
    } else if (!arg.startsWith('-')) {
      file = arg;
    }
  }
  if (!file) {
    process.stderr.write('Usage: stellar-toml-lint format --file <stellar.toml> [--write]\n');
    return 2;
  }
  try {
    const formatter = new LosslessCstFormatter();
    const result = await formatter.formatFile(file, write);
    if (!write) {
      process.stdout.write(result.formatted);
    } else if (result.changed) {
      process.stdout.write(`Formatted ${file}\n`);
    } else {
      process.stdout.write(`${file} is already formatted\n`);
    }
    return 0;
  } catch (err) {
    process.stderr.write(`Formatting error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }
}

/**
 * `stellar-toml-lint detect-drift --domain <domain> [--git-path <path>]`
 *
 * Exit codes are the CI contract: 0 in sync, 1 drift, 2 when the check could
 * not run (timeout, HTTP error, missing file, invalid TOML, bad arguments).
 */
async function detectDriftCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  let url: string | undefined;
  let gitPath: string | undefined;
  let ref: string | undefined;
  let format = 'text';
  let timeoutMs: number | undefined;
  let maxHistory: number | undefined;
  let color: boolean | undefined;
  const usage =
    'Usage: stellar-toml-lint detect-drift --domain <domain> [--git-path <path>] [--ref <ref>] ' +
    '[--format text|json|diff] [--timeout <ms>] [--url <live-url>] [--max-history <n>]\n';
  const positive = (flag: string, raw: string): number => {
    const value = Number(raw);
    if (!Number.isInteger(value) || value <= 0)
      throw new Error(`${flag} expects a positive integer.`);
    return value;
  };

  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--domain') domain = requireValue(args, ++i, arg);
      else if (arg === '--url') url = requireValue(args, ++i, arg);
      else if (arg === '--git-path') gitPath = requireValue(args, ++i, arg);
      else if (arg === '--ref') ref = requireValue(args, ++i, arg);
      else if (arg === '--format') format = requireValue(args, ++i, arg);
      else if (arg === '--timeout') timeoutMs = positive(arg, requireValue(args, ++i, arg));
      else if (arg === '--max-history') maxHistory = positive(arg, requireValue(args, ++i, arg));
      else if (arg === '--color') color = true;
      else if (arg === '--no-color') color = false;
      else throw new Error(`Unknown option ${arg} for detect-drift`);
    }
    if (!['text', 'json', 'diff'].includes(format)) {
      throw new Error('--format expects text, json or diff.');
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n${usage}`);
    return 2;
  }
  if (domain === undefined && url === undefined) {
    process.stderr.write(usage);
    return 2;
  }

  const useColor = color ?? shouldUseColor();
  let liveUrl: string | undefined = url;
  try {
    liveUrl ??= liveUrlForDomain(domain!);
    const report = await new GitOpsDriftDetector({
      ...(domain !== undefined ? { domain } : {}),
      url: liveUrl,
      ...(gitPath !== undefined ? { gitPath } : {}),
      ...(ref !== undefined ? { ref } : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      ...(maxHistory !== undefined ? { maxHistory } : {}),
    }).detect();
    if (format === 'json') process.stdout.write(renderDriftJson(report));
    else if (format === 'diff')
      process.stdout.write(renderDriftLineDiff(report, { color: useColor }));
    else process.stdout.write(renderDriftText(report, { color: useColor }));
    return report.inSync ? 0 : 1;
  } catch (error) {
    if (format === 'json') {
      process.stdout.write(
        renderDriftErrorJson(error instanceof Error ? error : new Error(String(error)), liveUrl),
      );
    }
    const prefix = error instanceof DriftDetectionError ? `${error.code}: ` : '';
    process.stderr.write(`${prefix}${message(error)}\n`);
    return 2;
  }
}

const SOROBAN_TTL_USAGE = `stellar-toml-lint soroban-ttl --domain <domain> [options]

USAGE
  stellar-toml-lint soroban-ttl --domain <domain>
  stellar-toml-lint soroban-ttl --file <stellar.toml>

OPTIONS
  -d, --domain <domain>              Fetch https://<domain>/.well-known/stellar.toml
  -f, --file <path>                  Audit a local stellar.toml instead
      --rpc-url <url>                Soroban RPC endpoint (default: from NETWORK_PASSPHRASE)
      --min-buffer-ledgers <n>       Renewal horizon (default: 518400, ~30 days)
      --critical-buffer-ledgers <n>  Critical horizon (default: 86400, ~5 days)
      --format text|json             Output format (default: text)
      --key <base64-ledger-key>      Extra persistent ledger key to inspect (repeatable)

Exits 0 when every entry is healthy, 1 when any entry is expiring, critical, or
archived, and 2 when the file, the network, or the arguments cannot be read.
`;

/**
 * `stellar-toml-lint soroban-ttl --domain <domain> [--min-buffer-ledgers <n>]`
 *
 * Reads the contracts the file declares, looks each one's storage entries up
 * through Soroban RPC, and reports how far each is from archival. The exit code
 * is the CI contract: 0 healthy, 1 findings, 2 could not run.
 */
async function sorobanTtlCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  let file: string | undefined;
  let rpcUrl: string | undefined;
  let format = 'text';
  let minBufferLedgers: number | undefined;
  let criticalBufferLedgers: number | undefined;
  const extraKeys: string[] = [];

  const positive = (flag: string, raw: string): number => {
    const value = Number(raw);
    if (!Number.isInteger(value) || value <= 0) {
      throw new Error(`${flag} expects a positive integer.`);
    }
    return value;
  };

  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '-h' || arg === '--help') {
        process.stdout.write(SOROBAN_TTL_USAGE);
        return 0;
      } else if (arg === '-d' || arg === '--domain') domain = requireValue(args, ++i, arg);
      else if (arg === '-f' || arg === '--file') file = requireValue(args, ++i, arg);
      else if (arg === '--rpc-url') rpcUrl = requireValue(args, ++i, arg);
      else if (arg === '--format') format = requireValue(args, ++i, arg);
      else if (arg === '--min-buffer-ledgers')
        minBufferLedgers = positive(arg, requireValue(args, ++i, arg));
      else if (arg === '--critical-buffer-ledgers')
        criticalBufferLedgers = positive(arg, requireValue(args, ++i, arg));
      else if (arg === '--key') extraKeys.push(requireValue(args, ++i, arg));
      else throw new Error(`Unknown option ${arg} for soroban-ttl`);
    }
    if (format !== 'text' && format !== 'json') {
      throw new Error('--format expects text or json.');
    }
    if (domain === undefined && file === undefined) {
      throw new Error('soroban-ttl needs --domain or --file.');
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n${SOROBAN_TTL_USAGE}`);
    return 2;
  }

  try {
    const source =
      file !== undefined
        ? await readFile(file, 'utf8')
        : await (async () => {
            const host = domain!.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
            const response = await fetch(`https://${host}/.well-known/stellar.toml`);
            if (!response.ok) {
              throw new Error(
                `Could not fetch https://${host}/.well-known/stellar.toml: HTTP ${response.status}`,
              );
            }
            return response.text();
          })();

    const doc = parseToml(source) as Record<string, unknown>;
    const targets = contractTargetsOf(doc);
    if (targets.length === 0) {
      process.stdout.write('No Soroban contracts found in the file.\n');
      return 0;
    }

    const passphrase =
      typeof doc.NETWORK_PASSPHRASE === 'string' ? doc.NETWORK_PASSPHRASE : undefined;
    const endpoint = rpcUrl ?? rpcUrlFor(passphrase);
    if (endpoint === undefined) {
      throw new Error('No Soroban RPC endpoint: set NETWORK_PASSPHRASE or pass --rpc-url.');
    }

    const options = {
      ...(minBufferLedgers !== undefined ? { minBufferLedgers } : {}),
      ...(criticalBufferLedgers !== undefined ? { criticalBufferLedgers } : {}),
      ...(extraKeys.length > 0
        ? { storageKeys: extraKeys.map((key) => ({ key, required: true as const })) }
        : {}),
    };
    const reports = await new SorobanTtlAuditor(options).auditAll(
      targets.map((target) => target.id),
      endpoint,
    );
    const thresholds = ttlThresholdsOf(options);

    if (format === 'json') {
      process.stdout.write(
        `${JSON.stringify({ network: passphrase ?? null, rpcUrl: endpoint, reports }, null, 2)}\n`,
      );
    } else {
      let out = '';
      for (const report of reports) {
        out += `Contract ${report.contractId} at ledger ${report.latestLedger}\n`;
        for (const entry of report.entries) {
          const remaining =
            entry.remainingLedgers === undefined
              ? 'archived'
              : `${entry.remainingLedgers} ledgers (~${ledgersToDays(entry.remainingLedgers)} days)`;
          out += `  ${entry.kind.padEnd(10)} ${entry.health.padEnd(8)} ${remaining}\n`;
        }
        if (report.extension !== undefined) {
          out +=
            `  extend ${report.extension.entries} entries to ledger ${report.extension.extendToLedger}: ` +
            `${report.extension.cpuInstructions} CPU instructions, ` +
            `${report.extension.readBytes} read bytes, ${report.extension.writeBytes} write bytes, ` +
            `fee bid ${report.extension.feeBidStroops} stroops\n`;
        }
        out += '\n';
      }
      if (thresholds.minBufferLedgers > thresholds.criticalBufferLedgers) {
        out += `Renewal buffer ${thresholds.minBufferLedgers} ledgers, critical buffer ${thresholds.criticalBufferLedgers} ledgers\n`;
      }
      process.stdout.write(out);
    }

    return reports.some((report) => report.diagnostics.length > 0) ? 1 : 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** Run the Vault secret engine verifier; returns 1 to halt, undefined to continue. */
async function auditVaultSecretsOrHalt(path: string, source: string): Promise<number | undefined> {
  const result = await new VaultSecretEngineVerifier().verifyFile(path, source);
  if (result.passed) return undefined;
  process.stderr.write(`${result.summary}\n`);
  return 1;
}

const MIGRATE_USAGE = `stellar-toml-lint migrate [file...] [options]

Rewrite deprecated SEP-1 fields into the form the spec uses today, in place.

USAGE
  stellar-toml-lint migrate                  Migrate ./stellar.toml
  stellar-toml-lint migrate "cfg/*.toml"     Migrate a glob (quote it)
  stellar-toml-lint migrate --dry-run        Show the diff, change nothing
  cat stellar.toml | stellar-toml-lint migrate -
                                             Migrate stdin to stdout

OPTIONS
  -h, --help             Show this help
      --dry-run          Print a unified diff instead of writing, and exit 1
                         when a file still needs migrating
      --json             Report the plan as JSON
      --skip-rule <id>   Leave one migration undone (repeatable)
      --domain <domain>  Validate the result as if it were served from this
                         domain. Nothing is fetched — the files on disk are
                         what gets migrated.

MIGRATIONS
${migrationList()}
`;

/**
 * The migrations on offer, read from the registry.
 *
 * The list is generated rather than written out so `--help` cannot advertise a
 * rule that was renamed, or hide one that was added.
 */
function migrationList(): string {
  return MIGRATION_RULES.map((rule) => `  ${rule.id}\n    ${rule.reason}`).join('\n');
}

/**
 * `migrate` rewrites files through the migration codemod.
 *
 * The rewrite is refused, per file, whenever the result would be worse than the
 * input; the exit code says so instead of leaving a half-migrated tree behind a
 * green run. As with `--sort-keys`, `--dry-run` runs the identical pass so a
 * preview cannot disagree with what the write would have done.
 */
async function migrateCommand(argv: string[], color: boolean): Promise<number> {
  const paths: string[] = [];
  const skipRules: string[] = [];
  let dryRun = false;
  let json = false;
  let domain: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    switch (arg) {
      case '-h':
      case '--help':
        process.stdout.write(MIGRATE_USAGE);
        return 0;
      case '--dry-run':
        dryRun = true;
        break;
      case '--json':
        json = true;
        break;
      case '--skip-rule': {
        const value = argv[++i];
        if (value === undefined) {
          process.stderr.write(`--skip-rule needs a rule id.\n\n${MIGRATE_USAGE}`);
          return 2;
        }
        skipRules.push(value);
        break;
      }
      case '--domain': {
        const value = argv[++i];
        if (value === undefined) {
          process.stderr.write(`--domain needs a value.\n\n${MIGRATE_USAGE}`);
          return 2;
        }
        domain = value;
        break;
      }
      default:
        // `-` is stdin, not an option, and the usage block promises it.
        if (arg.startsWith('--')) {
          process.stderr.write(`Unknown option "${arg}".\n\n${MIGRATE_USAGE}`);
          return 2;
        }
        paths.push(arg);
    }
  }

  const known = new Set(MIGRATION_RULES.map((rule) => rule.id));
  const unknown = skipRules.filter((id) => !known.has(id));
  if (unknown.length > 0) {
    process.stderr.write(
      `Unknown migration rule${unknown.length > 1 ? 's' : ''}: ${unknown.join(', ')}.\n\n${MIGRATE_USAGE}`,
    );
    return 2;
  }

  const codemod = new SchemaMigrationCodemod();
  const options: MigrationOptions = {
    ...(skipRules.length > 0 ? { skipRules } : {}),
    ...(domain === undefined ? {} : { domain }),
  };

  const files: {
    name: string;
    parsed: boolean;
    changed: boolean;
    steps: { rule: string; path: string; action: string; description: string }[];
    notes: string[];
    refusal?: string;
  }[] = [];
  let pending = 0;
  let refused = 0;
  let unparseable = 0;

  try {
    const inputs = await expandInputs(paths.length > 0 ? paths : [DEFAULT_PATH]);
    for (const path of inputs) {
      const name = path === '-' ? 'stdin' : path;
      const source = path === '-' ? await readStdin() : await readFile(resolve(path), 'utf8');
      const result = codemod.run(source, options);
      const report = {
        name,
        parsed: result.parsed,
        changed: result.changed,
        steps: result.steps.map((step) => ({
          rule: step.rule,
          path: step.path,
          action: step.action,
          description: step.description,
        })),
        notes: result.notes,
        ...(result.refusal === undefined ? {} : { refusal: result.refusal }),
      };
      files.push(report);

      if (!result.parsed) {
        unparseable++;
        continue;
      }
      // A plan that was thrown away is the one outcome a caller must not miss:
      // the file still holds the deprecated field.
      if (!result.validated) refused++;
      if (!result.changed) continue;
      pending++;

      if (json) continue;
      if (dryRun) {
        process.stdout.write(formatUnifiedDiff(name, source, result.output, { color }));
      } else if (path === '-') {
        process.stdout.write(result.output);
      } else {
        await writeFile(resolve(path), result.output);
      }
      for (const step of result.steps) process.stdout.write(`${name}: ${step.description}\n`);
      if (!dryRun && path !== '-') process.stdout.write(`${name}: migrated\n`);
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }

  if (json) {
    process.stdout.write(`${JSON.stringify({ files, pending, refused, unparseable }, null, 2)}\n`);
  } else {
    for (const file of files) {
      for (const note of file.notes) process.stderr.write(`${file.name}: ${note}\n`);
      if (file.refusal !== undefined) process.stderr.write(`${file.name}: ${file.refusal}\n`);
    }
    if (pending === 0 && refused === 0 && unparseable === 0) {
      process.stdout.write('No deprecated fields to migrate.\n');
    }
  }

  // Only a dry run fails on work still to do — that is what makes it usable as
  // a CI gate. In apply mode the migration *is* the success; a file the codemod
  // refused to rewrite, or could not read at all, is the non-zero exit.
  if (refused > 0 || unparseable > 0) return 1;
  return dryRun && pending > 0 ? 1 : 0;
}

/**
 * `--detect-orphans` reports keys and table headers that configure nothing;
 * `--prune-orphaned` applies the findings that are safe to apply.
 *
 * Both read the same scan, so what the preview says is exactly what the rewrite
 * would do — and a finding `migrate` owns is reported as a move, never deleted.
 */
async function orphanCommand(cli: Cli, color: boolean): Promise<number> {
  if (cli.domain !== undefined) {
    process.stderr.write(
      '--detect-orphans and --prune-orphaned read files on disk, so they cannot be combined with --domain.\n\nRun with --help for usage.\n',
    );
    return 2;
  }

  const prune = cli.pruneOrphaned === true;
  let findings = 0;
  let unparseable = 0;

  try {
    const paths = await expandInputs(cli.paths.length > 0 ? cli.paths : [DEFAULT_PATH]);
    for (const path of paths) {
      const name = path === '-' ? 'stdin' : path;
      const source = path === '-' ? await readStdin() : await readFile(resolve(path), 'utf8');
      const allowKeys = await allowKeysFor(cli, path);
      const options: OrphanScanOptions = allowKeys.length > 0 ? { allowKeys } : {};
      const scan = new OrphanedKeyScanner().scan(source, options);
      findings += scan.findings.length;
      if (!scan.parsed) unparseable++;
      if (scan.allowed > 0) {
        process.stderr.write(`${name}: ${scan.allowed} key(s) matched the allow-list\n`);
      }

      if (!prune) {
        const result = finalize(
          scan.findings.map(orphanDiagnostic),
          { strict: cli.strict },
          undefined,
        );
        process.stdout.write(render(result, name, cli, color, source));
        continue;
      }

      const result = pruneOrphans(source, options);
      for (const warning of result.warnings) process.stderr.write(`${name}: ${warning}\n`);

      if (cli.dryRun) {
        process.stdout.write(formatUnifiedDiff(name, source, result.output, { color }));
      } else if (path === '-') {
        process.stdout.write(result.output);
      } else if (result.changed) {
        await writeFile(resolve(path), result.output);
      }
      for (const action of result.actions) {
        process.stdout.write(`${name}: ${describeAction(action)}\n`);
      }
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }

  // No summary line of its own: the text reporter already answers "nothing
  // found", and prose appended after a machine format would break the parser
  // reading it.

  // Detecting and dry-running are gates: a finding is the failure the caller is
  // asking about. Applying is not — the file has been fixed, so only a file that
  // could not be read is a non-zero exit.
  if (cli.dryRun || !prune) return findings > 0 || unparseable > 0 ? 1 : 0;
  return unparseable > 0 ? 1 : 0;
}

/**
 * An orphan as a diagnostic, so `--detect-orphans` answers in whatever format
 * `--format` asks for instead of inventing a second report shape.
 *
 * The rule id is deliberately not in the rule registry: a key that configures
 * nothing is not a SEP-1 violation, so it is a warning and only `--strict`, or
 * the exit code above, turns it into a failure.
 */
function orphanDiagnostic(finding: OrphanFinding): Diagnostic {
  return {
    rule: `general/${finding.kind}`,
    severity: 'warning',
    category: 'general',
    message: finding.message,
    path: finding.path,
    position: { line: finding.line, column: finding.column },
  };
}

/** What a prune did, in the words a reviewer reads in `--dry-run`. */
function describeAction(action: PruneAction): string {
  const where = action.section === '' ? action.written : `${action.section}.${action.written}`;
  if (action.kind === 'removed') return `removed ${where} (no SEP defines it)`;
  return `renamed ${where} to ${action.suggestion}`;
}

/**
 * Names the orphan scan is told to accept: `--allow-key`, plus the project's
 * `knownKeys` from the config file nearest the file being scanned.
 *
 * A vendor section belongs to the team that owns the repo, so it is blessed
 * once in the config; a one-off run overrides that with flags, which join on
 * top rather than replace it.
 */
async function allowKeysFor(cli: Cli, path: string): Promise<string[]> {
  const config = await loadConfig(path === '-' ? process.cwd() : dirname(resolve(path)));
  return [...(config.knownKeys ?? []), ...(cli.allowKeys ?? [])];
}

/**
 * `init-ci`: writes a GitHub Actions workflow validating one stellar.toml per
 * environment across a Node.js matrix. Exit codes: 0 written, 1 the target
 * exists (without --force), 2 bad usage.
 */
async function initCiCommand(args: string[]): Promise<number> {
  const files: NonNullable<CiMatrixWorkflowOptions['files']> = {};
  const options: CiMatrixWorkflowOptions = { toolVersion: VERSION, files };
  let toStdout = false;
  let force = false;

  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      switch (arg) {
        case '-h':
        case '--help':
          process.stdout.write(USAGE);
          return 0;
        case '--matrix':
          options.environments = parseCiMatrix(requireValue(args, ++i, arg));
          break;
        case '--node':
          options.nodeVersions = requireValue(args, ++i, arg)
            .split(',')
            .map((v) => v.trim())
            .filter((v) => v !== '');
          break;
        case '--file-pattern':
          options.filePattern = requireValue(args, ++i, arg);
          break;
        case '--file': {
          const value = requireValue(args, ++i, arg);
          const eq = value.indexOf('=');
          const env = eq > 0 ? resolveCiEnvironment(value.slice(0, eq)) : undefined;
          if (env === undefined) throw new Error('--file expects <environment>=<path>');
          files[env] = value.slice(eq + 1);
          break;
        }
        case '-o':
        case '--output':
          options.workflowPath = requireValue(args, ++i, arg);
          break;
        case '--check-network':
          options.checkNetwork = true;
          break;
        case '--no-check-network':
          options.checkNetwork = false;
          break;
        case '--strict':
          options.strict = true;
          break;
        case '--no-sarif':
          options.sarif = false;
          break;
        case '--no-pr-comment':
          options.prComment = false;
          break;
        case '--no-cache':
          options.cache = false;
          break;
        case '--stdout':
          toStdout = true;
          break;
        case '--force':
          force = true;
          break;
        default:
          throw new Error(`Unknown option "${arg}" for init-ci`);
      }
    }
    const matrix = options.environments ?? ['testnet', 'public'];
    for (const env of Object.keys(files)) {
      if (!matrix.includes(env as (typeof matrix)[number])) {
        throw new Error(`--file names "${env}", which is not in --matrix`);
      }
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }

  let generator: CiMatrixWorkflowGenerator;
  try {
    generator = new CiMatrixWorkflowGenerator(options);
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }

  const yaml = generator.generate();
  if (toStdout) {
    process.stdout.write(yaml);
    return 0;
  }

  const target = resolve(generator.workflowPath);
  try {
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, yaml, { encoding: 'utf8', flag: force ? 'w' : 'wx' });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') {
      process.stderr.write(`${generator.workflowPath} already exists; pass --force to overwrite\n`);
      return 1;
    }
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }

  const listed = Object.entries(generator.files).map(([env, file]) => `  ${env}: ${file}`);
  process.stdout.write(
    `Wrote ${generator.workflowPath}\nValidating:\n${listed.join('\n')}\n` +
      'Commit it, then enable code scanning to see SARIF alerts in the Security tab.\n',
  );
  return 0;
}

/**
 * `ci-report`: turns one matrix cell's linter output into the environment
 * report, SARIF file and scorecard fragment. It exits 0 once inputs are valid —
 * pass/fail is published as `ok=` on $GITHUB_OUTPUT so the workflow can upload
 * results before failing the job.
 */
async function ciReportCommand(args: string[]): Promise<number> {
  let environment: string | undefined;
  let file: string | undefined;
  let lintJsonPath: string | undefined;
  let lintExitCode = 0;
  let node: string | undefined;
  let outDir = 'reports';
  let checkNetwork = false;
  let strict = false;

  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--environment') environment = requireValue(args, ++i, arg);
      else if (arg === '--file') file = requireValue(args, ++i, arg);
      else if (arg === '--lint-json') lintJsonPath = requireValue(args, ++i, arg);
      else if (arg === '--lint-exit-code') {
        lintExitCode = Number(requireValue(args, ++i, arg));
        if (!Number.isInteger(lintExitCode) || lintExitCode < 0) {
          throw new Error('--lint-exit-code expects a non-negative integer');
        }
      } else if (arg === '--node') node = requireValue(args, ++i, arg);
      else if (arg === '--out-dir') outDir = requireValue(args, ++i, arg);
      else if (arg === '--check-network') checkNetwork = true;
      else if (arg === '--strict') strict = true;
      else throw new Error(`Unknown option "${arg}" for ci-report`);
    }
    if (environment === undefined || file === undefined) {
      throw new Error(
        'Usage: stellar-toml-lint ci-report --environment <env> --file <path> ' +
          '[--lint-json <file>] [--lint-exit-code <n>] [--node <v>] [--out-dir <dir>]',
      );
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }

  const env = resolveCiEnvironment(environment);
  if (env === undefined) {
    process.stderr.write(`Unknown environment "${environment}"\n`);
    return 2;
  }

  const source = await readFile(resolve(file), 'utf8').catch(() => undefined);
  const lintJson =
    lintJsonPath === undefined
      ? undefined
      : await readFile(resolve(lintJsonPath), 'utf8').catch(() => undefined);
  const report = buildCiReport({
    environment: env,
    file,
    ...(node === undefined ? {} : { node }),
    checkNetwork,
    strict,
    lintExitCode,
    ...(lintJson === undefined ? {} : { lintJson }),
    isolation: source === undefined ? [] : checkNetworkIsolation(source, env),
  });
  if (source === undefined && report.error === undefined) {
    report.error = `could not read ${file}`;
    report.ok = false;
  }

  const markdown = formatEnvironmentScorecard(report);
  try {
    const dir = resolve(outDir);
    await mkdir(dir, { recursive: true });
    await writeFile(resolve(dir, `${env}.json`), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
    await writeFile(
      resolve(dir, `${env}.sarif`),
      formatCiSarif([report], VERSION, source === undefined ? {} : { [file]: source }),
      'utf8',
    );
    await writeFile(resolve(dir, `${env}.md`), markdown, 'utf8');
    if (process.env.GITHUB_OUTPUT) {
      await writeFile(process.env.GITHUB_OUTPUT, `ok=${report.ok}\n`, { flag: 'a' });
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }

  process.stdout.write(markdown);
  return 0;
}

/** Reads every CI report under `dir`, up to two levels of artifact folders deep. */
async function readCiReports(dir: string): Promise<CiEnvironmentReport[]> {
  const reports: CiEnvironmentReport[] = [];
  const visit = async (path: string, depth: number): Promise<void> => {
    const entries = await readdir(path, { withFileTypes: true });
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const full = resolve(path, entry.name);
      if (entry.isDirectory() && depth < 2) await visit(full, depth + 1);
      else if (entry.isFile() && entry.name.endsWith('.json')) {
        try {
          const parsed: unknown = JSON.parse(await readFile(full, 'utf8'));
          if (isCiEnvironmentReport(parsed)) reports.push(parsed);
        } catch {
          // Not a report; artifacts may carry other JSON.
        }
      }
    }
  };
  await visit(dir, 0);
  return reports;
}

/** `ci-scorecard`: combines the matrix's reports into the PR comment body. */
async function ciScorecardCommand(args: string[]): Promise<number> {
  let input: string | undefined;
  let output: string | undefined;
  let runUrl: string | undefined;
  let commit: string | undefined;
  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--input') input = requireValue(args, ++i, arg);
      else if (arg === '--output') output = requireValue(args, ++i, arg);
      else if (arg === '--run-url') runUrl = requireValue(args, ++i, arg);
      else if (arg === '--commit') commit = requireValue(args, ++i, arg);
      else throw new Error(`Unknown option "${arg}" for ci-scorecard`);
    }
    if (input === undefined) {
      throw new Error('Usage: stellar-toml-lint ci-scorecard --input <dir> [--output <file>]');
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }

  let reports: CiEnvironmentReport[];
  try {
    reports = await readCiReports(resolve(input));
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
  const markdown = formatCiScorecard(reports, {
    ...(runUrl ? { runUrl } : {}),
    ...(commit ? { commit } : {}),
  });
  if (output === undefined) process.stdout.write(markdown);
  else await writeFile(resolve(output), markdown, 'utf8');
  return 0;
}

const NAMED_NETWORKS: Record<string, string> = {
  public: 'Public Global Stellar Network ; September 2015',
  mainnet: 'Public Global Stellar Network ; September 2015',
  testnet: 'Test SDF Network ; September 2015',
  futurenet: 'Test SDF Future Network ; October 2022',
};

function resolveNetworkArg(value: string | undefined): string {
  return value === undefined ? NAMED_NETWORKS.public! : (NAMED_NETWORKS[value] ?? value);
}

async function verifySep9Command(args: string[]): Promise<number> {
  let schemaPath: string | undefined;
  let format: 'text' | 'json' = 'text';
  let exportSchema = false;
  let allowUnknown = true;
  let additionalProperties = true;
  let required: string[] = [];
  let fields: string[] | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--schema') schemaPath = requireValue(args, ++i, arg);
    else if (arg === '--format') {
      const value = requireValue(args, ++i, arg);
      if (value !== 'text' && value !== 'json') {
        process.stderr.write(`Unknown format ${value} for verify-sep9\n`);
        return 2;
      }
      format = value;
    } else if (arg === '--json') format = 'json';
    else if (arg === '--export-schema' || arg === '--json-schema') exportSchema = true;
    else if (arg === '--strict-unknown') allowUnknown = false;
    else if (arg === '--additional-properties') {
      const value = requireValue(args, ++i, arg);
      if (value !== 'true' && value !== 'false') {
        process.stderr.write('--additional-properties expects true or false\n');
        return 2;
      }
      additionalProperties = value === 'true';
    } else if (arg === '--required') {
      required = requireValue(args, ++i, arg)
        .split(',')
        .map((field) => field.trim())
        .filter((field) => field.length > 0);
    } else if (arg === '--fields') {
      fields = requireValue(args, ++i, arg)
        .split(',')
        .map((field) => field.trim())
        .filter((field) => field.length > 0);
    } else {
      process.stderr.write(`Unknown option ${arg} for verify-sep9\n`);
      return 2;
    }
  }

  try {
    if (exportSchema) {
      const schema = buildSep9JsonSchema({
        ...(fields === undefined ? {} : { fields }),
        ...(required.length === 0 ? {} : { required }),
        additionalProperties,
      });
      process.stdout.write(`${JSON.stringify(schema, null, 2)}\n`);
      return 0;
    }
    if (schemaPath === undefined) {
      process.stderr.write(
        'Usage: stellar-toml-lint verify-sep9 --schema <file.json> [--required <field,...>] [--strict-unknown] [--format text|json]\n',
      );
      return 2;
    }
    const raw = await readFile(resolve(schemaPath), 'utf8');
    const input: unknown = JSON.parse(raw);
    const report = new Sep9FieldValidator().validate(input, {
      required,
      allowUnknown,
    });
    process.stdout.write(
      format === 'json' ? `${JSON.stringify(report, null, 2)}\n` : renderSep9Report(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-sep5 --path "m/44'/148'/0'" [--self-test]` */
async function verifySep5Command(args: string[]): Promise<number> {
  let path: string | undefined;
  let selfTest = false;
  let json = false;
  let mnemonic: string | undefined;
  let mnemonicFile: string | undefined;
  let passphrase = '';
  let testVectorOnly = false;
  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--path') path = requireValue(args, ++i, arg);
      else if (arg === '--self-test') selfTest = true;
      else if (arg === '--json') json = true;
      else if (arg === '--mnemonic') mnemonic = requireValue(args, ++i, arg);
      else if (arg === '--mnemonic-file') mnemonicFile = requireValue(args, ++i, arg);
      else if (arg === '--passphrase') passphrase = requireValue(args, ++i, arg);
      else if (arg === '--test-vector-only') testVectorOnly = true;
      else if (arg === '--format') {
        const format = requireValue(args, ++i, arg);
        if (format !== 'text' && format !== 'json') {
          process.stderr.write(`Unknown format ${format} for verify-sep5\n`);
          return 2;
        }
        json = format === 'json';
      } else {
        process.stderr.write(`Unknown option ${arg} for verify-sep5\n`);
        return 2;
      }
    }
    const verifier = new Sep5DerivationVerifier();
    if (selfTest) {
      const report = verifier.selfTest();
      process.stdout.write(
        json ? `${JSON.stringify(report, null, 2)}\n` : renderSep5Report(report),
      );
      return report.passed ? 0 : 1;
    }
    if (path === undefined) {
      process.stderr.write(
        "Usage: stellar-toml-lint verify-sep5 --path \"m/44'/148'/0'\" [--self-test] [--mnemonic-file <file>] [--format text|json]\n",
      );
      return 2;
    }
    // validates the path syntactically before any mnemonic handling
    parseSep5Path(path);
    if (mnemonic !== undefined && !testVectorOnly) {
      process.stderr.write(
        'Refusing to read a mnemonic from the command line: shell history keeps arguments. Use --mnemonic-file or pipe it on stdin, or pass --test-vector-only for a public test vector.\n',
      );
      return 2;
    }
    if (mnemonic === undefined && mnemonicFile !== undefined) {
      mnemonic = await readFile(resolve(mnemonicFile), 'utf8');
    }
    if (mnemonic === undefined) {
      if (process.stdin.isTTY) {
        process.stderr.write(
          'No mnemonic supplied. Use --mnemonic-file <file>, pipe the mnemonic on stdin, or use --test-vector-only with --mnemonic.\n',
        );
        return 2;
      }
      const chunks: Buffer[] = [];
      for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
      mnemonic = Buffer.concat(chunks).toString('utf8');
    }
    if (mnemonic.trim() === '') {
      process.stderr.write('The supplied mnemonic is empty.\n');
      return 2;
    }
    const result = verifier.derive(mnemonic, path, passphrase);
    // Only the public key is printed; the seed and secret key never leave memory.
    process.stdout.write(
      json ? `${JSON.stringify(result, null, 2)}\n` : `${result.path} -> ${result.publicKey}\n`,
    );
    return 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-htlc --claim-xdr <xdr> --refund-xdr <xdr>` */
async function verifyHtlcCommand(args: string[]): Promise<number> {
  let claimXdr: string | undefined;
  let refundXdr: string | undefined;
  let responderRefundXdr: string | undefined;
  let network: string | undefined;
  let preimageHex: string | undefined;
  let preimageFile: string | undefined;
  let accountSnapshotFile: string | undefined;
  let hashSignerKey: string | undefined;
  let now: string | undefined;
  let minMargin: string | undefined;
  let json = false;
  const refundSigners: string[] = [];
  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--claim-xdr') claimXdr = requireValue(args, ++i, arg);
      else if (arg === '--claim-file')
        claimXdr = await readFile(resolve(requireValue(args, ++i, arg)), 'utf8');
      else if (arg === '--refund-xdr') refundXdr = requireValue(args, ++i, arg);
      else if (arg === '--refund-file')
        refundXdr = await readFile(resolve(requireValue(args, ++i, arg)), 'utf8');
      else if (arg === '--responder-refund-xdr') responderRefundXdr = requireValue(args, ++i, arg);
      else if (arg === '--responder-refund-file')
        responderRefundXdr = await readFile(resolve(requireValue(args, ++i, arg)), 'utf8');
      else if (arg === '--network') network = requireValue(args, ++i, arg);
      else if (arg === '--preimage-hex') preimageHex = requireValue(args, ++i, arg);
      else if (arg === '--preimage-file') preimageFile = requireValue(args, ++i, arg);
      else if (arg === '--account-snapshot') accountSnapshotFile = requireValue(args, ++i, arg);
      else if (arg === '--hash-signer') hashSignerKey = requireValue(args, ++i, arg);
      else if (arg === '--refund-signer') refundSigners.push(requireValue(args, ++i, arg));
      else if (arg === '--now') now = requireValue(args, ++i, arg);
      else if (arg === '--min-margin') minMargin = requireValue(args, ++i, arg);
      else if (arg === '--json') json = true;
      else if (arg === '--format') {
        const format = requireValue(args, ++i, arg);
        if (format !== 'text' && format !== 'json') {
          process.stderr.write(`Unknown format ${format} for verify-htlc\n`);
          return 2;
        }
        json = format === 'json';
      } else {
        process.stderr.write(`Unknown option ${arg} for verify-htlc\n`);
        return 2;
      }
    }
    if (claimXdr === undefined || refundXdr === undefined) {
      process.stderr.write(
        'Usage: stellar-toml-lint verify-htlc --claim-xdr <xdr> --refund-xdr <xdr> [--network <name|passphrase>] [--preimage-hex <hex>] [--account-snapshot <file>] [--format text|json]\n',
      );
      return 2;
    }
    let preimage: Buffer | undefined;
    if (preimageHex !== undefined) {
      if (!/^[0-9a-fA-F]*$/.test(preimageHex) || preimageHex.length % 2 !== 0) {
        process.stderr.write('--preimage-hex must be an even-length hex string\n');
        return 2;
      }
      preimage = Buffer.from(preimageHex, 'hex');
    } else if (preimageFile !== undefined) {
      preimage = await readFile(resolve(preimageFile));
    }
    let account: HtlcAccountSnapshot | undefined;
    if (accountSnapshotFile !== undefined) {
      const raw = JSON.parse(await readFile(resolve(accountSnapshotFile), 'utf8')) as unknown;
      if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
        throw new Error(`${accountSnapshotFile}: expected an account snapshot object`);
      }
      account = raw as HtlcAccountSnapshot;
    }
    const parsedNow = now !== undefined && /^\d+$/.test(now) ? Number(now) : undefined;
    const parsedMargin =
      minMargin !== undefined && /^\d+$/.test(minMargin) ? Number(minMargin) : undefined;
    const report = new HtlcSafetyVerifier().verify({
      claimXdr: claimXdr.trim(),
      refundXdr: refundXdr.trim(),
      ...(responderRefundXdr !== undefined
        ? { responderRefundXdr: responderRefundXdr.trim() }
        : {}),
      ...(preimage !== undefined ? { preimage } : {}),
      ...(hashSignerKey !== undefined ? { hashSignerKey } : {}),
      ...(account !== undefined ? { account } : {}),
      ...(refundSigners.length > 0 ? { refundSignerKeys: refundSigners } : {}),
      ...(parsedNow !== undefined ? { now: parsedNow } : {}),
      ...(parsedMargin !== undefined ? { minSafetyMarginSeconds: parsedMargin } : {}),
      networkPassphrase: resolveNetworkArg(network),
    });
    process.stdout.write(json ? `${JSON.stringify(report, null, 2)}\n` : renderHtlcReport(report));
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** Reads one transaction XDR file: a JSON array, or one base64 envelope per line. */
function parseEnvelopeText(text: string, label: string): PreSignedEnvelopeInput[] {
  const trimmed = text.trim();
  if (trimmed === '') return [];
  if (trimmed.startsWith('[')) {
    const raw = JSON.parse(trimmed) as unknown[];
    return raw.map((item, index) => {
      if (typeof item === 'string') return { id: `${label}#${index + 1}`, xdr: item };
      if (
        typeof item === 'object' &&
        item !== null &&
        typeof (item as { xdr?: unknown }).xdr === 'string'
      ) {
        const { xdr, id } = item as { xdr: string; id?: unknown };
        return { id: typeof id === 'string' ? id : `${label}#${index + 1}`, xdr };
      }
      throw new Error(`${label}: item ${index + 1} is not a base64 string or an object with "xdr"`);
    });
  }
  const lines = trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('#'));
  return lines.map((xdr, index) => ({
    id: lines.length === 1 ? label : `${label}#${index + 1}`,
    xdr,
  }));
}

/** `stellar-toml-lint audit-preauth --account <G...> [--tx-dir <dir>]` */
async function auditPreAuthCommand(args: string[]): Promise<number> {
  let account: string | undefined;
  let snapshotPath: string | undefined;
  let horizon: string | undefined;
  let txDir: string | undefined;
  let network: string | undefined;
  let now: string | undefined;
  let baseReserve: string | undefined;
  let json = false;
  const txFiles: string[] = [];
  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--account') account = requireValue(args, ++i, arg);
      else if (arg === '--snapshot') snapshotPath = requireValue(args, ++i, arg);
      else if (arg === '--horizon') horizon = requireValue(args, ++i, arg);
      else if (arg === '--tx-dir') txDir = requireValue(args, ++i, arg);
      else if (arg === '--tx-file') txFiles.push(requireValue(args, ++i, arg));
      else if (arg === '--network') network = requireValue(args, ++i, arg);
      else if (arg === '--now') now = requireValue(args, ++i, arg);
      else if (arg === '--base-reserve') baseReserve = requireValue(args, ++i, arg);
      else if (arg === '--json') json = true;
      else if (arg === '--format') {
        const format = requireValue(args, ++i, arg);
        if (format !== 'text' && format !== 'json') {
          process.stderr.write(`Unknown format ${format} for audit-preauth\n`);
          return 2;
        }
        json = format === 'json';
      } else {
        process.stderr.write(`Unknown option ${arg} for audit-preauth\n`);
        return 2;
      }
    }
    if (account === undefined) {
      process.stderr.write(
        'Usage: stellar-toml-lint audit-preauth --account <G...> [--tx-dir <dir>] [--snapshot <file>] [--horizon <url>] [--network <name|passphrase>] [--now <unix>] [--format text|json]\n',
      );
      return 2;
    }
    const passphrase = resolveNetworkArg(network);
    let snapshot: ReturnType<typeof parsePreAuthAccountSnapshot>;
    if (snapshotPath !== undefined) {
      snapshot = parsePreAuthAccountSnapshot(
        JSON.parse(await readFile(resolve(snapshotPath), 'utf8')) as unknown,
        snapshotPath,
      );
      if (snapshot.account_id !== account) {
        process.stderr.write(
          `--account ${account} does not match the snapshot account_id ${snapshot.account_id}\n`,
        );
        return 2;
      }
    } else {
      snapshot = await fetchAccountForPreAuthAudit(
        account,
        horizon ?? 'https://horizon.stellar.org',
      );
    }

    const envelopes: PreSignedEnvelopeInput[] = [];
    if (txDir !== undefined) {
      const entries = await readdir(resolve(txDir), { withFileTypes: true });
      const files = entries
        .filter((entry) => entry.isFile() && !entry.name.startsWith('.'))
        .map((entry) => entry.name)
        .sort();
      for (const name of files) {
        const text = await readFile(resolve(txDir, name), 'utf8');
        envelopes.push(...parseEnvelopeText(text, name));
      }
    }
    for (const file of txFiles) {
      const text = await readFile(resolve(file), 'utf8');
      envelopes.push(...parseEnvelopeText(text, file));
    }
    const parsedNow = now !== undefined && /^\d+$/.test(now) ? Number(now) : undefined;
    const parsedReserve =
      baseReserve !== undefined && /^\d+(?:\.\d+)?$/.test(baseReserve)
        ? Number(baseReserve)
        : undefined;
    const report = new PreAuthTxAuditor({
      networkPassphrase: passphrase,
      ...(parsedReserve !== undefined ? { baseReserveXlm: parsedReserve } : {}),
    }).audit({
      account: snapshot,
      envelopes,
      networkPassphrase: passphrase,
      ...(parsedNow !== undefined ? { now: parsedNow } : {}),
    });
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : renderPreAuthReport(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-sep29 --domain <domain>` */
async function verifySep29Command(args: string[]): Promise<number> {
  let domain: string | undefined;
  let horizonUrl: string | undefined;
  let mockFixtures: string | undefined;
  let checkTransferServers = true;
  let format = 'text';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--domain') domain = requireValue(args, ++i, arg);
    else if (arg === '--horizon') horizonUrl = requireValue(args, ++i, arg);
    else if (arg === '--mock-fixtures') mockFixtures = requireValue(args, ++i, arg);
    else if (arg === '--no-info') checkTransferServers = false;
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for verify-sep29\n`);
      return 2;
    }
  }
  if (domain === undefined || (format !== 'text' && format !== 'json')) {
    process.stderr.write(
      'Usage: stellar-toml-lint verify-sep29 --domain <domain> [--horizon <url>] [--no-info] [--mock-fixtures <dir>] [--format text|json]\n',
    );
    return 2;
  }

  try {
    const fetchImpl = mockFixtures === undefined ? fetch : createFixtureFetch(mockFixtures);
    const result = await verifySep29Domain(domain, fetchImpl, {
      checkTransferServers,
      ...(horizonUrl === undefined ? {} : { horizonUrl }),
    });
    process.stdout.write(
      format === 'json' ? `${JSON.stringify(result, null, 2)}\n` : renderSep29Report(result),
    );
    return result.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-sep46 --wasm <file.wasm> [--domain <domain>] [--contract-id <C...>]` */
async function verifySep46Command(args: string[]): Promise<number> {
  let wasmPath: string | undefined;
  let domain: string | undefined;
  let contractId: string | undefined;
  let mockFixtures: string | undefined;
  let format = 'text';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--wasm') wasmPath = requireValue(args, ++i, arg);
    else if (arg === '--domain') domain = requireValue(args, ++i, arg);
    else if (arg === '--contract-id') contractId = requireValue(args, ++i, arg);
    else if (arg === '--mock-fixtures') mockFixtures = requireValue(args, ++i, arg);
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for verify-sep46\n`);
      return 2;
    }
  }
  if (
    wasmPath === undefined ||
    (format !== 'text' && format !== 'json') ||
    (contractId !== undefined && !/^C[A-Z2-7]{55}$/.test(contractId))
  ) {
    process.stderr.write(
      'Usage: stellar-toml-lint verify-sep46 --wasm <file.wasm> [--domain <domain>] [--contract-id <C...>] [--mock-fixtures <dir>] [--format text|json]\n',
    );
    return 2;
  }

  try {
    const wasm = await readFile(resolve(wasmPath));
    const fetchImpl = mockFixtures === undefined ? fetch : createFixtureFetch(mockFixtures);
    const result = await validateSep46ContractMeta(wasm, fetchImpl, {
      ...(domain === undefined ? {} : { domain }),
      ...(contractId === undefined ? {} : { contractId }),
    });
    process.stdout.write(
      format === 'json' ? `${JSON.stringify(result, null, 2)}\n` : renderSep46Report(result),
    );
    return result.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-sep47 --wasm <file.wasm> [--format text|json]` */
async function verifySep47Command(args: string[]): Promise<number> {
  let wasmPath: string | undefined;
  let format = 'text';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--wasm') wasmPath = requireValue(args, ++i, arg);
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for verify-sep47\n`);
      return 2;
    }
  }
  if (wasmPath === undefined || (format !== 'text' && format !== 'json')) {
    process.stderr.write(
      'Usage: stellar-toml-lint verify-sep47 --wasm <file.wasm> [--format text|json]\n',
    );
    return 2;
  }
  try {
    const wasm = await readFile(resolve(wasmPath));
    const result = verifySep47(wasm);
    process.stdout.write(
      format === 'json' ? `${JSON.stringify(result, null, 2)}\n` : renderSep47Report(result),
    );
    return result.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint sep48 export --wasm <file.wasm>` / `sep48 diff <old.wasm> <new.wasm>` */
async function sep48Command(args: string[]): Promise<number> {
  const sub = args[0];
  let wasmPath: string | undefined;
  let format = 'text';
  const positional: string[] = [];
  for (let i = 1; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--wasm') wasmPath = requireValue(args, ++i, arg);
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else if (arg.startsWith('-')) {
      process.stderr.write(`Unknown option ${arg} for sep48\n`);
      return 2;
    } else {
      positional.push(arg);
    }
  }
  if (format !== 'text' && format !== 'json') {
    process.stderr.write(`Unknown format ${format} for sep48\n`);
    return 2;
  }
  const comparator = new Sep48AbiComparator();
  if (sub === 'export') {
    if (wasmPath === undefined || positional.length > 0) {
      process.stderr.write('Usage: stellar-toml-lint sep48 export --wasm <file.wasm>\n');
      return 2;
    }
    try {
      const wasm = await readFile(resolve(wasmPath));
      const result = comparator.exportAbi(wasm);
      if (result.error !== undefined || result.json === undefined) {
        process.stderr.write(`${result.error ?? 'could not export ABI'}\n`);
        return 2;
      }
      process.stdout.write(`${result.json}\n`);
      return 0;
    } catch (error) {
      process.stderr.write(`${message(error)}\n`);
      return 2;
    }
  }
  if (sub === 'diff') {
    if (wasmPath !== undefined || positional.length !== 2) {
      process.stderr.write('Usage: stellar-toml-lint sep48 diff <old.wasm> <new.wasm>\n');
      return 2;
    }
    try {
      const oldWasm = await readFile(resolve(positional[0] as string));
      const newWasm = await readFile(resolve(positional[1] as string));
      const result = comparator.compareWasm(oldWasm, newWasm);
      if (result.error !== undefined || result.diff === undefined) {
        process.stderr.write(`${result.error ?? 'could not diff ABIs'}\n`);
        return 2;
      }
      process.stdout.write(
        format === 'json'
          ? `${JSON.stringify(result.diff, null, 2)}\n`
          : renderSep48Diff(result.diff),
      );
      return result.diff.compatible ? 0 : 1;
    } catch (error) {
      process.stderr.write(`${message(error)}\n`);
      return 2;
    }
  }
  process.stderr.write(
    'Usage: stellar-toml-lint sep48 <export --wasm <file.wasm> | diff <old.wasm> <new.wasm>> [--format text|json]\n',
  );
  return 2;
}

/** `stellar-toml-lint verify-sep50 --wasm <file.wasm> [--metadata-url <url>]` */
async function verifySep50Command(args: string[]): Promise<number> {
  let wasmPath: string | undefined;
  let metadataUrl: string | undefined;
  let format = 'text';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--wasm') wasmPath = requireValue(args, ++i, arg);
    else if (arg === '--metadata-url') metadataUrl = requireValue(args, ++i, arg);
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for verify-sep50\n`);
      return 2;
    }
  }
  if (wasmPath === undefined || (format !== 'text' && format !== 'json')) {
    process.stderr.write(
      'Usage: stellar-toml-lint verify-sep50 --wasm <file.wasm> [--metadata-url <url>] [--format text|json]\n',
    );
    return 2;
  }
  try {
    const wasm = await readFile(resolve(wasmPath));
    const result = await auditSep50Nft(wasm, fetch, {
      ...(metadataUrl === undefined ? {} : { metadataUrl }),
    });
    process.stdout.write(
      format === 'json' ? `${JSON.stringify(result, null, 2)}\n` : renderSep50Report(result),
    );
    return result.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-batch-token --wasm <file.wasm> [--format text|json]` */
async function verifyBatchTokenCommand(args: string[]): Promise<number> {
  let wasmPath: string | undefined;
  let format = 'text';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--wasm') wasmPath = requireValue(args, ++i, arg);
    else if (arg === '--format') format = requireValue(args, ++i, arg);
    else {
      process.stderr.write(`Unknown option ${arg} for verify-batch-token\n`);
      return 2;
    }
  }
  if (wasmPath === undefined || (format !== 'text' && format !== 'json')) {
    process.stderr.write(
      'Usage: stellar-toml-lint verify-batch-token --wasm <file.wasm> [--format text|json]\n',
    );
    return 2;
  }
  try {
    const wasm = await readFile(resolve(wasmPath));
    const result = auditMultiTokenBatch(wasm);
    process.stdout.write(
      format === 'json'
        ? `${JSON.stringify(result, null, 2)}\n`
        : renderMultiTokenBatchReport(result),
    );
    return result.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint verify-sep40 --contract-id <C...> --rpc-url <url>` */
async function verifySep40Command(args: string[]): Promise<number> {
  let contractId: string | undefined;
  let rpcUrl: string | undefined;
  let fixture: string | undefined;
  let now: string | undefined;
  let history: string | undefined;
  let json = false;
  try {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--contract-id') contractId = requireValue(args, ++i, arg);
      else if (arg === '--rpc-url') rpcUrl = requireValue(args, ++i, arg);
      else if (arg === '--fixture') fixture = requireValue(args, ++i, arg);
      else if (arg === '--now') now = requireValue(args, ++i, arg);
      else if (arg === '--history') history = requireValue(args, ++i, arg);
      else if (arg === '--json') json = true;
      else if (arg === '--format') {
        const format = requireValue(args, ++i, arg);
        if (format !== 'text' && format !== 'json') {
          process.stderr.write(`Unknown format ${format} for verify-sep40\n`);
          return 2;
        }
        json = format === 'json';
      } else {
        process.stderr.write(`Unknown option ${arg} for verify-sep40\n`);
        return 2;
      }
    }
    if (contractId === undefined || !/^C[A-Z2-7]{55}$/.test(contractId)) {
      process.stderr.write(
        'Usage: stellar-toml-lint verify-sep40 --contract-id <C...> --rpc-url <url> [--history <n>] [--now <unix>] [--format text|json]\n',
      );
      return 2;
    }
    if (rpcUrl === undefined && fixture === undefined) {
      process.stderr.write('verify-sep40 needs --rpc-url <url> or --fixture <file>\n');
      return 2;
    }
    const parsedNow = now !== undefined && /^\d+$/.test(now) ? Number(now) : undefined;
    const parsedHistory =
      history !== undefined && /^\d+$/.test(history) ? Number(history) : undefined;
    let report: Sep40ValidationReport;
    if (fixture !== undefined) {
      const raw = JSON.parse(await readFile(resolve(fixture), 'utf8')) as {
        wasmBase64?: string;
        feed?: Sep40FeedSnapshot;
      };
      const diagnostics: Sep40ValidationReport['diagnostics'] = [];
      let spec: Sep40ValidationReport['spec'];
      if (typeof raw.wasmBase64 === 'string') {
        const wasm = Buffer.from(raw.wasmBase64, 'base64');
        spec = decodeSep40ContractSpec(wasm);
        diagnostics.push(...new Sep40OracleValidator().checkSpec(wasm));
      }
      if (raw.feed === undefined) {
        throw new Error(`${fixture}: fixture has no feed`);
      }
      const feed = fixtureFeedWithNow(raw.feed, parsedNow);
      const feedReport = validateSep40Feed(feed);
      diagnostics.push(...feedReport.diagnostics);
      report = {
        ...(spec !== undefined ? { spec } : {}),
        diagnostics,
        twaps: feedReport.twaps,
        ok: !diagnostics.some((d) => d.severity === 'error'),
      };
    } else {
      report = await new Sep40OracleValidator().verifyOnChain(contractId, rpcUrl!, {
        ...(parsedNow !== undefined ? { now: parsedNow } : {}),
        ...(parsedHistory !== undefined ? { historyRecords: parsedHistory } : {}),
      });
    }
    process.stdout.write(json ? `${JSON.stringify(report, null, 2)}\n` : renderSep40Report(report));
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

function fixtureFeedWithNow(feed: Sep40FeedSnapshot, now: number | undefined): Sep40FeedSnapshot {
  return now === undefined ? feed : { ...feed, now };
}

async function runTxrepCli(argv: string[]): Promise<number> {
  const [command, ...args] = argv;
  const values = new Map<string, string>();
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg !== '--xdr' && arg !== '--file' && arg !== '--toml' && arg !== '--network') {
      throw new Error(`Unknown option "${arg}".`);
    }
    const value = args[++i];
    if (!value) throw new Error(`${arg} expects a value.`);
    values.set(arg, value);
  }
  const engine = new Sep11TxrepEngine(
    values.has('--network') ? { networkPassphrase: values.get('--network') } : {},
  );
  if (command === 'encode') {
    const xdrInput = values.get('--xdr');
    if (!xdrInput) throw new Error('txrep encode requires --xdr <b64>.');
    process.stdout.write(engine.encodeXdr(xdrInput));
    return 0;
  }
  if (command === 'verify') {
    const file = values.get('--file');
    if (!file) throw new Error('txrep verify requires --file <tx.txt>.');
    const txrep = await readFile(file, 'utf8');
    if (values.has('--toml')) {
      const tomlPath = values.get('--toml') as string;
      const toml = parseToml(await readFile(tomlPath, 'utf8')) as Record<string, unknown>;
      const report = engine.validateAgainstToml(txrep, toml);
      process.stdout.write(JSON.stringify(report, null, 2) + '\n');
      return report.ok ? 0 : 1;
    }
    const report = engine.verify(txrep);
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    return report.ok ? 0 : 1;
  }
  throw new Error(`Unknown txrep subcommand "${String(command)}".`);
}

async function main(argv: string[]): Promise<number> {
  if (argv[0] === 'txrep') {
    try {
      return await runTxrepCli(argv.slice(1));
    } catch (error) {
      process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
      return 2;
    }
  }
  if (argv[0] === '--mcp') {
    const { StellarTomlMcpServer } = await import('./mcp/server.js');
    const server = new StellarTomlMcpServer();
    server.start();
    await new Promise<void>((resolveClose) => {
      process.stdin.on('end', () => resolveClose());
      process.stdin.resume();
    });
    return 0;
  }
  if (argv[0] === 'audit-clock-skew') return runClockSkewCli(argv.slice(1));
  if (argv[0] === 'audit-idempotency') return runIdempotencyCli(argv.slice(1));
  if (argv[0] === 'generate-sbom') return runGenerateSbomCli(argv.slice(1));
  if (argv[0] === 'audit-sri') return runSriCli(argv.slice(1));
  if (argv[0] !== undefined && AUDIT_COMMANDS.has(argv[0])) {
    return runAuditCommand(argv);
  }
  // `--bundle-offline <out>` is the flag form of `bundle create --out <out>`.
  if (argv[0] === '--bundle-offline') argv = ['bundle', 'create', '--out', ...argv.slice(1)];
  if (argv[0] !== undefined && SUBCOMMANDS.has(argv[0])) {
    try {
      return await runSubcommand(argv[0], argv.slice(1));
    } catch (error) {
      const text =
        error instanceof MainnetSafetyGuardError
          ? `${error.name}: ${error.message}`
          : message(error);
      process.stderr.write(`${text}\n`);
      return 2;
    }
  }

  if (argv[0] === 'test-kms-signer') {
    try {
      return await runKmsSignerCommand(argv.slice(1));
    } catch (error) {
      const text = error instanceof KmsError ? `${error.code}: ${error.message}` : message(error);
      process.stderr.write(`${text}\n`);
      return error instanceof KmsError && !isKmsUsageError(error.code) ? 1 : 2;
    }
  }

  // `verify-promotions --domain <domain>` is the flag form with quotes enabled.
  if (argv[0] === 'verify-promotions') {
    argv = ['--verify-promotions', '--check-network', ...argv.slice(1)];
  }
  // `verify-por-feed` / `verify-solana-bridge --domain <domain>` are the flag forms with RPC queries.
  if (argv[0] === 'verify-por-feed' || argv[0] === 'verify-solana-bridge') {
    const flag = argv[0] === 'verify-por-feed' ? '--verify-por-feed' : '--verify-solana-bridge';
    argv = [flag, '--check-network', ...argv.slice(1)];
  }
  if (argv[0] === 'audit-wormhole-vaa') return auditWormholeVaaCommand(argv.slice(1));
  if (argv[0] === 'verify-attestations') {
    argv = ['--verify-attestations', '--check-network', ...argv.slice(1)];
  }
  if (argv[0] === 'benchmark-bridge-latency') return benchmarkBridgeLatencyCommand(argv.slice(1));
  if (argv[0] === 'audit-bridge-quorum') {
    argv = ['--audit-bridge-quorum', '--check-network', ...argv.slice(1)];
  }
  if (argv[0] === 'audit-ciphers') return auditCiphersCommand(argv.slice(1));
  // `sep38-volatility --domain <domain>` books live quotes, so network is implied.
  if (argv[0] === 'sep38-volatility') {
    argv = ['--audit-sep38-volatility', '--check-network', ...argv.slice(1)];
  }
  // `sep38-spreads --domain <domain>` requests live indicative and firm quotes.
  if (argv[0] === 'sep38-spreads') {
    argv = ['--audit-sep38-spreads', '--check-network', ...argv.slice(1)];
  }
  if (argv[0] === 'refactor') return refactorCommand(argv.slice(1));
  if (argv[0] === 'profile-wasm-heap') return runHeapProfileCommand(argv.slice(1));
  if (argv[0] === 'audit-clawbacks') return auditClawbacks(argv.slice(1));
  if (argv[0] === 'dispatch-alert') return dispatchAlert(argv.slice(1));
  if (argv[0] === 'audit-coop-coep') return auditCoopCoep(argv.slice(1));
  if (argv[0] === 'verify-federation-sync') return verifyFederationSyncCommand(argv.slice(1));
  if (argv[0] === 'verify-sep31-sep12') return verifySep31Sep12Command(argv.slice(1));
  if (argv[0] === 'verify-browser-bundle') return verifyBrowserBundleCommand(argv.slice(1));
  if (argv[0] === 'sync-directory') return syncDirectory(argv.slice(1));
  if (argv[0] === 'verify-archive-gpg') return verifyArchiveGpgCommand(argv.slice(1));
  if (argv[0] === 'audit-quorum') return auditQuorumCommand(argv.slice(1));
  if (argv[0] === 'verify-archive-lag') return verifyArchiveLagCommand(argv.slice(1));
  if (argv[0] === 'score-diversity') return scoreDiversityCommand(argv.slice(1));
  if (argv[0] === 'trace-scp') return traceScpCommand(argv.slice(1));
  if (argv[0] === 'audit-wasm-simd') return auditWasmSimd(argv.slice(1));
  if (argv[0] === 'audit-pagination') return auditPaginationCommand(argv.slice(1));
  if (argv[0] === 'verify-reproducible') return verifyReproducibleCommand(argv.slice(1));
  if (argv[0] === 'audit-maintenance') return auditMaintenanceCommand(argv.slice(1));
  if (argv[0] === 'audit-bun-compat') return auditBunCompatCommand(argv.slice(1));
  if (argv[0] === 'forensics') return forensicsCommand(argv.slice(1));
  if (argv[0] === 'aggregate-private') return aggregatePrivateCommand(argv.slice(1));
  if (argv[0] === 'audit-wasm-memory') return auditWasmMemory(argv.slice(1));
  if (argv[0] === 'auth-tree') return authTreeCommand(argv.slice(1));
  if (argv[0] === 'trace-redirects') return traceRedirectsCommand(argv.slice(1));
  if (argv[0] === 'audit-http-framing') return auditHttpFramingCommand(argv.slice(1));
  if (argv[0] === 'audit-compression') return auditCompressionCommand(argv.slice(1));
  if (argv[0] === 'rpc-pool') return rpcPoolCommand(argv.slice(1));
  if (argv[0] === 'simulate-merge') return simulateMergeCommand(argv.slice(1));
  if (argv[0] === 'simulate-lp-op') return simulateLpOpCommand(argv.slice(1));
  if (argv[0] === 'audit-bump-seq') return auditBumpSeqCommand(argv.slice(1));
  if (argv[0] === 'verify-htlc') return verifyHtlcCommand(argv.slice(1));
  if (argv[0] === 'audit-preauth') return auditPreAuthCommand(argv.slice(1));
  if (argv[0] === 'verify-sep5') return verifySep5Command(argv.slice(1));
  if (argv[0] === 'verify-sep9') return verifySep9Command(argv.slice(1));
  if (argv[0] === 'verify-sep40') return verifySep40Command(argv.slice(1));
  if (argv[0] === 'audit-config') return auditConfigCommand(argv.slice(1));
  if (argv[0] === 'compliance-evidence') return complianceEvidenceCommand(argv.slice(1));
  if (argv[0] === 'audit-cdn-cache') return auditCdnCacheCommand(argv.slice(1));
  if (argv[0] === 'audit-split-dns') return auditSplitDnsCommand(argv.slice(1));
  if (argv[0] === 'verify-sep29') return verifySep29Command(argv.slice(1));
  if (argv[0] === 'verify-sep46') return verifySep46Command(argv.slice(1));
  if (argv[0] === 'verify-sep47') return verifySep47Command(argv.slice(1));
  if (argv[0] === 'verify-sep50') return verifySep50Command(argv.slice(1));
  if (argv[0] === 'verify-batch-token') return verifyBatchTokenCommand(argv.slice(1));
  if (argv[0] === 'sep48') return sep48Command(argv.slice(1));
  if (argv[0] === 'audit-signature-replay' || argv[0] === '--audit-signature-replay') {
    return auditSignatureReplayCommand(argv.slice(1));
  }
  if (argv[0] === 'verify-provenance') return verifyProvenance(argv.slice(1));
  if (argv[0] === 'audit-dockerfile') return auditContainer(argv.slice(1));
  if (argv[0] === 'migrate') return migrateCommand(argv.slice(1), shouldUseColor());
  if (argv[0] === 'verify-metrics') return verifyMetricsCommand(argv.slice(1));
  if (argv[0] === 'probe-sla') return probeSlaCommand(argv.slice(1));
  if (argv[0] === 'calculate-uptime') return calculateUptimeCommand(argv.slice(1));
  if (argv[0] === 'monitor-sponsor') return monitorSponsor(argv.slice(1));
  if (argv[0] === 'audit-error-taxonomy') return auditErrorTaxonomyCommand(argv.slice(1));
  if (argv.includes('--audit-error-taxonomy')) return auditErrorTaxonomyCommand(argv);
  if (argv[0] === 'audit-key-separation') return auditKeySeparationCommand(argv.slice(1));
  if (argv[0] === 'audit-sep10-isolation') return auditSep10IsolationCommand(argv.slice(1));
  if (argv[0] === 'audit-sep24-security') return auditSep24SecurityCommand(argv.slice(1));
  if (argv[0] === 'verify-refund') return verifyRefundCommand(argv.slice(1));
  if (argv[0] === 'verify-delivery-methods') return verifyDeliveryMethodsCommand(argv.slice(1));
  if (argv[0] === '--audit-sep24-security') {
    return auditSep24SecurityCommand(argv.slice(1));
  }
  if (argv[0] === 'init-ci') return initCiCommand(argv.slice(1));
  if (argv[0] === 'ci-report') return ciReportCommand(argv.slice(1));
  if (argv[0] === 'ci-scorecard') return ciScorecardCommand(argv.slice(1));
  if (argv[0] === 'generate-terraform') return generateTerraformCommand(argv.slice(1));
  if (argv[0] === 'generate-collection') return generateCollectionCommand(argv.slice(1));
  if (argv[0] === 'generate-graphql') return generateGraphqlCommand(argv.slice(1));
  if (argv[0] === 'generate-proto') return generateProtoCommand(argv.slice(1));
  if (argv[0] === 'generate-sdk') return generateSdkCommand(argv.slice(1));
  if (argv[0] === 'generate-asyncapi') return generateAsyncapiCommand(argv.slice(1));
  if (argv[0] === 'verify-deeplinks') return verifyDeepLinksCommand(argv.slice(1));
  if (argv.includes('--serve-rpc')) return serveRpcCommand(argv);
  if (argv[0] === 'audit-validator-rotation') return auditValidatorRotationCommand(argv.slice(1));
  if (argv[0] === 'verify-rate-headers') return verifyRateHeadersCommand(argv.slice(1));
  if (argv[0] === 'audit-flood-policy') return auditFloodPolicyCommand(argv.slice(1));
  if (argv[0] === 'audit-tls') return auditTlsCommand(argv.slice(1));
  if (argv[0] === 'detect-drift') return detectDriftCommand(argv.slice(1));
  if (argv[0] === 'soroban-ttl') return sorobanTtlCommand(argv.slice(1));
  if (argv[0] === 'verify-provenance') return verifyProvenance(argv.slice(1));
  if (argv[0] === 'audit-dockerfile') return auditContainer(argv.slice(1));
  if (argv[0] === 'format') return formatCommand(argv.slice(1));
  if (argv[0] === 'diff') return diffCommand(argv.slice(1));
  if (argv[0] === 'init') return initCommand(argv.slice(1));
  if (argv[0] === 'generate-dashboards') return generateDashboardsCommand(argv.slice(1));
  if (argv[0] === 'export-schema') return exportSchemaCommand(argv.slice(1));
  let cli: Cli;
  try {
    const parsed = parseArgs(argv, parseAccessibleFlag().enabled);
    if (parsed === 'handled') return 0;
    cli = parsed;
  } catch (error) {
    process.stderr.write(`${message(error)}\n\nRun with --help for usage.\n`);
    return 2;
  }

  if (cli.fix && cli.fixInteractive) {
    process.stderr.write(
      'Use either --fix or --fix-interactive, not both.\n\nRun with --help for usage.\n',
    );
    return 2;
  }

  if (cli.workspaces && cli.fixInteractive) {
    process.stderr.write(
      '--fix-interactive cannot be combined with --workspaces; use --fix for batch fixes.\n\nRun with --help for usage.\n',
    );
    return 2;
  }

  if (cli.runSandboxedPlugin !== undefined) {
    return runSandboxedPlugin(cli.runSandboxedPlugin, cli.sandboxFuel);
  }
  if (cli.auditOfflinePwa !== undefined) return auditOfflinePwa(cli.auditOfflinePwa);
  if (cli.auditEdgeCompatibility !== undefined) {
    return auditEdgeCompatibility(cli.auditEdgeCompatibility);
  }
  if (cli.verifyWasmStreaming !== undefined) {
    return verifyWasmStreaming(cli.verifyWasmStreaming);
  }

  if (cli.dryRun && !cli.sortKeys && !cli.pruneOrphaned) {
    process.stderr.write(
      '--dry-run has nothing to preview without --sort-keys or --prune-orphaned.\n\nRun with --help for usage.\n',
    );
    return 2;
  }

  const color = cli.color ?? shouldUseColor();

  if (cli.explain !== undefined) {
    if (cli.format !== 'text' && cli.format !== 'json' && cli.format !== 'markdown') {
      process.stderr.write(
        `--explain supports --format text, json, or markdown, not "${cli.format}".\n`,
      );
      return 2;
    }
    try {
      process.stdout.write(new RuleExplainer().explain(cli.explain, { format: cli.format, color }));
    } catch (error) {
      process.stderr.write(`${message(error)}\n`);
      return 2;
    }
    return 0;
  }

  if (cli.listRules) {
    const explainer = new RuleExplainer();
    const options = {
      ...(cli.category !== undefined ? { category: cli.category } : {}),
      ...(cli.fixableOnly ? { fixableOnly: true } : {}),
    };
    if (cli.format === 'json') {
      process.stdout.write(`${JSON.stringify(explainer.listDocs(options), null, 2)}\n`);
    } else if (cli.format === 'markdown') {
      const lines = explainer
        .listDocs(options)
        .map((doc) => `- \`${doc.id}\` (${doc.severity}) — ${doc.summary}`);
      process.stdout.write(`${lines.join('\n')}\n`);
    } else if (cli.format === 'text') {
      process.stdout.write(explainer.list({ ...options, color }));
    } else {
      process.stderr.write(
        `--list-rules supports --format text, json, or markdown, not "${cli.format}".\n`,
      );
      return 2;
    }
    return 0;
  }

  if (cli.fixInteractive) {
    try {
      assertInteractiveTTY(process.stdin, process.stdout);
    } catch {
      process.stderr.write(`${INTERACTIVE_TTY_GUIDANCE}\n`);
      return 2;
    }
  }

  if (cli.sortKeys) return sortKeysCommand(cli, color);
  if (cli.detectOrphans || cli.pruneOrphaned) return orphanCommand(cli, color);

  // Plugins load once, here, before the first file: `lint()` stays synchronous and
  // keeps the filesystem out of the core, and a broken plugin is a usage error
  // rather than a finding repeated against every input. `runLint` closes over
  // these, so `--watch` and `--domain` get the same rules as a plain file run.
  let pluginRules: SemanticRule[] = [];
  if (cli.rulesDir.length > 0 || cli.plugins.length > 0) {
    try {
      pluginRules = await loadPluginRules({
        dirs: cli.rulesDir,
        modules: cli.plugins,
        reservedIds: allRules.map((rule) => rule.id),
        sandbox: cli.sandboxPlugins,
      });
    } catch (error) {
      process.stderr.write(`${message(error)}\n`);
      return 2;
    }
    // `parseArgs` could not know these ids yet; now that it does, a typo in
    // `--off/--error/--warn` fails the same way it does without plugins.
    const loadedIds = pluginRules.map((rule) => rule.id);
    for (const id of Object.keys(cli.rules)) assertKnownRule(id, undefined, loadedIds);
    if (!cli.quiet && loadedIds.length > 0) {
      process.stderr.write(`Loaded ${loadedIds.length} plugin rule(s): ${loadedIds.join(', ')}\n`);
    }
  }
  const pluginRuleIds = pluginRules.map((rule) => rule.id);
  // Absent rather than empty: an option that is not set is the same run as
  // before plugins existed, and `lint()` only ever touches the engine when it is.
  const pluginOptions: Pick<LintOptions, 'semanticRules'> =
    pluginRules.length > 0 ? { semanticRules: pluginRules } : {};

  const runLint = async (cli: Cli, color: boolean): Promise<number> => {
    if (cli.lsp) {
      // The framed stdio server: diagnostics, quick fixes, and hover. It used to
      // be `lspMain()`, which registered a stdin listener and then let `main()`
      // fall through to `process.exit` — so `--lsp` printed nothing and exited
      // before a client could send a single message.
      await runLspServer();
      return 0;
    }

    const results: { name: string; result: LintResult; source?: string }[] = [];
    // Project defaults from .stellartomlrc.json, overridden by any CLI flag.
    let strict = cli.strict;
    let maxWarnings = cli.maxWarnings;
    let workspaceDiscovery: WorkspaceDiscoveryResult | undefined;

    let harRecorder: HarReplayEngine | undefined;
    try {
      // Fixture / HAR replay mode replaces the transport for every network-bound
      // check, so a hermetic run can never reach the internet by accident.
      const assetCache = process.env[ASSET_CACHE_ENV];
      let fetchImpl: typeof fetch;
      if (cli.replayHar !== undefined) {
        const engine = await HarReplayEngine.fromFile(cli.replayHar);
        fetchImpl = engine.createReplayFetch();
      } else if (cli.mockFixtures !== undefined) {
        fetchImpl = createFixtureFetch(cli.mockFixtures);
      } else if (assetCache) {
        fetchImpl = createAssetCacheFetch(fetch, resolve(assetCache));
      } else {
        fetchImpl = fetch;
      }
      if (cli.recordHar !== undefined) {
        harRecorder = new HarReplayEngine();
        fetchImpl = harRecorder.createRecordingFetch(fetchImpl);
      }

      if (cli.auditIac !== undefined) {
        const { issues } = new IacDeploymentValidator().audit(cli.auditIac);
        const severity = cli.rules[IAC_DEPLOYMENT_RULE];
        results.push({
          name: cli.auditIac,
          result: finalize(
            severity === 'off'
              ? []
              : issues.map((issue) => ({
                  rule: IAC_DEPLOYMENT_RULE,
                  category: 'gitops',
                  severity: severity ?? issue.severity,
                  message: issue.message,
                  path: issue.file,
                })),
            { strict },
            undefined,
          ),
        });
      } else if (cli.auditK8sManifests !== undefined) {
        const files = await manifestFiles(cli.auditK8sManifests);
        if (files.length === 0) {
          throw new Error(`No Kubernetes YAML manifests found at ${cli.auditK8sManifests}.`);
        }

        const auditor = new K8sIngressCertManagerAuditor();
        for (const file of files) {
          const source = await readFile(file, 'utf8');
          results.push({
            name: file,
            result: auditor.audit(source, { strict: cli.strict, rules: cli.rules }),
          });
        }
      } else if (cli.workspaces) {
        const startDir =
          cli.paths[0] !== undefined && cli.paths[0] !== '-'
            ? resolve(cli.paths[0])
            : process.cwd();
        const discovery = new MonorepoWorkspaceDiscovery({
          root: startDir,
          ...(cli.workspace === undefined ? {} : { filter: cli.workspace }),
        });
        workspaceDiscovery = await discovery.discover();
        if (workspaceDiscovery.manifestType === 'none') {
          throw new Error(
            `No workspace manifest found in ${workspaceDiscovery.root} or its parents. Expected pnpm-workspace.yaml, package.json workspaces, or Cargo.toml [workspace].`,
          );
        }
        if (cli.workspace !== undefined && workspaceDiscovery.packages.length === 0) {
          throw new Error(`No workspace matched "${cli.workspace}" in ${workspaceDiscovery.root}.`);
        }

        const work: { file: string; config: ReturnType<typeof parseConfig> }[] = [];
        const coveredFiles = new Set<string>();
        for (const pkg of workspaceDiscovery.packages) {
          const config = parseConfig(
            join(pkg.path, '.stellartomlrc.json'),
            JSON.stringify(pkg.config ?? {}),
            pluginRuleIds,
          );
          strict = strict || config.strict;
          maxWarnings ??= config.maxWarnings;
          for (const file of pkg.tomlFiles) {
            coveredFiles.add(resolve(file));
            work.push({ file, config });
          }
        }

        const rootFiles = workspaceDiscovery.allTomlFiles.filter(
          (file) => !coveredFiles.has(resolve(file)),
        );
        if (rootFiles.length > 0) {
          const config = await loadConfig(workspaceDiscovery.root, pluginRuleIds);
          strict = strict || config.strict;
          maxWarnings ??= config.maxWarnings;
          for (const file of rootFiles) work.push({ file, config });
        }

        const workspaceResults = await Promise.all(
          work.map(async ({ file, config }) => {
            const fileStrict = cli.strict || config.strict;
            const rules = { ...config.rules, ...cli.rules };
            const lintOptions = {
              strict: fileStrict,
              rules,
              checkNetwork: cli.checkNetwork,
              ...(cli.domain === undefined ? {} : { domain: cli.domain }),
              ...pluginOptions,
            };
            let source = await readFile(file, 'utf8');
            let fileResult = lint(source, lintOptions);
            if (cli.fix) {
              const fixed = applyFixes(source, fileResult.diagnostics);
              if (fixed !== source) {
                await writeFile(file, fixed, 'utf8');
                source = fixed;
                fileResult = lint(source, lintOptions);
              }
            }
            return { name: file, result: fileResult, source };
          }),
        );
        results.push(...workspaceResults);
      } else if (cli.domain && cli.paths.length === 0) {
        const config = await loadConfig(process.cwd(), pluginRuleIds);
        strict = strict || config.strict;
        maxWarnings ??= config.maxWarnings;
        const rules = { ...config.rules, ...cli.rules };
        let domainResult = await lintDomain(
          cli.domain,
          {
            strict,
            rules,
            checkNetwork: cli.checkNetwork,
            followLinks: true,
            ...pluginOptions,
          },
          fetchImpl,
        );
        if (cli.auditSecrets) {
          const host = cli.domain.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
          let secretSource: string | undefined;
          try {
            const response = await fetchImpl(`https://${host}/.well-known/stellar.toml`, {
              redirect: 'follow',
            });
            if (response.ok) secretSource = await response.text();
          } catch {
            // The parsed document is still scanned when the refetch fails.
          }
          const halted = await auditSecretsOrHalt(domainResult.parsed, secretSource, rules);
          if (halted !== undefined) return halted;
        }
        if (cli.auditVaultSecrets) {
          const host = cli.domain.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
          const response = await fetchImpl(`https://${host}/.well-known/stellar.toml`, {
            redirect: 'follow',
          });
          if (!response.ok) {
            process.stderr.write(
              `Could not fetch https://${host}/.well-known/stellar.toml: HTTP ${response.status}\n`,
            );
            return 2;
          }
          const halted = await auditVaultSecretsOrHalt('stellar.toml', await response.text());
          if (halted !== undefined) return halted;
        }
        if (domainResult.parsed && cli.checkNetwork) {
          const networkDiagnostics: Diagnostic[] = [
            ...(await checkHistoryPublish(domainResult.parsed, fetchImpl, { rules })),
            ...(await auditTomlAuthTree(domainResult.parsed, fetchImpl, {
              rules,
              ...(cli.sorobanRpc !== undefined ? { rpcUrl: cli.sorobanRpc } : {}),
            })),
            ...(cli.verifyDnssec
              ? await checkDnsIntegrity(domainResult.parsed, fetchImpl, {
                  rules,
                  domain: cli.domain,
                })
              : []),
            ...(cli.crawlPeers && cli.mockFixtures === undefined
              ? await checkOverlayPeers(domainResult.parsed, { rules })
              : []),
          ];
          if (networkDiagnostics.length > 0) {
            domainResult = finalize(
              [...domainResult.diagnostics, ...networkDiagnostics],
              { strict },
              domainResult.parsed,
            );
          }
        }
        if (domainResult.parsed && cli.auditEvents) {
          const eventDiagnostics = await auditTomlEvents(domainResult.parsed, fetchImpl, {
            rules,
            ...(cli.sorobanRpc !== undefined ? { rpcUrl: cli.sorobanRpc } : {}),
          });
          if (eventDiagnostics.length > 0) {
            domainResult = finalize(
              [...domainResult.diagnostics, ...eventDiagnostics],
              { strict },
              domainResult.parsed,
            );
          }
        }
        if (domainResult.parsed) {
          const extra = await runExtraAudits(
            cli,
            domainResult.parsed,
            fetchImpl,
            rules,
            cli.domain,
          );
          if (extra.length > 0) {
            domainResult = finalize(
              [...domainResult.diagnostics, ...extra],
              { strict },
              domainResult.parsed,
            );
          }
        }
        results.push({ name: cli.domain, result: domainResult });
      } else {
        const paths = await expandInputs(cli.paths.length > 0 ? cli.paths : [DEFAULT_PATH]);
        const cacheRequested = cli.cache === true || cli.cacheLocation !== undefined;
        const cacheBypassed = isCacheBypassed({
          ...(cli.domain === undefined ? {} : { domain: cli.domain }),
          ...(cli.noCache === undefined ? {} : { noCache: cli.noCache }),
          ...(cli.cache === undefined ? {} : { cache: cli.cache }),
          checkNetwork: cli.checkNetwork,
        });
        const lintCache =
          cacheRequested && !cacheBypassed
            ? new IncrementalLintCache({
                location: cli.cacheLocation ?? DEFAULT_CACHE_LOCATION,
                strategy: cli.cacheStrategy ?? DEFAULT_CACHE_STRATEGY,
                version: VERSION,
              })
            : null;
        if (lintCache) await lintCache.load();

        for (const path of paths) {
          const config = await loadConfig(
            path === '-' ? process.cwd() : dirname(resolve(path)),
            pluginRuleIds,
          );
          const fileStrict = cli.strict || config.strict;
          strict = strict || config.strict;
          maxWarnings ??= config.maxWarnings;
          const rules = { ...config.rules, ...cli.rules };

          let source = path === '-' ? await readStdin() : await readFile(path, 'utf8');
          const lintOptions = {
            strict: fileStrict,
            rules,
            checkNetwork: cli.checkNetwork,
            ...(cli.domain ? { domain: cli.domain } : {}),
            ...pluginOptions,
          };
          let cacheHashes: { contentHash: string; configHash: string } | undefined;
          let cachedResult: LintResult | undefined;
          if (lintCache && path !== '-') {
            const contentHash =
              lintCache.getStrategy() === 'metadata'
                ? computeMetadataHash(await stat(path))
                : computeContentHash(source);
            const configHash = computeConfigHash({
              rules,
              strict: fileStrict,
              maxWarnings: config.maxWarnings ?? cli.maxWarnings,
              preset: cli.preset,
              pluginRuleIds,
              rulesDirs: cli.rulesDir,
              plugins: cli.plugins,
            });
            cacheHashes = { contentHash, configHash };
            cachedResult = lintCache.get(path, contentHash, configHash);
          }
          let fileResult: LintResult;
          if (cachedResult !== undefined) {
            fileResult = cachedResult;
          } else {
            fileResult = lint(source, lintOptions);
            if (lintCache && cacheHashes) {
              lintCache.set(path, cacheHashes.contentHash, cacheHashes.configHash, fileResult);
            }
          }

          if ((cli.fix || cli.fixInteractive) && path === '-') {
            throw new Error(
              '--fix and --fix-interactive need a file path; there is nowhere to write stdin fixes.',
            );
          }
          if (cli.fixInteractive) {
            const reviewer = new InteractiveFixReviewer({
              input: process.stdin,
              output: process.stdout,
              color,
              path,
            });
            const review = await reviewer.review(source, fileResult.diagnostics);
            if (review.aborted) {
              process.stdout.write('Aborted; no files were changed.\n');
              return 0;
            }
            if (review.changed) {
              await writeFile(path, review.content, 'utf8');
              source = review.content;
              fileResult = lint(source, lintOptions);
              process.stdout.write(`Applied ${review.approvedHunks.length} hunk(s) to ${path}.\n`);
            } else if (fileResult.diagnostics.some((diagnostic) => diagnostic.fix !== undefined)) {
              process.stdout.write(`No hunks applied; ${path} is unchanged.\n`);
            }
          } else if (cli.fix) {
            const fixed = applyFixes(source, fileResult.diagnostics);
            if (fixed !== source) {
              await writeFile(path, fixed, 'utf8');
              source = fixed;
              fileResult = lint(source, lintOptions);
            }
          }

          if (cli.auditSecrets) {
            const halted = await auditSecretsOrHalt(fileResult.parsed, source, rules);
            if (halted !== undefined) return halted;
          }

          if (cli.auditVaultSecrets) {
            const halted = await auditVaultSecretsOrHalt(path === '-' ? 'stdin' : path, source);
            if (halted !== undefined) return halted;
          }

          if (fileResult.parsed) {
            const extra = await runExtraAudits(
              cli,
              fileResult.parsed,
              fetchImpl,
              rules,
              cli.domain,
            );
            if (extra.length > 0) {
              fileResult = finalize(
                [...fileResult.diagnostics, ...extra],
                { strict: fileStrict },
                fileResult.parsed,
              );
            }
          }

          if (
            fileResult.parsed &&
            (cli.checkNetwork ||
              cli.checkContracts ||
              cli.auditReentrancy ||
              cli.auditEvents ||
              cli.followLinks ||
              cli.domain !== undefined)
          ) {
            const networkDiagnostics: Diagnostic[] = [];

            // SEP-6 is reachable under either flag: `--domain` already means the
            // file was fetched from a live host, and `--check-network` is the
            // explicit opt-in for a local file.
            if (cli.checkNetwork || cli.domain !== undefined) {
              networkDiagnostics.push(
                ...(await checkSep6(fileResult.parsed, fetchImpl, { rules })),
              );
            }

            if (cli.verifySep10 && cli.checkNetwork) {
              const webAuthEndpoint = (fileResult.parsed as Record<string, unknown>)
                .WEB_AUTH_ENDPOINT;
              if (typeof webAuthEndpoint === 'string') {
                const signingKey =
                  typeof (fileResult.parsed as Record<string, unknown>).SIGNING_KEY === 'string'
                    ? ((fileResult.parsed as Record<string, unknown>).SIGNING_KEY as string)
                    : '';
                networkDiagnostics.push(
                  ...(await checkSep10Replay(signingKey, new URL(webAuthEndpoint).origin, {
                    rules,
                    fetchImpl,
                  })),
                  ...(await checkSep10ClientDomain(signingKey, webAuthEndpoint, {
                    rules,
                    fetchImpl,
                  })),
                );
              }
            }

            if (cli.auditQuotes && cli.checkNetwork) {
              networkDiagnostics.push(
                ...(await auditQuoteBinding(fileResult.parsed, fetchImpl, { rules })),
              );
            }
            if (cli.checkNetwork) {
              networkDiagnostics.push(
                ...(await checkHorizon(fileResult.parsed, fetchImpl, { rules })),
                ...(await checkNetworkAccounts(fileResult.parsed, fetchImpl)),
                ...(await checkDisplayDecimals(fileResult.parsed, fetchImpl, { rules })),
                ...(await checkSep38(fileResult.parsed, fetchImpl, { rules })),
                ...(await checkRegulatedIssuerFlags(fileResult.parsed, fetchImpl, {
                  rules,
                })),
                ...(await checkCorsPreflight(fileResult.parsed, fetchImpl, { rules })),
                ...(await checkHistoryPublish(fileResult.parsed, fetchImpl, { rules })),
                ...(cli.verifyDnssec
                  ? await checkDnsIntegrity(fileResult.parsed, fetchImpl, {
                      rules,
                      ...(cli.domain === undefined ? {} : { domain: cli.domain }),
                    })
                  : []),
                ...(cli.crawlPeers && cli.mockFixtures === undefined
                  ? await checkOverlayPeers(fileResult.parsed, { rules })
                  : []),
              );
            }

            // Run SEP-23 strkey inspection if requested
            if (cli.inspectStrkey && fileResult.parsed) {
              const inspectStrkey = (addr: string) => {
                const result = classifyStrkey(addr);
                if (result.valid) {
                  process.stdout.write(
                    `  ${addr}: version=${result.version}, type=${result.type}\n`,
                  );
                } else {
                  process.stdout.write(`  ${addr}: invalid - ${result.error}\n`);
                }
              };

              // Check ACCOUNTS
              if (fileResult.parsed.ACCOUNTS && Array.isArray(fileResult.parsed.ACCOUNTS)) {
                process.stdout.write('ACCOUNTS:\n');
                fileResult.parsed.ACCOUNTS.forEach((addr, i) => {
                  process.stdout.write(`  [${i}]: `);
                  inspectStrkey(addr);
                });
              }

              // Check CURRENCIES.issuer
              if (fileResult.parsed.CURRENCIES && Array.isArray(fileResult.parsed.CURRENCIES)) {
                process.stdout.write('CURRENCIES issuers:\n');
                fileResult.parsed.CURRENCIES.forEach((curr, i) => {
                  if (curr.issuer) {
                    process.stdout.write(`  [${i}].issuer: `);
                    inspectStrkey(curr.issuer);
                  }
                });
              }

              // Check CURRENCIES.contract
              if (fileResult.parsed.CURRENCIES && Array.isArray(fileResult.parsed.CURRENCIES)) {
                process.stdout.write('CURRENCIES contracts:\n');
                fileResult.parsed.CURRENCIES.forEach((curr, i) => {
                  if (curr.contract) {
                    process.stdout.write(`  [${i}].contract: `);
                    inspectStrkey(curr.contract);
                  }
                });
              }

              // Check SIGNING_KEY
              if (fileResult.parsed.SIGNING_KEY) {
                process.stdout.write('SIGNING_KEY: ');
                inspectStrkey(fileResult.parsed.SIGNING_KEY);
              }
            }

            // Run SEP-39 verification if requested
            if (cli.verifySep39 && fileResult.parsed) {
              const rule = createSep39Rule();
              // Check VALIDATORS for ed25519_signed_payload
              if (fileResult.parsed.VALIDATORS && Array.isArray(fileResult.parsed.VALIDATORS)) {
                fileResult.parsed.VALIDATORS.forEach(
                  (validator: Record<string, unknown>, i: number) => {
                    if (
                      validator.ed25519_signed_payload !== undefined &&
                      typeof validator.ed25519_signed_payload === 'string'
                    ) {
                      process.stdout.write(`VALIDATORS[${i}].ed25519_signed_payload: `);
                      rule.run({
                        doc: fileResult.parsed,
                        report: (d: Diagnostic) => {
                          d.path = d.path
                            ? `VALIDATORS[${i}].ed25519_signed_payload.${d.path.split('.').pop()}`
                            : `VALIDATORS[${i}].ed25519_signed_payload`;
                          process.stdout.write(`${d.rule}: ${d.message}\n`);
                        },
                        source: '',
                        options: {},
                      } as RuleContext & { report: (d: Diagnostic) => void });
                    }
                  },
                );
              }
            }

            // Run IVMS-101 verification if requested
            if (cli.verifyIvms101 && fileResult.parsed) {
              const ivms101Payload = fileResult.parsed.IVMS101;
              if (ivms101Payload !== undefined) {
                const { valid, diagnostics } = validateIvms101Payload(ivms101Payload);
                for (const d of diagnostics) {
                  const path = d.path ? `IVMS101.${d.path.split('.').pop()}` : 'IVMS101';
                  process.stdout.write(`${d.rule}: ${d.message} [${path}]\n`);
                }
                if (!valid) {
                  process.exitCode = 1;
                }
              }
            }

            // Run PRINCIPALS Keybase verification if requested
            if (cli.verifyPrincipals && fileResult.parsed) {
              const principals = fileResult.parsed.PRINCIPALS;
              if (Array.isArray(principals)) {
                principals.forEach((principal, i) => {
                  const rule = createPrincipalsKeybaseRule();
                  rule.run({
                    doc: fileResult.parsed,
                    report: (d: Diagnostic) => {
                      d.path = d.path
                        ? `PRINCIPALS[${i}].${d.path.split('.').pop()}`
                        : `PRINCIPALS[${i}]`;
                      process.stdout.write(`${d.rule}: ${d.message}\n`);
                    },
                    source: '',
                    options: {},
                  } as RuleContext & { report: (d: Diagnostic) => void });
                });
              }
            }

            if (cli.checkNetwork) {
              networkDiagnostics.push(
                ...(await checkCollateralGovernance(fileResult.parsed, {
                  rules,
                  fetchImpl,
                })),
                ...(await checkContracts(fileResult.parsed, fetchImpl, {
                  rules,
                  ...(cli.auditReentrancy ? { auditReentrancy: true } : {}),
                  ...(cli.sorobanRpc !== undefined ? { rpcUrl: cli.sorobanRpc } : {}),
                })),
                ...(await auditTomlAuthTree(fileResult.parsed, fetchImpl, {
                  rules,
                  ...(cli.sorobanRpc !== undefined ? { rpcUrl: cli.sorobanRpc } : {}),
                })),
              );
            }

            if (cli.followLinks) {
              networkDiagnostics.push(
                ...(await followTomlPointers(
                  fileResult.parsed,
                  { strict: fileStrict, rules, domain: cli.domain, ...pluginOptions },
                  fetchImpl,
                )),
              );
            }

            if (cli.checkContracts) {
              networkDiagnostics.push(
                ...(await checkContracts(fileResult.parsed, fetchImpl, {
                  rules,
                  ...(cli.auditReentrancy ? { auditReentrancy: true } : {}),
                  ...(cli.sorobanRpc !== undefined ? { rpcUrl: cli.sorobanRpc } : {}),
                })),
              );
            }

            if (cli.auditReentrancy && !cli.checkNetwork && !cli.checkContracts) {
              networkDiagnostics.push(
                ...(await checkContracts(fileResult.parsed, fetchImpl, {
                  rules,
                  auditReentrancy: true,
                  ...(cli.sorobanRpc !== undefined ? { rpcUrl: cli.sorobanRpc } : {}),
                })),
              );
            }

            if (cli.auditEvents) {
              networkDiagnostics.push(
                ...(await auditTomlEvents(fileResult.parsed, fetchImpl, {
                  rules,
                  ...(cli.sorobanRpc !== undefined ? { rpcUrl: cli.sorobanRpc } : {}),
                })),
              );
            }

            if (networkDiagnostics.length > 0) {
              fileResult = finalize(
                [...fileResult.diagnostics, ...networkDiagnostics],
                { strict: fileStrict },
                fileResult.parsed,
              );
            }
          }

          results.push({
            name: path === '-' ? 'stdin' : path,
            result: fileResult,
            source,
          });
        }
        if (lintCache) {
          await lintCache.save();
          if (cli.verbose) process.stderr.write(`${lintCache.reportStats()}\n`);
        }
      }
    } catch (error) {
      process.stderr.write(`${message(error)}\n`);
      return 2;
    } finally {
      if (harRecorder && cli.recordHar !== undefined) {
        await harRecorder.saveToFile(cli.recordHar);
      }
    }

    const firstResult = results[0]?.result;

    if (cli.badgeSvg && firstResult) {
      await writeFile(cli.badgeSvg, generateBadgeSvg(firstResult));
    }
    if (cli.badgeJson && firstResult) {
      await writeFile(
        cli.badgeJson,
        JSON.stringify(generateShieldsEndpoint(firstResult), null, 2) + '\n',
      );
    }
    if (cli.exportApConfig && firstResult?.parsed) {
      const config = generateAnchorPlatformConfig(firstResult.parsed);
      process.stdout.write(formatAnchorPlatformYaml(config));
    }
    if (cli.generateOpenapi && firstResult?.parsed) {
      const spec = generateOpenApiSpec(firstResult.parsed);
      const ext =
        cli.generateOpenapi.endsWith('.yaml') || cli.generateOpenapi.endsWith('.yml')
          ? 'yaml'
          : 'json';
      if (ext === 'yaml') {
        const yamlLines: string[] = [];
        yamlLines.push(`openapi: "${spec.openapi}"`);
        yamlLines.push(`info:`);
        yamlLines.push(`  title: "${spec.info.title}"`);
        yamlLines.push(`  version: "${spec.info.version}"`);
        yamlLines.push(`  description: "${spec.info.description}"`);
        await writeFile(cli.generateOpenapi, yamlLines.join('\n') + '\n');
      } else {
        await writeFile(cli.generateOpenapi, JSON.stringify(spec, null, 2) + '\n');
      }
    }

    if (cli.graph && firstResult?.parsed) {
      const diagram = generateDiagram(firstResult.parsed, {
        format: cli.graph,
        includeContracts: cli.graphIncludeContracts,
        includeValidators: cli.graphIncludeValidators,
        colorByProtocol: cli.graphColorByProtocol,
      });
      process.stdout.write(diagram + '\n');
    }

    // Evaluate enterprise policy
    if (cli.policy && firstResult?.parsed) {
      const policy = await loadPolicy(cli.policy);
      const validation = validatePolicy(policy);
      if (!validation.valid) {
        process.stderr.write(`Policy validation failed:\n${validation.errors.join('\n')}\n`);
        return 2;
      }
      const sourcePath = cli.paths[0] ?? DEFAULT_PATH;
      const source = sourcePath === '-' ? await readStdin() : await readFile(sourcePath, 'utf8');
      const policyDiagnostics = evaluatePolicy(policy, firstResult.parsed, source);

      // Convert policy diagnostics to standard diagnostics
      const convertedDiagnostics: Diagnostic[] = policyDiagnostics.map((pd) => ({
        rule: `policy/${pd.rule}`,
        severity: pd.severity,
        category: 'policy',
        message: pd.message,
        path: pd.path,
        position: pd.position,
        suggestion: pd.suggestion,
        helpUri: undefined,
      }));

      if (convertedDiagnostics.length > 0 && results[0]) {
        const finalized = finalize(
          [...firstResult.diagnostics, ...convertedDiagnostics],
          { strict: cli.strict },
          firstResult.parsed,
        );
        results[0] = { name: results[0].name, result: finalized };
      }
    }

    if (cli.interactive && cli.format !== 'text') {
      process.stderr.write(
        `--interactive draws its own view of the findings; drop --format ${cli.format}.\n\nRun with --help for usage.\n`,
      );
      return 2;
    }

    // A dashboard written into a pipe or a file would corrupt the output it is
    // meant to replace, so anything that is not a terminal keeps the text report.
    const dashboard = cli.interactive === true && supportsDashboard(process.stdout);

    if (!cli.exportApConfig && dashboard) {
      await runDashboard(
        results,
        { stdin: process.stdin, stdout: process.stdout },
        { color, ...(cli.quiet ? { filter: 'error' as const } : {}) },
      );
    } else if (!cli.exportApConfig) {
      const quietened = (result: LintResult): LintResult =>
        cli.quiet
          ? { ...result, diagnostics: result.diagnostics.filter((d) => d.severity === 'error') }
          : result;
      if (cli.format === 'csv') {
        // One header and every file's rows, so the output is a single table.
        process.stdout.write(
          renderCsv(
            results.map(({ name, result }) => ({ name, result: quietened(result) })),
            cli,
          ),
        );
      } else {
        for (const { name, result, source } of results) {
          process.stdout.write(render(quietened(result), name, cli, color, source));
        }
      }

      // One line closing a multi-file run, so a CI log answers "did the whole
      // set pass?" without anyone counting per-file blocks. Only the text
      // reporter gets it: appending prose to JSON, SARIF, or XML would break the
      // parsers those formats exist for.
      if (results.length > 1 && cli.format === 'text' && workspaceDiscovery === undefined) {
        if (cli.accessible) {
          process.stdout.write(formatAccessibleSummary(results));
        } else {
          process.stdout.write(formatSummary(results, { color }));
        }
      }

      if (workspaceDiscovery !== undefined && cli.format === 'text') {
        process.stdout.write(`${formatWorkspaceSummaryTable(workspaceDiscovery)}\n`);
      }
    }

    if (cli.webhookSlack !== undefined || cli.webhookDiscord !== undefined) {
      const deliveries = await deliverWebhooks(results, {
        ...(cli.webhookSlack !== undefined ? { slack: cli.webhookSlack } : {}),
        ...(cli.webhookDiscord !== undefined ? { discord: cli.webhookDiscord } : {}),
      });

      for (const delivery of deliveries) {
        if (delivery.ok) continue;
        // The exit code stays tied to the diagnostics: a broken alert endpoint
        // must not turn a clean file into a failing build.
        process.stderr.write(
          `Warning: ${delivery.channel} webhook failed after ${delivery.attempts} attempt(s)${
            delivery.error === undefined ? '' : `: ${delivery.error}`
          }\n`,
        );
      }
    }

    let healthCheckFailed = false;
    if (cli.healthCheck) {
      for (const { result } of results) {
        const hcResults = await runHealthCheck(result);
        if (hcResults.length > 0) {
          process.stdout.write(formatHealthCheckTable(hcResults, color));
          if (hcResults.some((r) => r.error || (r.statusCode && r.statusCode >= 400))) {
            healthCheckFailed = true;
          }
        }
      }
    }

    // A snapshot run replaces the pass/fail rule: findings already in the
    // committed baseline are accepted, and only new ones fail the build.
    if (cli.snapshot !== undefined || cli.updateSnapshots) {
      const outcome = await new DiagnosticSnapshotManager().verify(
        cli.snapshot ?? DEFAULT_SNAPSHOT_FILE,
        results.map(({ name, result }) => ({ file: name, diagnostics: result.diagnostics })),
        { update: cli.updateSnapshots === true },
      );
      process.stderr.write(outcome.report);
      if (outcome.exitCode === 2) return 2;
      return outcome.exitCode === 0 && !healthCheckFailed ? 0 : 1;
    }

    const lintPassed = verdict(results, { strict, maxWarnings });
    return lintPassed && !healthCheckFailed ? 0 : 1;
  };

  const paths = cli.paths.length > 0 ? cli.paths : [DEFAULT_PATH];
  if (cli.watch) {
    return watchFiles(cli.domain ? [] : paths, cli, color, runLint);
  }
  return runLint(cli, color);
}

/**
 * Resolves the positional arguments to a concrete list of paths.
 *
 * Anything holding glob magic is expanded here rather than by the shell, so
 * the same quoted argument works under sh, PowerShell, and CMD — the first two
 * agree on nothing else about quoting. A pattern that matches nothing is a
 * usage mistake rather than a lint result, so it throws and `main` reports it
 * with the exit code 2 every other bad-usage path already uses.
 */
async function expandInputs(inputs: string[]): Promise<string[]> {
  const paths: string[] = [];

  for (const input of inputs) {
    if (input === '-' || !hasMagic(input)) {
      paths.push(input);
      continue;
    }

    const matches = await expandGlob(input);
    if (matches.length === 0) {
      throw new Error(
        `No files matched "${input}". Patterns are expanded by the linter, not the shell — check the path, and quote the pattern so it arrives intact.`,
      );
    }
    paths.push(...matches);
  }

  return [...new Set(paths)];
}

/**
 * `test-kms-signer`: signs an envelope through a cloud HSM and verifies the
 * result as a Stellar signature plus a Horizon quorum member.
 *
 * Exit codes follow the linter's convention: 0 verified, 1 a failed check or
 * KMS denial, 2 bad usage.
 */
async function runKmsSignerCommand(argv: string[]): Promise<number> {
  let keyId: string | undefined;
  let envelope: string | undefined;
  let networkPassphrase: string | undefined;
  let horizonUrl: string | undefined;
  let accountId: string | undefined;
  let signerKey: string | undefined;
  let threshold: KmsThresholdLevel | undefined;
  let skipQuorumCheck = false;
  let verifySignature = true;
  let json = false;
  let mockFixtures: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    switch (arg) {
      case '-h':
      case '--help':
        process.stdout.write(USAGE);
        return 0;
      case '--key-id':
      case '--key':
        keyId = requireValue(argv, ++i, arg);
        break;
      case '--envelope':
        envelope = requireValue(argv, ++i, arg);
        break;
      case '--network':
      case '--network-passphrase':
        networkPassphrase = requireValue(argv, ++i, arg);
        break;
      case '--horizon':
        horizonUrl = requireValue(argv, ++i, arg);
        break;
      case '--account':
        accountId = requireValue(argv, ++i, arg);
        break;
      case '--signer-key':
        signerKey = requireValue(argv, ++i, arg);
        break;
      case '--threshold': {
        const value = requireValue(argv, ++i, arg);
        if (value !== 'low' && value !== 'medium' && value !== 'high') {
          throw new KmsError('invalid-arguments', '--threshold expects low, medium, or high');
        }
        threshold = value;
        break;
      }
      case '--no-quorum':
        skipQuorumCheck = true;
        break;
      case '--no-verify':
        verifySignature = false;
        break;
      case '--mock-fixtures':
        mockFixtures = requireValue(argv, ++i, arg);
        break;
      case '--json':
        json = true;
        break;
      default:
        throw new KmsError('invalid-arguments', `Unknown option "${arg}" for test-kms-signer`);
    }
  }

  if (keyId === undefined || envelope === undefined) {
    throw new KmsError(
      'invalid-arguments',
      'test-kms-signer requires --key-id <arn> and --envelope <xdr>',
    );
  }

  const fetchImpl = mockFixtures !== undefined ? createFixtureFetch(mockFixtures) : fetch;

  let report;
  try {
    report = await runCloudKmsSignerCheck({
      keyId,
      envelope,
      ...(networkPassphrase !== undefined ? { networkPassphrase } : {}),
      ...(horizonUrl !== undefined ? { horizonUrl } : {}),
      ...(accountId !== undefined ? { accountId } : {}),
      ...(signerKey !== undefined ? { signerKey } : {}),
      ...(threshold !== undefined ? { threshold } : {}),
      skipQuorumCheck,
      verifySignature,
      fetchImpl,
    });
  } catch (error) {
    if (error instanceof KmsError && isKmsUsageError(error.code)) throw error;
    const detail = error instanceof KmsError ? `${error.code}: ${error.message}` : message(error);
    process.stderr.write(`Cloud KMS signer check failed: ${detail}\n`);
    return 1;
  }

  process.stdout.write(
    json ? `${JSON.stringify(report, null, 2)}\n` : formatKmsSignerReport(report),
  );
  return report.ok ? 0 : 1;
}

/** Problems that mean the invocation was wrong, not that the key refused. */
function isKmsUsageError(code: string): boolean {
  return (
    code === 'invalid-arguments' ||
    code === 'invalid-envelope' ||
    code === 'unsupported-key-id' ||
    code === 'invalid-public-key'
  );
}

function render(
  result: LintResult,
  name: string,
  cli: Cli,
  color: boolean,
  source?: string,
): string {
  switch (cli.format) {
    case 'json':
      return formatJson(result, name);
    case 'ndjson':
      return formatNdjson(result, name);
    case 'sarif':
      return formatSarif(result, name, VERSION, source);
    case 'github':
      return formatGithub(result, name);
    case 'junit':
      return formatJunit(result, name);
    case 'html':
      return formatHtml(result, name);
    case 'checkstyle':
      return formatCheckstyle(result, name, VERSION);
    case 'markdown':
      return formatMarkdown(result, name);
    case 'unix':
      return formatUnixErrorformat(result, name);
    case 'table-json':
      return formatTableJson(result, name);
    case 'syslog':
      return formatSyslog(result, name, { domain: cli.domain });
    case 'journald':
      return formatJournald(result, name, { domain: cli.domain });
    case 'columnar': {
      const exporter = new ColumnarAnalyticsExporter();
      let parsedDoc: Record<string, unknown> | undefined;
      if (source) {
        try {
          parsedDoc = parseToml(source) as Record<string, unknown>;
        } catch {
          parsedDoc = undefined;
        }
      }
      const arrow = exporter.exportArrowJson([
        {
          runId: `${Date.now()}`,
          domain: cli.domain ?? name,
          file: name,
          result,
          parsed: parsedDoc,
        },
      ]);
      return `${JSON.stringify(arrow, null, 2)}\n`;
    }
    case 'csv':
      return renderCsv([{ name, result }], cli);
    case 'template': {
      const template = cli.template as ReportTemplate;
      return renderReportTemplate(template.source, result, name, {
        version: VERSION,
        ...(cli.domain !== undefined ? { domain: cli.domain } : {}),
        ...(template.escape !== undefined ? { escape: template.escape } : {}),
      });
    }
    case 'compliance-matrix': {
      const mapper = new ComplianceControlMapper({ rules: allRules });
      const packet = mapper.build(
        { file: name, diagnostics: result.diagnostics },
        {
          frameworks: cli.framework ?? FRAMEWORKS,
          artifact: { name, sha256: sha256Hex(source ?? formatJson(result, name)) },
          generatedAt: new Date().toISOString(),
        },
      );
      return renderCompliancePacket(packet);
    }
    case 'text':
      if (cli.accessible) {
        return cli.accessibleBrief
          ? formatAccessibleBrief(result, name)
          : formatAccessible(result, name);
      }
      return formatText(result, {
        filename: name,
        color,
        showHelp: cli.showHelp,
        showSuggestions: !cli.noSuggestions,
        errorsOnly: cli.quiet,
      });
  }
}

/** Combines per-file verdicts, including the `--max-warnings` threshold. */
function verdict(
  results: { result: LintResult }[],
  options: { strict: boolean; maxWarnings?: number },
): boolean {
  const totals = results.reduce(
    (acc, { result }) => {
      acc.error += result.counts.error;
      acc.warning += result.counts.warning;
      return acc;
    },
    { error: 0, warning: 0 },
  );

  if (totals.error > 0) return false;
  if (options.strict && totals.warning > 0) return false;
  if (options.maxWarnings !== undefined && totals.warning > options.maxWarnings) return false;
  return true;
}

/**
 * True when the command line asks for rules the built-in catalog cannot know
 * about, which is what defers the `--off/--error/--warn` id check until after
 * the plugins load.
 */
function usesPluginSources(argv: string[]): boolean {
  return argv.includes('--rules-dir') || argv.includes('--plugin');
}

function parseArgs(argv: string[], accessible: boolean): Cli | 'handled' {
  const cli: Cli = {
    paths: [],
    format: 'text',
    strict: false,
    quiet: false,
    showHelp: false,
    accessible,
    rules: {},
    rulesDir: [],
    plugins: [],
    sandboxPlugins: false,
    checkNetwork: false,
    followLinks: false,
    verifySep10: false,
    auditQuotes: false,
    auditUnicodeSecurity: false,
    auditConsumerProtection: false,
    auditKycFsm: false,
    auditFederationSecurity: false,
    auditSep30Recovery: false,
    auditCors: false,
    auditAssetSecurity: false,
    auditClickjacking: false,
    verifyPromotions: false,
    auditSep38Volatility: false,
    auditSep38Spreads: false,
    auditSep6Polling: false,
    auditSep10Jwt: false,
    testSep12Upload: false,
    sep10Tokens: [],
    verifyFederationSrv: false,
    auditEsgDisclosures: false,
    verifyPorFeed: false,
    verifySolanaBridge: false,
    auditErc4626Vaults: false,
    verifyAttestations: false,
    auditHsts: false,
    auditEmergencyPause: false,
    auditBridgeQuorum: false,
    auditOpenTelemetry: false,
    crawlPeers: false,
    monitorHeartbeat: false,
    verifyTier1Alignment: false,
    verifyDnssec: false,
    auditDnsTakeover: false,
    auditSecrets: false,
    auditSsrf: false,
    auditVaultSecrets: false,
    checkContracts: false,
    auditEvents: false,
    auditReentrancy: false,
    graphIncludeContracts: false,
    graphIncludeValidators: false,
    graphColorByProtocol: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;

    switch (arg) {
      case '-h':
      case '--help':
        process.stdout.write(USAGE);
        return 'handled';

      case '-v':
      case '--version':
        process.stdout.write(`${VERSION}\n`);
        return 'handled';

      case '--list-rules':
        cli.listRules = true;
        break;

      case '--category': {
        const value = requireValue(argv, ++i, arg);
        if (!(RULE_CATEGORIES as readonly string[]).includes(value)) {
          throw new Error(
            `Unknown rule category "${value}". Expected one of: ${RULE_CATEGORIES.join(', ')}.`,
          );
        }
        cli.category = value;
        break;
      }

      case '--fixable-only':
        cli.fixableOnly = true;
        break;

      case '--explain':
        cli.explain = requireValue(argv, ++i, arg);
        break;

      case '--fix':
        cli.fix = true;
        break;

      case '--fix-interactive':
        cli.fixInteractive = true;
        break;

      case '--json-schema':
        process.stdout.write(`${JSON.stringify(getTomlJsonSchema(), null, 2)}\n`);
        return 'handled';

      case '--completion': {
        const shell = requireValue(argv, i + 1, arg);
        if (!isCompletionShell(shell)) {
          throw new Error(
            `Unknown shell "${shell}". Expected bash, zsh, fish, powershell, nushell, or elvish.`,
          );
        }
        process.stdout.write(generateCompletion(shell, allRules));
        return 'handled';
      }

      case '--lsp':
        cli.lsp = true;
        break;

      case '--sort-keys':
        cli.sortKeys = true;
        break;

      case '--dry-run':
        cli.dryRun = true;
        break;

      case '--detect-orphans':
        cli.detectOrphans = true;
        break;

      case '--prune-orphaned':
        cli.pruneOrphaned = true;
        break;

      case '--allow-key':
        (cli.allowKeys ??= []).push(requireValue(argv, ++i, arg));
        break;

      case '-d':
      case '--domain':
        cli.domain = requireValue(argv, ++i, arg);
        break;

      case '-f':
      case '--format': {
        const value = requireValue(argv, ++i, arg);
        if (!isFormat(value)) {
          throw new Error(
            `Unknown format "${value}". Expected text, json, ndjson, sarif, github, junit, html, checkstyle, markdown, unix, table-json, syslog, journald, columnar, or compliance-matrix.`,
          );
        }
        if (cli.template !== undefined) {
          throw new Error('--format cannot be combined with --template.');
        }
        cli.format = value;
        break;
      }

      case '--columns':
        cli.columns = parseColumnList(requireValue(argv, ++i, arg));
        break;

      case '--csv-table': {
        const value = requireValue(argv, ++i, arg);
        if (value !== 'diagnostics' && value !== 'assets' && value !== 'validators') {
          throw new Error(
            `Unknown CSV table "${value}". Expected diagnostics, assets, or validators.`,
          );
        }
        cli.csvTable = value;
        break;
      }

      case '--csv-bom':
        cli.csvBom = true;
        break;

      case '--template': {
        if (cli.format !== 'text') throw new Error('--template cannot be combined with --format.');
        cli.template = loadReportTemplate(requireValue(argv, ++i, arg));
        cli.format = 'template';
        break;
      }

      case '--framework':
        cli.framework = parseFrameworks(requireValue(argv, ++i, arg));
        break;

      case '--strict':
        cli.strict = true;
        break;

      case '--cache':
        cli.cache = true;
        break;

      case '--cache-location':
        cli.cacheLocation = requireValue(argv, ++i, arg);
        break;

      case '--cache-strategy': {
        const value = requireValue(argv, ++i, arg);
        if (value !== 'content' && value !== 'metadata') {
          throw new Error(`Unknown cache strategy "${value}". Expected content or metadata.`);
        }
        cli.cacheStrategy = value;
        break;
      }

      case '--no-cache':
        cli.noCache = true;
        break;

      case '--verbose':
        cli.verbose = true;
        break;

      case '--workspaces':
        cli.workspaces = true;
        break;

      case '--workspace':
        cli.workspaces = true;
        cli.workspace = requireValue(argv, ++i, arg);
        break;

      case '-w':
      case '--watch':
        cli.watch = true;
        break;

      case '-i':
      case '--interactive':
        cli.interactive = true;
        break;

      case '--accessible':
        cli.accessible = true;
        break;

      case '--accessible-brief':
        cli.accessible = true;
        cli.accessibleBrief = true;
        break;

      case '--no-suggestions':
        cli.noSuggestions = true;
        break;

      case '--health-check':
        cli.healthCheck = true;
        break;

      case '--check-network':
        cli.checkNetwork = true;
        break;

      case '--audit-iac':
        cli.auditIac = requireValue(argv, ++i, arg);
        break;

      case '--audit-k8s-manifests':
        cli.auditK8sManifests = requireValue(argv, ++i, arg);
        break;

      case '--verify-sep10':
        cli.verifySep10 = true;
        break;

      case '--verify-ivms101':
        cli.verifyIvms101 = true;
        break;

      case '--verify-principals':
        cli.verifyPrincipals = true;
        break;

      case '--inspect-strkey':
        cli.inspectStrkey = true;
        break;

      case '--verify-sep39':
        cli.verifySep39 = true;
        break;

      case '--audit-quotes':
        cli.auditQuotes = true;
        break;

      case '--audit-unicode-security':
        cli.auditUnicodeSecurity = true;
        break;

      case '--audit-consumer-protection':
        cli.auditConsumerProtection = true;
        break;

      case '--audit-kyc-fsm':
        cli.auditKycFsm = true;
        break;

      case '--audit-federation-security':
        cli.auditFederationSecurity = true;
        break;

      case '--audit-sep30-recovery':
        cli.auditSep30Recovery = true;
        break;

      case '--audit-cors':
        cli.auditCors = true;
        break;

      case '--audit-asset-security':
        cli.auditAssetSecurity = true;
        break;

      case '--audit-clickjacking':
        cli.auditClickjacking = true;
        break;

      case '--verify-promotions':
        cli.verifyPromotions = true;
        break;

      case '--audit-sep38-volatility':
        cli.auditSep38Volatility = true;
        break;

      case '--audit-sep38-spreads':
        cli.auditSep38Spreads = true;
        break;

      case '--audit-sep6-polling':
        cli.auditSep6Polling = true;
        break;

      case '--audit-sep10-jwt':
        cli.auditSep10Jwt = true;
        break;

      case '--test-sep12-upload':
        cli.testSep12Upload = true;
        break;

      case '--sep10-token':
        cli.sep10Tokens.push(requireValue(argv, ++i, arg));
        break;

      case '--transaction-id':
        cli.transactionId = requireValue(argv, ++i, arg);
        break;

      case '--verify-federation-srv':
        cli.verifyFederationSrv = true;
        break;

      case '--audit-bridge-replays':
        cli.auditBridgeReplays = requireValue(argv, ++i, arg);
        break;

      case '--verify-attestations':
        cli.verifyAttestations = true;
        break;

      case '--audit-burn-redemptions':
        cli.auditBurnRedemptions = requireValue(argv, ++i, arg);
        break;

      case '--audit-esg-disclosures':
        cli.auditEsgDisclosures = true;
        break;

      case '--verify-por-feed':
        cli.verifyPorFeed = true;
        break;

      case '--verify-solana-bridge':
        cli.verifySolanaBridge = true;
        break;

      case '--audit-erc4626-vaults':
        cli.auditErc4626Vaults = true;
        break;

      case '--audit-hsts':
        cli.auditHsts = true;
        break;

      case '--audit-emergency-pause':
        cli.auditEmergencyPause = true;
        break;

      case '--audit-bridge-quorum':
        cli.auditBridgeQuorum = true;
        break;

      case '--audit-opentelemetry':
        cli.auditOpenTelemetry = true;
        break;

      case '--audit-offline-pwa':
        cli.auditOfflinePwa = requireValue(argv, ++i, arg);
        break;

      case '--audit-edge-compatibility':
        cli.auditEdgeCompatibility = requireValue(argv, ++i, arg);
        break;

      case '--verify-wasm-streaming':
        cli.verifyWasmStreaming = requireValue(argv, ++i, arg);
        break;

      case '--crawl-peers':
        cli.crawlPeers = true;
        break;

      case '--monitor-heartbeat':
        cli.monitorHeartbeat = true;
        break;

      case '--verify-tier1-alignment':
        cli.verifyTier1Alignment = true;
        break;

      case '--tier1-catalog':
        cli.tier1Catalog = requireValue(argv, ++i, arg);
        break;

      case '--timeout': {
        const raw = requireValue(argv, ++i, arg);
        const seconds = Number(raw);
        if (!Number.isFinite(seconds) || seconds <= 0) {
          throw new Error(`--timeout expects a positive number of seconds, got "${raw}".`);
        }
        cli.heartbeatTimeoutSeconds = seconds;
        break;
      }

      case '--verify-dnssec':
        cli.verifyDnssec = true;
        break;
      case '--audit-dns-takeover':
        cli.auditDnsTakeover = true;
        break;

      case '--audit-secrets':
        cli.auditSecrets = true;
        break;

      case '--audit-ssrf':
        cli.auditSsrf = true;
        break;

      case '--audit-vault-secrets':
        cli.auditVaultSecrets = true;
        break;

      case '--follow-links':
        cli.followLinks = true;
        break;

      case '--check-contracts':
        cli.checkContracts = true;
        break;

      case '--audit-events':
        cli.auditEvents = true;
        break;

      case '--audit-reentrancy':
        cli.auditReentrancy = true;
        break;

      case '--soroban-rpc':
        cli.sorobanRpc = requireValue(argv, ++i, arg);
        break;

      case '--mock-fixtures':
        cli.mockFixtures = requireValue(argv, ++i, arg);
        break;

      case '--record-har':
        cli.recordHar = requireValue(argv, ++i, arg);
        break;

      case '--replay-har':
        cli.replayHar = requireValue(argv, ++i, arg);
        break;

      case '--run-sandboxed-plugin':
        cli.runSandboxedPlugin = requireValue(argv, ++i, arg);
        break;

      case '--sandbox-fuel': {
        const value = Number(requireValue(argv, ++i, arg));
        if (!Number.isSafeInteger(value) || value <= 0) {
          throw new Error('--sandbox-fuel expects a positive integer.');
        }
        cli.sandboxFuel = value;
        break;
      }

      case '--webhook-slack':
      case '--webhook-discord': {
        const value = requireValue(argv, ++i, arg);
        if (!isSupportedWebhookUrl(value)) {
          throw new Error(`${arg} expects an http or https URL.`);
        }
        if (arg === '--webhook-slack') cli.webhookSlack = value;
        else cli.webhookDiscord = value;
        break;
      }

      case '--badge-svg':
        cli.badgeSvg = requireValue(argv, ++i, arg);
        break;

      case '--badge-json':
        cli.badgeJson = requireValue(argv, ++i, arg);
        break;

      case '--export-ap-config':
        cli.exportApConfig = true;
        break;

      case '--generate-openapi':
        cli.generateOpenapi = requireValue(argv, ++i, arg);
        break;

      case '--graph': {
        const value = requireValue(argv, ++i, arg);
        if (value !== 'mermaid' && value !== 'dot') {
          throw new Error(`Unknown graph format "${value}". Expected mermaid or dot.`);
        }
        cli.graph = value;
        break;
      }

      case '--graph-contracts':
        cli.graphIncludeContracts = true;
        break;

      case '--graph-validators':
        cli.graphIncludeValidators = true;
        break;

      case '--graph-color':
        cli.graphColorByProtocol = true;
        break;

      case '--policy':
        cli.policy = requireValue(argv, ++i, arg);
        break;

      case '--snapshot':
        cli.snapshot = requireValue(argv, ++i, arg);
        break;

      case '--update-snapshots':
        cli.updateSnapshots = true;
        break;

      case '--max-warnings': {
        const value = Number(requireValue(argv, ++i, arg));
        if (!Number.isInteger(value) || value < 0) {
          throw new Error('--max-warnings expects a non-negative integer.');
        }
        cli.maxWarnings = value;
        break;
      }

      case '--off':
      case '--error':
      case '--warn': {
        const id = requireValue(argv, ++i, arg);
        // A plugin id is only known once its module is loaded, which is async and
        // happens in `main`. When plugin flags are present the check runs there
        // instead, against the built-ins *plus* the ids that actually loaded.
        if (!usesPluginSources(argv)) assertKnownRule(id);
        // The flag says `--warn`; the severity token is `warning`. Storing the
        // flag's spelling made every summary count read NaN.
        cli.rules[id] = arg === '--off' ? 'off' : arg === '--warn' ? 'warning' : 'error';
        break;
      }

      case '--rules-dir':
        cli.rulesDir.push(requireValue(argv, ++i, arg));
        break;

      case '--plugin':
        cli.plugins.push(requireValue(argv, ++i, arg));
        break;

      case '--sandbox-plugins':
        cli.sandboxPlugins = true;
        break;

      case '--preset': {
        const value = requireValue(argv, ++i, arg);
        // Resolved here rather than stored as a name, so an unknown preset is
        // the same exit-2 usage error an unknown rule id is.
        cli.preset = resolvePreset(value).name;
        break;
      }

      case '-q':
      case '--quiet':
        cli.quiet = true;
        break;

      case '--show-help-urls':
        cli.showHelp = true;
        break;

      case '--color':
        cli.color = true;
        break;

      case '--no-color':
        cli.color = false;
        break;

      default:
        if (arg.startsWith('--')) throw new Error(`Unknown option "${arg}".`);
        cli.paths.push(arg);
    }
  }

  if (cli.preset !== undefined) {
    // The bundle is laid down *after* the loop, so a rule flag wins whether it
    // was typed before or after `--preset`: the preset is a baseline, and the
    // command line is the intent for this run.
    cli.rules = { ...PRESETS[cli.preset].rules, ...cli.rules };
  }

  if (cli.format === 'csv') {
    // Fail on a bad column list now, with the other usage errors, not mid-run.
    new CsvComplianceExporter().resolveColumns(cli.csvTable ?? 'diagnostics', cli.columns);
  } else if (cli.columns !== undefined || cli.csvTable !== undefined || cli.csvBom === true) {
    throw new Error('--columns, --csv-table and --csv-bom only apply with --format csv.');
  }

  if (cli.framework !== undefined && cli.format !== 'compliance-matrix') {
    throw new Error('--framework only applies with --format compliance-matrix.');
  }

  return cli;
}

/** Longest report template file read, in bytes. */
const MAX_TEMPLATE_BYTES = 1_000_000;

/**
 * Resolves `--template`: a file wins over a built-in name, so a local `slack` file is used as
 * written. The template is compiled here so a syntax error is reported as a usage error with
 * its line and column, before any file is linted.
 */
function loadReportTemplate(value: string): ReportTemplate {
  let template: ReportTemplate;
  if (isBuiltinTemplate(value) && !existsSync(value)) {
    const builtin = BUILTIN_TEMPLATES[value];
    template = { source: builtin.source, escape: builtin.escape };
  } else {
    let size: number;
    try {
      size = statSync(value).size;
    } catch {
      throw new Error(
        `Cannot read the template "${value}". Give a file path, or one of: ${Object.keys(BUILTIN_TEMPLATES).join(', ')}.`,
      );
    }
    if (size > MAX_TEMPLATE_BYTES) {
      throw new Error(`The template "${value}" is larger than ${MAX_TEMPLATE_BYTES} bytes.`);
    }
    template = { source: readFileSync(value, 'utf8') };
  }
  try {
    new ReportTemplateEngine().compile(template.source);
  } catch (error) {
    if (error instanceof TemplateError) {
      throw new Error(`${value}: ${error.message}`, { cause: error });
    }
    throw error;
  }
  return template;
}

function renderCsv(files: { name: string; result: LintResult }[], cli: Cli): string {
  return new CsvComplianceExporter().export(
    files.map(({ name, result }) => ({ file: name, result })),
    {
      table: cli.csvTable ?? 'diagnostics',
      ...(cli.columns !== undefined ? { columns: cli.columns } : {}),
      bom: cli.csvBom === true,
    },
  );
}

interface SubcommandArgs {
  values: Map<string, string>;
  booleans: Set<string>;
  positionals: string[];
}

function parseSubcommandArgs(
  argv: string[],
  valueFlags: string[],
  booleanFlags: string[] = [],
): SubcommandArgs {
  const values = new Map<string, string>();
  const booleans = new Set<string>();
  const positionals: string[] = [];
  const valueSet = new Set(valueFlags);
  const booleanSet = new Set(booleanFlags);

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (booleanSet.has(arg)) {
      booleans.add(arg);
      continue;
    }
    if (valueSet.has(arg)) {
      values.set(arg, requireValue(argv, ++i, arg));
      continue;
    }
    if (arg.startsWith('-')) throw new Error(`Unknown option "${arg}".`);
    positionals.push(arg);
  }
  return { values, booleans, positionals };
}

async function runSubcommand(command: string, argv: string[]): Promise<number> {
  switch (command) {
    case 'audit-reserves': {
      const { ReserveBreakdownCalculator } = await import('./horizon/reserveCalculator.js');
      const args = parseSubcommandArgs(argv, [
        '--account',
        '--horizon',
        '--safety-stroops',
        '--warn-at',
        '--format',
      ]);
      const id = args.values.get('--account');
      const file = args.positionals[0];
      const ids = id ? [id] : file ? parseToml(await readFile(file, 'utf8')).ACCOUNTS : undefined;
      if (!Array.isArray(ids) || !ids.length || !ids.every((v) => typeof v === 'string'))
        throw new Error('Supply --account or a stellar.toml with ACCOUNTS');
      const safety = BigInt(args.values.get('--safety-stroops') ?? '10000000'),
        limit = Number(args.values.get('--warn-at') ?? 950);
      if (safety < 0n || !Number.isInteger(limit) || limit < 1 || limit > 1000)
        throw new Error('Invalid reserve warning limits');
      const rows = await new ReserveBreakdownCalculator(
        args.values.get('--horizon'),
        safety,
        limit,
      ).run(ids as string[]);
      const json = JSON.stringify(rows, (_, value) =>
        typeof value === 'bigint' ? value.toString() : value,
      );
      if (args.values.get('--format') === 'json') process.stdout.write(json + '\n');
      else {
        process.stdout.write('XLM reserve breakdown (stroops)' + '\n');
        for (const row of rows) {
          for (const [label, value] of Object.entries(row)) {
            process.stdout.write(label.padEnd(16) + ' | ' + String(value) + '\n');
          }
          process.stdout.write('\n');
        }
      }
      return rows.some((row) => row.warnings.length) ? 1 : 0;
    }
    case 'audit-rpc-feestats':
      return runAuditRpcFeeStats(argv);
    case 'audit-horizon-assets': {
      const { HorizonAssetAnomalyDetector } = await import('./horizon/assetAnomalyDetector.js');
      const args = parseSubcommandArgs(argv, ['--horizon', '--claimable-percent', '--format']);
      const file = args.positionals[0];
      if (!file) throw new Error('Provide a stellar.toml file');
      const { CURRENCIES } = parseToml(await readFile(file, 'utf8'));
      if (!Array.isArray(CURRENCIES)) throw new Error('Expected CURRENCIES');
      const detector = new HorizonAssetAnomalyDetector(
        args.values.get('--horizon'),
        Number(args.values.get('--claimable-percent') ?? 25),
      );
      const rows = await detector.run(CURRENCIES as unknown as Parameters<typeof detector.run>[0]);
      const json = JSON.stringify(rows, (_, v) => (typeof v === 'bigint' ? v.toString() : v));
      if (args.values.get('--format') === 'json') process.stdout.write(json + '\n');
      else {
        process.stdout.write('Asset distribution (stroops)' + '\n');
        for (const row of rows) {
          for (const [label, value] of Object.entries(row)) {
            process.stdout.write(label.padEnd(16) + ' | ' + String(value) + '\n');
          }
          process.stdout.write('\n');
        }
      }
      return rows.some((row) => row.warnings.length) ? 1 : 0;
    }
    case 'watch-effects':
      return runWatchEffects(argv);
    case 'audit-rpc-events': {
      const { SorobanEventsPaginationVerifier } =
        await import('./horizon/sorobanEventsVerifier.js');
      const args = parseSubcommandArgs(argv, [
        '--rpc-url',
        '--contract-id',
        '--start-ledger',
        '--max-pages',
      ]);
      const url = args.values.get('--rpc-url'),
        id = args.values.get('--contract-id');
      if (!url || !id) throw new Error('Provide --rpc-url and --contract-id');
      const start = args.values.get('--start-ledger');
      const result = await new SorobanEventsPaginationVerifier(url).run(
        { type: 'contract', contractIds: [id] },
        start === undefined ? undefined : Number(start),
        Number(args.values.get('--max-pages') ?? 100),
      );
      process.stdout.write(JSON.stringify(result, null, 2) + '\n');
      return 0;
    }
    case 'sandbox':
      return runSandbox(argv);
    case 'audit-rpc-parity': {
      const { RpcProviderDivergenceDetector } = await import('./horizon/rpcDivergenceDetector.js');
      const args = parseSubcommandArgs(argv, ['--urls', '--max-lag', '--timeout-ms']);
      const urls = args.values
        .get('--urls')
        ?.split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      if (!urls?.length) throw new Error('Provide --urls');
      const report = await new RpcProviderDivergenceDetector(
        Number(args.values.get('--timeout-ms') ?? 5000),
        Number(args.values.get('--max-lag') ?? 3),
      ).run(urls);
      process.stdout.write(JSON.stringify(report, null, 2) + '\n');
      return report.failures.length || report.providers.some((row) => row.diagnostics.length)
        ? 1
        : 0;
    }
    case 'verify-ledger-chain':
      return runVerifyLedgerChain(argv);
    case 'history':
      return runHistorySubcommand(argv);
    case 'export-ddl':
      return runExportDdlSubcommand(argv);
    case 'leaderboard':
      return runLeaderboardSubcommand(argv);
    case 'attest':
      return runAttestSubcommand(argv);
    case 'spec-matrix':
      return runSpecMatrixSubcommand(argv);
    case 'chaos-proxy':
      return runChaosProxySubcommand(argv);
    case 'audit-zero-rtt':
      return runAuditZeroRttSubcommand(argv);
    case 'precompute-contract-id': {
      const { ContractAddressPrecomputeVerifier, assetFromParts } =
        await import('./soroban/addressPrecomputeVerifier.js');
      const args = parseSubcommandArgs(argv, [
        '--deployer',
        '--salt',
        '--network',
        '--constructor-args-xdr',
        '--asset',
        '--issuer',
      ]);
      const verifier = new ContractAddressPrecomputeVerifier();
      const network = args.values.get('--network') ?? 'public';
      const assetCode = args.values.get('--asset');
      if (assetCode !== undefined) {
        const asset = assetFromParts(assetCode, args.values.get('--issuer'));
        if (asset === undefined) throw new Error('Invalid --asset/--issuer pair.');
        process.stdout.write(`${verifier.precomputeAsset(asset, network)}\n`);
        return 0;
      }
      const deployer = args.values.get('--deployer');
      const salt = args.values.get('--salt');
      if (deployer === undefined || salt === undefined) {
        throw new Error('Provide --deployer and --salt (or --asset).');
      }
      const result = verifier.precomputeAddress({
        networkPassphrase: network,
        deployer,
        saltHex: salt,
        ...(args.values.get('--constructor-args-xdr') !== undefined
          ? { constructorArgsXdr: args.values.get('--constructor-args-xdr') as string }
          : {}),
      });
      process.stdout.write(
        JSON.stringify(
          result,
          (_, value) => (typeof value === 'bigint' ? value.toString() : value),
          2,
        ) + '\n',
      );
      return 0;
    }
    case 'decode-trace': {
      const { decodeTrace, renderTraceText, reportToJson } =
        await import('./soroban/diagnosticTraceDecoder.js');
      const args = parseSubcommandArgs(argv, ['--events', '--spec'], ['--json']);
      const eventsFile = args.values.get('--events');
      if (eventsFile === undefined) throw new Error('Provide --events <file.json>.');
      const raw = JSON.parse(await readFile(eventsFile, 'utf8')) as unknown;
      const events = Array.isArray(raw)
        ? (raw as string[])
        : Array.isArray((raw as { events?: unknown }).events)
          ? (raw as { events: string[] }).events
          : Array.isArray((raw as { diagnosticEvents?: unknown }).diagnosticEvents)
            ? (raw as { diagnosticEvents: string[] }).diagnosticEvents
            : undefined;
      if (events === undefined)
        throw new Error('Events file must contain an array of base64 DiagnosticEvent XDR.');
      const specPath = args.values.get('--spec');
      const specWasm = specPath === undefined ? undefined : await readFile(specPath);
      const report = decodeTrace(events, {
        ...(specWasm !== undefined ? { specWasm } : {}),
      });
      if (args.booleans.has('--json')) {
        process.stdout.write(JSON.stringify(reportToJson(report), null, 2) + '\n');
      } else {
        process.stdout.write(
          renderTraceText(report, { color: process.env.NO_COLOR === undefined }) + '\n',
        );
      }
      return report.failedLeaf !== undefined || report.errors.length > 0 ? 1 : 0;
    }
    case 'audit-storage-keys': {
      const { analyzeEntryKeys, analyzeWasmStorageKeys, compareWasmStorageLayouts } =
        await import('./soroban/storageNamespaceAnalyzer.js');
      const args = parseSubcommandArgs(argv, ['--wasm', '--compare', '--keys'], ['--json']);
      const wasmPath = args.values.get('--wasm');
      const keysPath = args.values.get('--keys');
      if (wasmPath === undefined && keysPath === undefined) {
        throw new Error('Provide --wasm <file.wasm> or --keys <keys.json>.');
      }
      const output: Record<string, unknown> = {};
      let hasFindings = false;
      if (wasmPath !== undefined) {
        const analysis = analyzeWasmStorageKeys(await readFile(wasmPath));
        output.analysis = analysis;
        hasFindings ||= !analysis.clean;
        const comparePath = args.values.get('--compare');
        if (comparePath !== undefined) {
          const diff = compareWasmStorageLayouts(
            await readFile(wasmPath),
            await readFile(comparePath),
          );
          output.compare = diff;
          hasFindings ||= !diff.compatible;
        }
      }
      if (keysPath !== undefined) {
        const raw = JSON.parse(await readFile(keysPath, 'utf8')) as unknown;
        if (!Array.isArray(raw))
          throw new Error('--keys file must contain a JSON array of entries.');
        const { analysis } = analyzeEntryKeys(raw as Parameters<typeof analyzeEntryKeys>[0]);
        output.keys = analysis;
        hasFindings ||= !analysis.clean;
      }
      if (args.booleans.has('--json')) {
        process.stdout.write(
          JSON.stringify(
            output,
            (_, value) => (typeof value === 'bigint' ? value.toString() : value),
            2,
          ) + '\n',
        );
      } else {
        process.stdout.write(JSON.stringify(output, null, 2) + '\n');
      }
      return hasFindings ? 1 : 0;
    }
    case 'audit-timelock': {
      const { auditTimelock } = await import('./soroban/timelockVerifier.js');
      const args = parseSubcommandArgs(argv, ['--config', '--now'], ['--json']);
      const configPath = args.values.get('--config');
      if (configPath === undefined) throw new Error('Provide --config <timelock.json>.');
      const config = JSON.parse(await readFile(configPath, 'utf8')) as Parameters<
        typeof auditTimelock
      >[0];
      const now = args.values.get('--now');
      const result = auditTimelock(config, now === undefined ? {} : { now: Number(now) });
      const json = JSON.stringify(
        result,
        (_, value) => (typeof value === 'bigint' ? value.toString() : value),
        2,
      );
      if (args.booleans.has('--json')) process.stdout.write(json + '\n');
      else {
        process.stdout.write(
          `Timelock audit: ${result.compliant ? 'compliant' : 'issues found'}\n`,
        );
        for (const diagnostic of result.diagnostics) {
          process.stdout.write(`- [${diagnostic.severity}] ${diagnostic.message}\n`);
        }
        for (const timeline of result.timelines) {
          process.stdout.write(
            `- proposal ${timeline.id ?? timeline.hash.slice(0, 12)}: ${timeline.status}, executable in ${timeline.secondsUntilExecutable}s, expires in ${timeline.secondsUntilExpiry}s\n`,
          );
        }
      }
      return result.compliant ? 0 : 1;
    }
    case 'audit-vault-inflation': {
      const { auditVaultInflation } = await import('./soroban/vaultInflationAuditor.js');
      const args = parseSubcommandArgs(argv, ['--config'], ['--json']);
      const configPath = args.values.get('--config');
      if (configPath === undefined) throw new Error('Provide --config <vault-sim.json>.');
      const config = JSON.parse(await readFile(configPath, 'utf8')) as Parameters<
        typeof auditVaultInflation
      >[0];
      const result = auditVaultInflation(config);
      const json = JSON.stringify(
        result,
        (_, value) => (typeof value === 'bigint' ? value.toString() : value),
        2,
      );
      if (args.booleans.has('--json')) process.stdout.write(json + '\n');
      else {
        process.stdout.write(
          `Vault classification: ${result.classification} (safe: ${result.safe})\n`,
        );
        for (const diagnostic of result.diagnostics) {
          process.stdout.write(`- [${diagnostic.severity}] ${diagnostic.message}\n`);
        }
        for (const step of result.remediation) process.stdout.write(`  remedy: ${step}\n`);
      }
      return result.safe ? 0 : 1;
    }
    case 'audit-paymaster': {
      const { auditPaymaster } = await import('./soroban/paymasterVerifier.js');
      const args = parseSubcommandArgs(argv, ['--policy', '--xdr', '--current-ledger'], ['--json']);
      const policyPath = args.values.get('--policy');
      if (policyPath === undefined) throw new Error('Provide --policy <policy.json>.');
      const policy = JSON.parse(await readFile(policyPath, 'utf8')) as Parameters<
        typeof auditPaymaster
      >[0];
      const xdrPath = args.values.get('--xdr');
      const envelopeXdr = xdrPath === undefined ? undefined : await readFile(xdrPath, 'utf8');
      const result = auditPaymaster(
        policy,
        envelopeXdr?.trim(),
        Number(args.values.get('--current-ledger') ?? 0),
      );
      const json = JSON.stringify(
        result,
        (_, value) => (typeof value === 'bigint' ? value.toString() : value),
        2,
      );
      if (args.booleans.has('--json')) process.stdout.write(json + '\n');
      else {
        process.stdout.write(`Paymaster rating: ${result.rating} (safe: ${result.safe})\n`);
        for (const invocation of result.invocations) {
          process.stdout.write(`- invoke ${invocation.contractId}.${invocation.functionName}\n`);
        }
        for (const diagnostic of result.diagnostics) {
          process.stdout.write(`- [${diagnostic.severity}] ${diagnostic.message}\n`);
        }
      }
      return result.safe ? 0 : 1;
    }
    case 'audit-scval': {
      const { scanScValXdr, scanResultDiagnostics } = await import('./soroban/scValDosGuard.js');
      const args = parseSubcommandArgs(
        argv,
        ['--xdr', '--max-depth', '--max-nodes', '--max-bytes'],
        ['--json'],
      );
      const xdrInput = args.values.get('--xdr');
      if (xdrInput === undefined) throw new Error('Provide --xdr <base64>.');
      const readPositive = (flag: string): number | undefined => {
        const raw = args.values.get(flag);
        if (raw === undefined) return undefined;
        const value = Number(raw);
        if (!Number.isInteger(value) || value <= 0) throw new Error(`Invalid ${flag} value.`);
        return value;
      };
      const maxDepth = readPositive('--max-depth');
      const maxNodes = readPositive('--max-nodes');
      const maxBytes = readPositive('--max-bytes');
      const result = scanScValXdr(xdrInput, {
        ...(maxDepth !== undefined ? { maxDepth } : {}),
        ...(maxNodes !== undefined ? { maxNodes } : {}),
        ...(maxBytes !== undefined ? { maxBytes } : {}),
      });
      const diagnostics = scanResultDiagnostics(result);
      if (args.booleans.has('--json')) {
        process.stdout.write(JSON.stringify({ result, diagnostics }, null, 2) + '\n');
      } else {
        process.stdout.write(
          `ScVal scan: ${result.safe ? 'safe' : 'unsafe'} (nodes ${result.nodeCount}, depth ${result.maxDepthSeen}, bytes ${result.bytes})\n`,
        );
        for (const finding of result.findings) {
          process.stdout.write(`- ${finding.kind} at ${finding.offset}: ${finding.message}\n`);
        }
      }
      return result.safe ? 0 : 1;
    }
    case 'audit-oracle-median': {
      const { auditOracleMedianizer } = await import('./soroban/oracleMedianizerVerifier.js');
      const args = parseSubcommandArgs(
        argv,
        ['--feeds', '--max-deviation-bps', '--min-quorum', '--now', '--heartbeat'],
        ['--json'],
      );
      const feedsPath = args.values.get('--feeds');
      if (feedsPath === undefined) throw new Error('Provide --feeds <snapshot.json>.');
      const parsed = JSON.parse(await readFile(feedsPath, 'utf8')) as Record<string, unknown>;
      const config = {
        ...parsed,
        ...(args.values.get('--max-deviation-bps') !== undefined
          ? { maxDeviationBps: Number(args.values.get('--max-deviation-bps')) }
          : {}),
        ...(args.values.get('--min-quorum') !== undefined
          ? { minQuorum: Number(args.values.get('--min-quorum')) }
          : {}),
        ...(args.values.get('--now') !== undefined
          ? { now: Number(args.values.get('--now')) }
          : {}),
        ...(args.values.get('--heartbeat') !== undefined
          ? { defaultHeartbeatSeconds: Number(args.values.get('--heartbeat')) }
          : {}),
      } as Parameters<typeof auditOracleMedianizer>[0];
      const result = auditOracleMedianizer(config);
      const json = JSON.stringify(
        result,
        (_, value) => (typeof value === 'bigint' ? value.toString() : value),
        2,
      );
      if (args.booleans.has('--json')) process.stdout.write(json + '\n');
      else {
        process.stdout.write(
          `Oracle median: ${result.median} (active ${result.activeCount}/${result.totalCount}, quorum ${result.minQuorum}, met ${result.quorumMet})\n`,
        );
        for (const diagnostic of result.diagnostics) {
          process.stdout.write(`- [${diagnostic.severity}] ${diagnostic.message}\n`);
        }
      }
      return result.safe ? 0 : 1;
    }
    case 'verify-passkey': {
      const { verifyPasskeyAssertion } = await import('./soroban/passkeyVerifier.js');
      const args = parseSubcommandArgs(
        argv,
        ['--assertion', '--domain', '--origin'],
        ['--require-uv', '--json'],
      );
      const assertionPath = args.values.get('--assertion');
      const domain = args.values.get('--domain');
      if (assertionPath === undefined || domain === undefined) {
        throw new Error('Provide --assertion <file.json> and --domain <domain>.');
      }
      const assertion = JSON.parse(await readFile(assertionPath, 'utf8')) as Parameters<
        typeof verifyPasskeyAssertion
      >[0];
      const origin = args.values.get('--origin');
      const result = verifyPasskeyAssertion(assertion, {
        domain,
        requireUserVerification: args.booleans.has('--require-uv'),
        ...(origin === undefined ? {} : { expectedOrigin: origin }),
      });
      if (args.booleans.has('--json')) process.stdout.write(JSON.stringify(result, null, 2) + '\n');
      else {
        process.stdout.write(`Passkey assertion: ${result.valid ? 'valid' : 'rejected'}\n`);
        for (const diagnostic of result.diagnostics) {
          process.stdout.write(`- [${diagnostic.severity}] ${diagnostic.message}\n`);
        }
      }
      return result.valid ? 0 : 1;
    }
    case 'estimate-bls-budget': {
      const { SorobanBlsBudgetEstimator, groth16Workload, thresholdBlsWorkload } =
        await import('./soroban/blsBudgetEstimator.js');
      const args = parseSubcommandArgs(
        argv,
        [
          '--msm-g1',
          '--msm-g2',
          '--pairings',
          '--groth16-inputs',
          '--threshold-signers',
          '--wasm',
          '--params',
        ],
        ['--json'],
      );
      const count = (flag: string): number | undefined => {
        const raw = args.values.get(flag);
        if (raw === undefined) return undefined;
        const value = Number(raw);
        if (!Number.isSafeInteger(value) || value < 0) {
          throw new Error(`${flag} must be a non-negative integer.`);
        }
        return value;
      };
      const groth16 = count('--groth16-inputs');
      const signers = count('--threshold-signers');
      const msmG1 = count('--msm-g1');
      const msmG2 = count('--msm-g2');
      const pairings = count('--pairings');
      type Workload = ReturnType<typeof groth16Workload>;
      let workload: Workload;
      if (groth16 !== undefined) workload = groth16Workload(groth16);
      else if (signers !== undefined) workload = thresholdBlsWorkload(signers);
      else {
        workload = {
          ...(msmG1 === undefined ? {} : { g1Msm: [msmG1] }),
          ...(msmG2 === undefined ? {} : { g2Msm: [msmG2] }),
          ...(pairings === undefined ? {} : { pairings: [pairings] }),
        };
      }
      if (Object.keys(workload).length === 0) {
        throw new Error(
          'Provide --msm-g1, --msm-g2, --pairings, --groth16-inputs or --threshold-signers.',
        );
      }
      const paramsPath = args.values.get('--params');
      const options =
        paramsPath === undefined
          ? {}
          : (JSON.parse(await readFile(paramsPath, 'utf8')) as ConstructorParameters<
              typeof SorobanBlsBudgetEstimator
            >[0]);
      const wasmPath = args.values.get('--wasm');
      const wasm = wasmPath === undefined ? undefined : await readFile(wasmPath);
      const estimate = new SorobanBlsBudgetEstimator(options).estimate(workload, wasm);
      if (args.booleans.has('--json')) {
        process.stdout.write(
          JSON.stringify(
            estimate,
            (_, value) => (typeof value === 'bigint' ? value.toString() : value),
            2,
          ) + '\n',
        );
      } else {
        process.stdout.write(
          `BLS12-381 budget: CPU ${estimate.cpu.lower}..${estimate.cpu.upper} of ${estimate.limits.txMaxInstructions}, memory ${estimate.mem.lower}..${estimate.mem.upper} of ${estimate.limits.txMemoryLimit} bytes (${estimate.fits ? 'fits' : 'over limit'})\n`,
        );
        for (const call of estimate.calls) {
          process.stdout.write(
            `- ${call.hostFunction}${call.size === undefined ? '' : `(${call.size})`} x${call.count}: ${call.cpu} CPU, ${call.mem} bytes\n`,
          );
        }
        for (const diagnostic of estimate.diagnostics) {
          process.stdout.write(`- [${diagnostic.severity}] ${diagnostic.message}\n`);
        }
        for (const entry of estimate.wasmImports ?? []) {
          process.stdout.write(
            `- imports ${entry.hostFunction} (${entry.module}.${entry.field})\n`,
          );
        }
        for (const tip of estimate.recommendations) process.stdout.write(`  tip: ${tip}\n`);
      }
      return estimate.fits ? 0 : 1;
    }
    case 'plan-restore': {
      const { RestoreFootprintPlanner } = await import('./soroban/restoreFootprintPlanner.js');
      const args = parseSubcommandArgs(
        argv,
        [
          '--keys',
          '--max-entries',
          '--max-bytes',
          '--write-fee',
          '--rent-per-byte',
          '--base-fee',
          '--format',
        ],
        [],
      );
      const keysPath = args.values.get('--keys');
      if (keysPath === undefined) throw new Error('Provide --keys <archived.json>.');
      const raw = JSON.parse(await readFile(keysPath, 'utf8')) as unknown;
      const keys = Array.isArray(raw)
        ? (raw as Parameters<InstanceType<typeof RestoreFootprintPlanner>['plan']>[0])
        : ((raw as { keys?: Parameters<InstanceType<typeof RestoreFootprintPlanner>['plan']>[0] })
            .keys ?? []);
      if (!Array.isArray(keys))
        throw new Error('Keys file must contain an array of LedgerKey entries.');
      const planner = new RestoreFootprintPlanner({
        ...(args.values.get('--max-entries') !== undefined
          ? { maxEntriesPerBatch: Number(args.values.get('--max-entries')) }
          : {}),
        ...(args.values.get('--max-bytes') !== undefined
          ? { maxWriteBytesPerBatch: Number(args.values.get('--max-bytes')) }
          : {}),
        ...(args.values.get('--write-fee') !== undefined
          ? { writeLedgerEntryFeeStroops: args.values.get('--write-fee') as string }
          : {}),
        ...(args.values.get('--rent-per-byte') !== undefined
          ? { rentPerByteStroops: args.values.get('--rent-per-byte') as string }
          : {}),
        ...(args.values.get('--base-fee') !== undefined
          ? { baseFeeStroops: args.values.get('--base-fee') as string }
          : {}),
      });
      const plan = planner.plan(keys);
      const markdown = planner.toMarkdown(plan);
      if (args.values.get('--format') === 'markdown') {
        process.stdout.write(markdown + '\n');
      } else {
        process.stdout.write(
          JSON.stringify(
            { ...plan, markdown },
            (_, value) => (typeof value === 'bigint' ? value.toString() : value),
            2,
          ) + '\n',
        );
      }
      return plan.withinLimits ? 0 : 1;
    }
    default:
      if (COMPLIANCE_COMMANDS.has(command)) return runComplianceCommand(command, argv);
      if (SUPPLY_CHAIN_COMMANDS.has(command)) return runSupplyChainCommand(command, argv);
      throw new Error(`Unknown command "${command}".`);
  }
}

async function runAuditRpcFeeStats(argv: string[]): Promise<number> {
  const args = parseSubcommandArgs(argv, [
    '--urls',
    '--format',
    '--stellar-toml',
    '--min-protocol',
  ]);
  const rawUrls = args.values.get('--urls');
  if (!rawUrls) throw new Error('audit-rpc-feestats requires --urls <u1,u2>.');
  const urls = rawUrls
    .split(',')
    .map((value) => value.trim())
    .filter((value) => value.length > 0);
  if (urls.length === 0) throw new Error('--urls must contain at least one URL.');

  const format = args.values.get('--format') ?? 'md';
  if (format !== 'md' && format !== 'markdown' && format !== 'json') {
    throw new Error(`Unknown format "${format}". Expected md or json.`);
  }

  const stellarTomlPath = args.values.get('--stellar-toml');
  const stellarToml = stellarTomlPath ? await readFile(stellarTomlPath, 'utf8') : undefined;
  const minProtocolRaw = args.values.get('--min-protocol');
  let minProtocolVersion: number | undefined;
  if (minProtocolRaw !== undefined) {
    const parsed = Number(minProtocolRaw);
    if (!Number.isInteger(parsed) || parsed < 0) {
      throw new Error('--min-protocol expects a non-negative integer.');
    }
    minProtocolVersion = parsed;
  }

  const report = await new RpcFeeVersionMatrixTester().run(urls, {
    ...(stellarToml !== undefined ? { stellarToml } : {}),
    ...(minProtocolVersion !== undefined ? { minProtocolVersion } : {}),
  });
  process.stdout.write(
    format === 'json' ? renderFeeVersionJson(report) : renderFeeVersionMarkdown(report),
  );
  return report.ok ? 0 : 1;
}

async function runWatchEffects(argv: string[]): Promise<number> {
  const args = parseSubcommandArgs(
    argv,
    ['--domain', '--horizon', '--cursor-file', '--webhook', '--limit'],
    ['--once'],
  );
  const domain = args.values.get('--domain');
  if (!domain) throw new Error('watch-effects requires --domain <domain>.');
  const host = domain.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  const tomlUrl = `https://${host}/.well-known/stellar.toml`;
  const response = await fetch(tomlUrl);
  if (!response.ok) {
    throw new Error(`${tomlUrl} returned HTTP ${response.status}`);
  }
  const stellarToml = await response.text();

  const limitRaw = args.values.get('--limit');
  let pollLimit = 200;
  if (limitRaw !== undefined) {
    const parsed = Number(limitRaw);
    if (!Number.isInteger(parsed) || parsed <= 0) {
      throw new Error('--limit expects a positive integer.');
    }
    pollLimit = parsed;
  }

  const cursorFile =
    args.values.get('--cursor-file') ?? join(tmpdir(), 'stellar-toml-lint-effects-cursor.json');
  const webhook = args.values.get('--webhook');
  const horizonUrl = args.values.get('--horizon');
  const watchdog = new HorizonEffectsWatchdog(stellarToml, {
    ...(horizonUrl ? { horizonUrl } : {}),
    cursorStore: new FileCursorStore(cursorFile),
    ...(webhook ? { dispatcher: new EffectsIncidentWebhookDispatcher(webhook) } : {}),
    pollLimit,
  });

  if (args.booleans.has('--once')) {
    const result = await watchdog.pollOnce();
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return result.ok ? 0 : 1;
  }

  const controller = new AbortController();
  const stop = (): void => controller.abort();
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  try {
    const result = await watchdog.watch(controller.signal);
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return result.ok ? 0 : 1;
  } finally {
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
  }
}

async function runSandbox(argv: string[]): Promise<number> {
  if (argv[0] !== 'provision') {
    throw new Error('Unknown sandbox command. Use: sandbox provision --network testnet|futurenet.');
  }
  const args = parseSubcommandArgs(
    argv.slice(1),
    [
      '--network',
      '--network-passphrase',
      '--set-home-domain',
      '--signers',
      '--merge-to',
      '--friendbot-url',
      '--horizon-url',
    ],
    ['--memo-required', '--no-toml', '--teardown'],
  );

  const networkInput = args.values.get('--network');
  const passphraseInput = args.values.get('--network-passphrase');
  // Guard at the CLI layer as well as inside the harness constructor.
  const network = resolveSandboxNetwork({
    ...(networkInput !== undefined ? { network: networkInput } : {}),
    ...(passphraseInput !== undefined ? { networkPassphrase: passphraseInput } : {}),
  });

  const friendbotUrl = args.values.get('--friendbot-url');
  const horizonUrl = args.values.get('--horizon-url');
  const harness = new FriendbotSandboxHarness({
    network,
    ...(passphraseInput !== undefined ? { networkPassphrase: passphraseInput } : {}),
    ...(friendbotUrl ? { friendbotUrl } : {}),
    ...(horizonUrl ? { horizonUrl } : {}),
  });

  const signersRaw = args.values.get('--signers');
  const signers = signersRaw
    ? signersRaw
        .split(',')
        .map((value) => value.trim())
        .filter((value) => value.length > 0)
    : [];
  const homeDomain = args.values.get('--set-home-domain');
  const mergeDestination = args.values.get('--merge-to');
  const result = await harness.provision({
    ...(homeDomain ? { homeDomain } : {}),
    ...(mergeDestination ? { mergeDestination } : {}),
    ...(args.booleans.has('--memo-required') ? { setMemoRequired: true } : {}),
    ...(args.booleans.has('--no-toml') ? { writeStellarToml: false } : {}),
    signers,
  });
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);

  if (args.booleans.has('--teardown')) {
    const teardown = await harness.teardown();
    process.stdout.write(`${JSON.stringify({ teardown }, null, 2)}\n`);
  }
  return 0;
}

async function runVerifyLedgerChain(argv: string[]): Promise<number> {
  const args = parseSubcommandArgs(argv, ['--file', '--format']);
  const file = args.values.get('--file');
  if (!file) throw new Error('verify-ledger-chain requires --file <ledger.xdr.gz>.');
  const format = args.values.get('--format') ?? 'text';
  if (format !== 'text' && format !== 'json') {
    throw new Error(`Unknown format "${format}". Expected text or json.`);
  }

  const report = await new LedgerHashChainVerifier().verifyFile(file);
  if (format === 'json') {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    const lines = [
      `Ledger chain: ${report.ok ? 'PASS' : 'FAIL'}`,
      `Checked ${report.entriesChecked} entries${
        report.firstLedgerSeq !== undefined && report.lastLedgerSeq !== undefined
          ? ` (ledger ${report.firstLedgerSeq}..${report.lastLedgerSeq})`
          : ''
      }`,
    ];
    for (const issue of report.issues) {
      lines.push(`- [${issue.kind}] ${issue.message}`);
    }
    process.stdout.write(`${lines.join('\n')}\n`);
  }
  return report.ok ? 0 : 1;
}

interface AccessibleSetting {
  enabled: boolean;
}

/**
 * ACCESSIBLE=1 turns the mode on without the flag, so a screen reader can set
 * it once in its own environment. The flag is never disabled: NO_COLOR does
 * not turn accessibility off, because the text words carry the severity.
 */
function parseAccessibleFlag(): AccessibleSetting {
  const enabled =
    process.env.ACCESSIBLE === '1' ||
    process.env.ACCESSIBLE === 'true' ||
    process.env.ACCESSIBLE === 'yes';
  return { enabled };
}

function requireValue(argv: string[], index: number, flag: string): string {
  const value = argv[index];
  if (value === undefined || value.startsWith('-')) {
    throw new Error(`${flag} expects a value.`);
  }
  return value;
}

function isFormat(value: string): value is Format {
  return (
    value === 'text' ||
    value === 'json' ||
    value === 'ndjson' ||
    value === 'sarif' ||
    value === 'github' ||
    value === 'junit' ||
    value === 'html' ||
    value === 'checkstyle' ||
    value === 'markdown' ||
    value === 'unix' ||
    value === 'table-json' ||
    value === 'syslog' ||
    value === 'journald' ||
    value === 'columnar' ||
    value === 'csv' ||
    value === 'compliance-matrix'
  );
}

/** Expands a file or directory into the YAML manifests the auditor should read. */
async function manifestFiles(path: string): Promise<string[]> {
  const info = await stat(path);
  if (info.isFile()) return [path];
  if (!info.isDirectory()) return [];

  const entries = await readdir(path, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));

  const files: string[] = [];
  for (const entry of entries) {
    const child = join(path, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await manifestFiles(child)));
    } else if (entry.isFile() && /\.ya?ml$/i.test(entry.name)) {
      files.push(child);
    }
  }
  return files;
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * Decides whether the text reporter emits ANSI colour.
 *
 * Follows the NO_COLOR standard (https://no-color.org): any non-empty NO_COLOR
 * value disables colour, whatever it contains, and an empty value counts as
 * unset. FORCE_COLOR is honoured next, and TTY detection is the fallback.
 *
 * An explicit `--color` or `--no-color` is resolved by `main` before this is
 * consulted, so the flag always wins — that is the only thing that overrides
 * NO_COLOR.
 */
function shouldUseColor(): boolean {
  const noColor = process.env.NO_COLOR;
  if (noColor !== undefined && noColor !== '') return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') return true;
  return process.stdout.isTTY === true;
}

function message(error: unknown): string {
  if (error instanceof Error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      const path = (error as NodeJS.ErrnoException).path ?? DEFAULT_PATH;
      return `Could not find ${path}. Pass a path, or use --domain to check a live site.`;
    }
    if (code === 'EISDIR') {
      const path = (error as NodeJS.ErrnoException).path ?? '';
      return `${path} is a directory. Point at the file, e.g. ${basename(path)}/stellar.toml.`;
    }
    return error.message;
  }
  return String(error);
}

/**
 * Runs a plugin inside the WASI capability sandbox.
 *
 * Anything the sandbox denies is reported even though the guest saw only an
 * errno: a probe for the host filesystem is worth failing the build over, and
 * the exit code says so (`1`) rather than hiding it in the output.
 */
async function runSandboxedPlugin(path: string, fuel: number | undefined): Promise<number> {
  const bytes = new Uint8Array(await readFile(path));
  const runner = new WasiSandboxRunner(fuel === undefined ? {} : { fuel });

  try {
    const result = await runner.run(bytes);
    process.stdout.write(result.stdout);
    process.stderr.write(result.stderr);
    for (const violation of result.violations) {
      process.stderr.write(`sandbox/violation: ${violation.syscall} — ${violation.detail}\n`);
    }
    if (result.violations.length > 0) return 1;
    return result.exitCode === 0 ? 0 : 1;
  } catch (error) {
    if (error instanceof WasiSandboxError) {
      process.stderr.write(`sandbox/${error.code}: ${error.message}\n`);
      // A sandbox rejection is a plugin failure; an unreadable or malformed
      // module is a usage error, the same code as every other bad input.
      return error.code === 'fuel' || error.code === 'trap' || error.code === 'capability' ? 1 : 2;
    }
    throw error;
  }
}

const PROFILE_USAGE = `stellar-toml-lint profile-wasm-heap --wasm <file.wasm> [options]

Run a validator plugin repeatedly and report whether its memory stabilises.

OPTIONS
      --wasm <file>        Module to profile (required)
      --iterations <n>     Invocations to sample (default 1000)
      --json               Print the profile as JSON
      --svg <file>         Write the heap growth curve as SVG
`;

async function runHeapProfileCommand(argv: string[]): Promise<number> {
  let wasmPath: string | undefined;
  let iterations = 1_000;
  let json = false;
  let svg: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    switch (arg) {
      case '-h':
      case '--help':
        process.stdout.write(PROFILE_USAGE);
        return 0;
      case '--wasm':
        wasmPath = argv[++i];
        break;
      case '--iterations': {
        const value = Number(argv[++i]);
        if (!Number.isInteger(value) || value < 1) {
          process.stderr.write('--iterations expects a positive integer.\n');
          return 2;
        }
        iterations = value;
        break;
      }
      case '--json':
        json = true;
        break;
      case '--svg':
        svg = argv[++i];
        break;
      default:
        process.stderr.write(`Unknown option "${arg}".\n\n${PROFILE_USAGE}`);
        return 2;
    }
  }

  if (wasmPath === undefined) {
    process.stderr.write(`profile-wasm-heap needs --wasm <file.wasm>.\n\n${PROFILE_USAGE}`);
    return 2;
  }

  try {
    const runtime = wasmRuntime();
    const compiled = await runtime.compile(new Uint8Array(await readFile(wasmPath)));
    const pending = runtime.Module.imports(compiled);
    if (pending.length > 0) {
      throw new Error(
        `Module imports ${pending.map((entry) => `${entry.module}.${entry.name}`).join(', ')}; profile-wasm-heap runs self-contained modules only.`,
      );
    }

    const instance = await runtime.instantiate(compiled, {});
    const memory = instance.exports['memory'];
    if (!isWasmMemory(memory)) {
      throw new Error('Module exports no memory, so there is no heap to sample.');
    }

    const entry = ['run', '_start', 'main']
      .map((name) => instance.exports[name])
      .find((candidate) => typeof candidate === 'function') as (() => unknown) | undefined;
    if (entry === undefined) {
      throw new Error('Module exports no entry point. Expected run, _start, or main.');
    }

    const profiler = new WasmHeapProfiler();
    const profile = await profiler.profile(
      () => {
        entry();
      },
      () => memory.buffer.byteLength,
      iterations,
    );

    process.stdout.write(
      json ? `${JSON.stringify(profile, null, 2)}\n` : profiler.formatReport(profile),
    );
    if (svg !== undefined) await writeFile(svg, profiler.renderGrowthCurve(profile));

    return profile.leaked ? 1 : 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint monitor-sponsor --account <pubkey> [--horizon <url>] [--surge-txs <n>] [--buffer <xlm>] [--slack <url>] [--discord <url>] [--pagerduty <url>] [--pagerduty-key <key>]` */
async function monitorSponsor(argv: string[]): Promise<number> {
  let account: string | undefined;
  let horizon = DEFAULT_HORIZON_URL;
  let surgeTxs = '10000';
  let buffer = '100';
  const targets: {
    slack?: string;
    discord?: string;
    pagerduty?: string;
    pagerdutyRoutingKey?: string;
  } = {};

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === '-h' || arg === '--help') {
      process.stdout.write(
        `Usage: stellar-toml-lint monitor-sponsor --account <pubkey> [--horizon <url>] [--surge-txs <count>] [--buffer <xlm>] [--slack <url>] [--discord <url>] [--pagerduty <url>] [--pagerduty-key <key>]\n`,
      );
      return 0;
    } else if (arg === '--account') {
      account = requireValue(argv, ++i, arg);
    } else if (arg === '--horizon') {
      horizon = requireValue(argv, ++i, arg);
    } else if (arg === '--surge-txs') {
      surgeTxs = requireValue(argv, ++i, arg);
    } else if (arg === '--buffer') {
      buffer = requireValue(argv, ++i, arg);
    } else if (arg === '--slack') {
      targets.slack = requireValue(argv, ++i, arg);
    } else if (arg === '--discord') {
      targets.discord = requireValue(argv, ++i, arg);
    } else if (arg === '--pagerduty') {
      targets.pagerduty = requireValue(argv, ++i, arg);
    } else if (arg === '--pagerduty-key') {
      targets.pagerdutyRoutingKey = requireValue(argv, ++i, arg);
    } else {
      process.stderr.write(`Unknown option "${arg}".\n`);
      return 2;
    }
  }

  if (account === undefined) {
    process.stderr.write('monitor-sponsor requires --account <pubkey>.\n');
    return 2;
  }

  const surgeCount = Number.parseInt(surgeTxs, 10);
  const balanceBuffer = Number.parseFloat(buffer);
  if (!Number.isFinite(surgeCount) || surgeCount < 1) {
    process.stderr.write('--surge-txs must be a positive integer.\n');
    return 2;
  }
  if (!Number.isFinite(balanceBuffer) || balanceBuffer < 0) {
    process.stderr.write('--buffer must be a non-negative number.\n');
    return 2;
  }

  try {
    process.stdout.write(`Querying Horizon for sponsor account: ${account}...\n`);
    const watchdog = new SponsorshipPoolWatchdog({
      horizonUrl: horizon,
      balanceBufferXlm: balanceBuffer,
      targets,
    });
    const result = await watchdog.monitor(account, { surgeTransactionCount: surgeCount });

    process.stdout.write('\n--- Sponsorship Pool Watchdog Report ---\n');
    process.stdout.write(`Account ID               : ${result.state.accountId}\n`);
    process.stdout.write(`Spendable Balance (XLM)  : ${result.state.balanceXlm.toFixed(4)}\n`);
    process.stdout.write(`Sponsored Entries        : ${result.state.sponsoredEntriesCount}\n`);
    process.stdout.write(`Surge Simulation Txs     : ${result.simulation.surgeTransactionCount}\n`);
    process.stdout.write(
      `Projected Post-Surge XLM : ${result.simulation.projectedBalanceAfterSurgeXlm.toFixed(4)}\n`,
    );
    process.stdout.write(
      `Depletion Timeline (hrs) : ${result.simulation.depletionHours !== null ? result.simulation.depletionHours.toFixed(2) : 'N/A'}\n`,
    );
    process.stdout.write(`Health Status            : ${result.severity.toUpperCase()}\n`);
    process.stdout.write(`Alert Deliveries Sent    : ${result.deliveries.length}\n`);

    if (result.severity === 'critical') {
      process.stderr.write(
        '\n[!] CRITICAL: Sponsorship pool reserve is critically low or exhausted!\n',
      );
      return 1;
    }
    if (result.severity === 'warning') {
      process.stderr.write(
        '\n[!] WARNING: Sponsorship pool reserve is approaching warning threshold.\n',
      );
      return 0;
    }
    process.stdout.write('\n[✓] Sponsor account reserve is healthy.\n');
    return 0;
  } catch (error) {
    process.stderr.write(`Error monitoring sponsor account: ${message(error)}\n`);
    return 2;
  }
}

async function generateGraphqlCommand(args: string[]): Promise<number> {
  let tomlPath: string | undefined;
  let outPath: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--out' && args[i + 1]) outPath = args[++i];
    else if (!arg.startsWith('-') && !tomlPath) tomlPath = arg;
  }
  if (!tomlPath) {
    process.stderr.write(
      'Usage: stellar-toml-lint generate-graphql <stellar.toml> [--out <schema.graphql>]\n',
    );
    return 2;
  }
  const source = await readFile(tomlPath, 'utf8');
  const { parse } = await import('smol-toml');
  const doc = parse(source) as Record<string, unknown>;
  const result = generateGraphqlSchema(doc);
  if (outPath) {
    await mkdir(dirname(resolve(outPath)), { recursive: true });
    await writeFile(outPath, result, 'utf8');
    process.stdout.write(`Wrote GraphQL SDL to ${outPath}\n`);
  } else {
    process.stdout.write(result);
  }
  return 0;
}

async function generateProtoCommand(args: string[]): Promise<number> {
  let tomlPath: string | undefined;
  let packageName: string | undefined;
  let outPath: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--package' && args[i + 1]) packageName = args[++i];
    else if (arg === '--out' && args[i + 1]) outPath = args[++i];
    else if (!arg.startsWith('-') && !tomlPath) tomlPath = arg;
  }
  let doc: Record<string, unknown> = {};
  if (tomlPath) {
    const source = await readFile(tomlPath, 'utf8');
    const { parse } = await import('smol-toml');
    doc = parse(source) as Record<string, unknown>;
  }
  const result = generateProtobuf(doc, packageName);
  if (outPath) {
    await mkdir(dirname(resolve(outPath)), { recursive: true });
    await writeFile(outPath, result, 'utf8');
    process.stdout.write(`Wrote Protobuf definition to ${outPath}\n`);
  } else {
    process.stdout.write(result);
  }
  return 0;
}

async function generateSdkCommand(args: string[]): Promise<number> {
  let tomlPath: string | undefined;
  let lang = 'ts';
  let outPath: string | undefined;
  let force = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--lang' && args[i + 1]) lang = args[++i]!;
    else if (arg === '--out' && args[i + 1]) outPath = args[++i];
    else if (arg === '--force') force = true;
    else if (!arg.startsWith('-') && !tomlPath) tomlPath = arg;
  }
  if (!tomlPath) {
    process.stderr.write(
      'Usage: stellar-toml-lint generate-sdk <stellar.toml> --lang ts|go|rust|python [--out <file>] [--force]\n',
    );
    return 2;
  }
  const source = await readFile(tomlPath, 'utf8');
  const { parse } = await import('smol-toml');
  const doc = parse(source) as Record<string, unknown>;
  let result: string;
  try {
    result = generateSdkStubs(doc, lang, force);
  } catch (e) {
    process.stderr.write(`${(e as Error).message}\n`);
    return 1;
  }
  if (outPath) {
    await mkdir(dirname(resolve(outPath)), { recursive: true });
    await writeFile(outPath, result, 'utf8');
    process.stdout.write(`Wrote ${lang} SDK stubs to ${outPath}\n`);
  } else {
    process.stdout.write(result);
  }
  return 0;
}

async function generateAsyncapiCommand(args: string[]): Promise<number> {
  let tomlPath: string | undefined;
  let format: 'yaml' | 'json' = 'yaml';
  let outPath: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--format' && args[i + 1]) {
      const v = args[++i]!;
      if (v === 'json' || v === 'yaml') format = v;
    } else if (arg === '--out' && args[i + 1]) outPath = args[++i];
    else if (!arg.startsWith('-') && !tomlPath) tomlPath = arg;
  }
  if (!tomlPath) {
    process.stderr.write(
      'Usage: stellar-toml-lint generate-asyncapi <stellar.toml> [--format json|yaml] [--out <file>]\n',
    );
    return 2;
  }
  const source = await readFile(tomlPath, 'utf8');
  const { parse } = await import('smol-toml');
  const doc = parse(source) as Record<string, unknown>;
  const result = generateAsyncApi(doc, format);
  if (outPath) {
    await mkdir(dirname(resolve(outPath)), { recursive: true });
    await writeFile(outPath, result, 'utf8');
    process.stdout.write(`Wrote AsyncAPI (${format}) to ${outPath}\n`);
  } else {
    process.stdout.write(result);
  }
  return 0;
}

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error: unknown) => {
    process.stderr.write(`Unexpected failure: ${message(error)}\n`);
    process.exitCode = 2;
  });

async function watchFiles(
  paths: string[],
  cli: Cli,
  color: boolean,
  runLint: (cli: Cli, color: boolean) => Promise<number>,
) {
  await runLint(cli, color);

  for (const path of paths) {
    if (path === '-') continue; // can't watch stdin
    let timer: NodeJS.Timeout | null = null;
    try {
      const watcher = watch(path, () => {
        if (timer) clearTimeout(timer);
        timer = setTimeout(async () => {
          timer = null;
          if (process.stdout.isTTY) process.stdout.write('\x1Bc');
          await runLint(cli, color);
        }, 100);
      });
      watcher.on('error', (error) => {
        process.stderr.write(`Warning: Watcher error on ${path}: ${error.message}\n`);
      });
    } catch (error) {
      const e = error as Error;
      process.stderr.write(`Warning: Could not watch ${path}: ${e.message}\n`);
    }
  }

  // Wait indefinitely, exit on SIGINT
  return new Promise<number>(() => {
    process.on('SIGINT', () => process.exit(0));
  });
}

async function forensicsCommand(args: string[]): Promise<number> {
  let filePath: string | undefined;
  let dirPath: string | undefined;
  let since: string | undefined;
  let format: TimelineFormat = 'table';

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--file' && i + 1 < args.length) {
      filePath = args[++i];
    } else if (arg === '--dir' && i + 1 < args.length) {
      dirPath = args[++i];
    } else if (arg === '--since' && i + 1 < args.length) {
      since = args[++i];
    } else if (arg === '--format' && i + 1 < args.length) {
      const next = args[++i];
      if (next !== 'table' && next !== 'markdown' && next !== 'json') {
        process.stderr.write(`Unsupported format "${next}". Expected table, markdown, or json.\n`);
        return 2;
      }
      format = next;
    } else if (arg === '--json') {
      format = 'json';
    } else {
      process.stderr.write(
        `Unknown option ${arg} for forensics\nUsage: stellar-toml-lint forensics --file <stellar.toml> [--dir <snapshots-dir>] [--since <date>] [--format table|markdown|json]\n`,
      );
      return 2;
    }
  }

  if (!filePath && !dirPath) {
    process.stderr.write('Missing --file <stellar.toml> or --dir <snapshots-dir> for forensics.\n');
    return 2;
  }

  try {
    const forensics = new TomlTimelineForensics();
    const report = dirPath
      ? forensics.analyzeArchiveDirectory(dirPath)
      : forensics.analyzeGitHistory(filePath!, { since });
    process.stdout.write(forensics.formatReport(report, format));
    return report.silentSwapCount > 0 ? 1 : 0;
  } catch (err) {
    process.stderr.write(`Forensics error: ${message(err)}\n`);
    return 2;
  }
}

async function aggregatePrivateCommand(args: string[]): Promise<number> {
  let inputPath: string | undefined;
  let epsilon = 1.0;
  let delta = 1e-5;
  let seed: number | undefined;
  let format: 'json' | 'text' = 'json';

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--input' && i + 1 < args.length) {
      inputPath = args[++i];
    } else if (arg === '--epsilon' && i + 1 < args.length) {
      epsilon = Number(args[++i]);
    } else if (arg === '--delta' && i + 1 < args.length) {
      delta = Number(args[++i]);
    } else if (arg === '--seed' && i + 1 < args.length) {
      seed = Number(args[++i]);
    } else if (arg === '--format' && i + 1 < args.length) {
      const next = args[++i];
      if (next !== 'json' && next !== 'text') {
        process.stderr.write(`Unsupported format "${next}". Expected json or text.\n`);
        return 2;
      }
      format = next;
    } else {
      process.stderr.write(
        `Unknown option ${arg} for aggregate-private\nUsage: stellar-toml-lint aggregate-private --input <batch.json> --epsilon <number> [--delta <number>] [--seed <number>] [--format json|text]\n`,
      );
      return 2;
    }
  }

  if (!inputPath) {
    process.stderr.write('Missing --input <batch.json> for aggregate-private.\n');
    return 2;
  }

  try {
    const raw = await readFile(resolve(inputPath), 'utf8');
    const parsed: unknown = JSON.parse(raw);
    const records: AnchorTelemetryRecord[] = Array.isArray(parsed)
      ? (parsed as AnchorTelemetryRecord[])
      : typeof parsed === 'object' &&
          parsed !== null &&
          Array.isArray((parsed as { records?: unknown }).records)
        ? (parsed as { records: AnchorTelemetryRecord[] }).records
        : [];

    const aggregator = new DifferentialPrivacyAggregator({ epsilon, delta, seed });
    const report = aggregator.aggregateBatch(records);
    if (format === 'text') {
      process.stdout.write(formatPrivateReportText(report));
    } else {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    }
    return 0;
  } catch (err) {
    process.stderr.write(`Aggregate-private error: ${message(err)}\n`);
    return 2;
  }
}

async function runHistorySubcommand(argv: string[]): Promise<number> {
  const action = argv[0];
  const rest = argv.slice(1);
  const args = parseSubcommandArgs(rest, [
    '--domain',
    '--db',
    '--window',
    '--retain-days',
    '--format',
    '--file',
  ]);
  const dbPath = args.values.get('--db') ?? join(process.cwd(), '.stellar-toml-audit.db');
  const format = args.values.get('--format') ?? 'text';
  const warehouse = new AuditHistoryWarehouse({ dbPath });
  await warehouse.init();

  try {
    if (action === 'record') {
      const file = args.values.get('--file') ?? args.positionals[0] ?? DEFAULT_PATH;
      const domain = args.values.get('--domain') ?? basename(file);
      const content = await readFile(file, 'utf8');
      const result = lint(content, { domain });
      const snapshot = warehouse.recordRun({ domain, file, content, result });
      if (format === 'json') {
        process.stdout.write(`${JSON.stringify(snapshot, null, 2)}\n`);
      } else {
        process.stdout.write(
          `Recorded run #${snapshot.id} for ${snapshot.domain} (score: ${snapshot.readinessScore}, errors: ${snapshot.errorCount}, warnings: ${snapshot.warningCount})\n`,
        );
      }
      return 0;
    }

    if (action === 'trend') {
      const domain = args.values.get('--domain');
      if (!domain) throw new Error('history trend requires --domain <domain>.');
      const rawWindow = args.values.get('--window') ?? '30d';
      const windowVal: TrendWindow =
        rawWindow === '7d' || rawWindow === '30d' || rawWindow === '90d'
          ? rawWindow
          : Number(rawWindow);
      const trend = warehouse.getScoreTrend(domain, windowVal);
      const regression = warehouse.detectRegression(domain);
      if (format === 'json') {
        process.stdout.write(`${JSON.stringify({ trend, regression }, null, 2)}\n`);
      } else {
        process.stdout.write(renderTrendText(trend, regression));
      }
      return regression.detected ? 1 : 0;
    }

    if (action === 'prune') {
      const retainDays = Number(args.values.get('--retain-days') ?? '90');
      const deleted = warehouse.prune(retainDays);
      if (format === 'json') {
        process.stdout.write(`${JSON.stringify({ deleted, retainDays }, null, 2)}\n`);
      } else {
        process.stdout.write(`Pruned ${deleted} audit run(s) older than ${retainDays} day(s).\n`);
      }
      return 0;
    }

    throw new Error(`Unknown history action "${action ?? ''}". Expected record, trend, or prune.`);
  } finally {
    warehouse.close();
  }
}

async function runExportDdlSubcommand(argv: string[]): Promise<number> {
  const args = parseSubcommandArgs(argv, ['--dialect']);
  const dialect = (args.values.get('--dialect') ?? 'duckdb') as SqlDialect;
  const exporter = new ColumnarAnalyticsExporter();
  process.stdout.write(exporter.generateDdl(dialect));
  return 0;
}

async function runLeaderboardSubcommand(argv: string[]): Promise<number> {
  const args = parseSubcommandArgs(argv, ['--input', '--format', '--policy']);
  const inputPath = args.values.get('--input');
  if (!inputPath) {
    throw new Error('leaderboard requires --input <batch-results.json>.');
  }
  const format = args.values.get('--format') ?? 'md';
  const raw = JSON.parse(await readFile(inputPath, 'utf8')) as AnchorBatchInput[];

  let weights: Partial<PillarWeights> | undefined;
  const policyPath = args.values.get('--policy');
  if (policyPath) {
    const policy = JSON.parse(await readFile(policyPath, 'utf8')) as {
      weights?: Partial<PillarWeights>;
    };
    weights = policy.weights;
  }

  const aggregator = new EcosystemLeaderboardAggregator({ weights });
  const report = aggregator.aggregate(raw);

  if (format === 'json') {
    process.stdout.write(aggregator.renderJson(report));
  } else if (format === 'html') {
    process.stdout.write(aggregator.renderHtml(report));
  } else {
    process.stdout.write(aggregator.renderMarkdown(report));
  }
  return 0;
}

async function runAttestSubcommand(argv: string[]): Promise<number> {
  const action = argv[0];
  const rest = argv.slice(1);
  const engine = new SignedAttestationEngine();

  if (action === 'sign') {
    const args = parseSubcommandArgs(rest, [
      '--file',
      '--key-file',
      '--domain',
      '--preset',
      '--ttl',
      '--format',
    ]);
    const file = args.values.get('--file') ?? args.positionals[0] ?? DEFAULT_PATH;
    const keyFile = args.values.get('--key-file');
    const envKey = process.env.STELLAR_TOML_LINT_ATTEST_KEY;
    const privateKey = keyFile ? await readFile(keyFile, 'utf8') : envKey;
    if (!privateKey) {
      throw new Error(
        'attest sign requires a signing key via STELLAR_TOML_LINT_ATTEST_KEY env var or --key-file <path>.',
      );
    }

    const tomlContent = await readFile(file, 'utf8');
    const domain = args.values.get('--domain') ?? basename(file);
    const preset = args.values.get('--preset') ?? 'default';
    const ttlSeconds = args.values.get('--ttl') ? Number(args.values.get('--ttl')) : undefined;
    const result = lint(tomlContent, { domain });
    const errorCount = result.diagnostics.filter((d) => d.severity === 'error').length;
    const warningCount = result.diagnostics.filter((d) => d.severity === 'warning').length;

    const receipt = engine.sign({
      tomlContent,
      linterVersion: VERSION,
      preset,
      passed: result.ok,
      errorCount,
      warningCount,
      subjectDomain: domain,
      ttlSeconds,
      privateKey,
    });

    const format = args.values.get('--format') ?? 'json';
    if (format === 'text') {
      process.stdout.write(`${receipt.jws}\n`);
    } else {
      process.stdout.write(`${JSON.stringify(receipt, null, 2)}\n`);
    }
    return 0;
  }

  if (action === 'verify') {
    const args = parseSubcommandArgs(rest, ['--receipt', '--file', '--pubkey', '--format']);
    const receiptArg = args.values.get('--receipt');
    const file = args.values.get('--file');
    const pubkeyArg = args.values.get('--pubkey');
    if (!receiptArg || !file || !pubkeyArg) {
      throw new Error(
        'attest verify requires --receipt <jws>, --file <stellar.toml>, and --pubkey <key>.',
      );
    }

    let jws = receiptArg;
    if (!receiptArg.includes('.')) {
      jws = (await readFile(receiptArg, 'utf8')).trim();
    }
    let publicKey = pubkeyArg;
    if (
      !pubkeyArg.startsWith('G') &&
      !pubkeyArg.startsWith('-----BEGIN') &&
      !pubkeyArg.startsWith('{')
    ) {
      publicKey = (await readFile(pubkeyArg, 'utf8')).trim();
    }

    const tomlContent = await readFile(file, 'utf8');
    const verification = engine.verify({ jws, tomlContent, publicKey });
    const format = args.values.get('--format') ?? 'json';
    if (format === 'text') {
      process.stdout.write(
        verification.valid
          ? `VALID attestation for ${verification.payload?.subjectDomain}\n`
          : `INVALID attestation: ${verification.reason}\n`,
      );
    } else {
      process.stdout.write(`${JSON.stringify(verification, null, 2)}\n`);
    }
    return verification.valid ? 0 : 1;
  }

  throw new Error(`Unknown attest action "${action ?? ''}". Expected sign or verify.`);
}

async function generateTerraformCommand(args: string[]): Promise<number> {
  let tomlPath: string | undefined;
  let provider: TerraformCloudProvider = 'aws';
  let outPath: string | undefined;
  let domain: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--provider' && args[i + 1]) {
      const val = args[++i]!;
      if (val !== 'aws' && val !== 'cloudflare' && val !== 'gcp') {
        process.stderr.write(
          `Error: Unsupported provider "${val}". Expected aws, cloudflare, or gcp.\n`,
        );
        return 2;
      }
      provider = val;
    } else if (arg === '--out' && args[i + 1]) {
      outPath = args[++i];
    } else if (arg === '--domain' && args[i + 1]) {
      domain = args[++i];
    } else if (!arg.startsWith('-') && !tomlPath) {
      tomlPath = arg;
    }
  }

  if (!tomlPath) {
    process.stderr.write(
      'Usage: stellar-toml-lint generate-terraform <stellar.toml> --provider <aws|cloudflare|gcp> [--out <file>]\n',
    );
    return 2;
  }

  const source = await readFile(tomlPath, 'utf8');
  const generator = new TerraformHclGenerator();
  const result = generator.generateFromToml(source, { provider, domain });

  if (outPath) {
    await mkdir(dirname(resolve(outPath)), { recursive: true });
    await writeFile(outPath, result.hcl, 'utf8');
    process.stdout.write(`Wrote Terraform HCL (${provider}) to ${outPath}\n`);
  } else {
    process.stdout.write(result.hcl);
  }
  return result.sanityCheck.valid ? 0 : 1;
}

async function serveRpcCommand(args: string[]): Promise<number> {
  let port = 8787;
  let host = '127.0.0.1';
  let bearerToken: string | undefined;
  let maxBodyBytes: number | undefined;
  let maxBatchSize: number | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--port' && args[i + 1]) {
      port = Number(args[++i]);
    } else if (arg === '--host' && args[i + 1]) {
      host = args[++i]!;
    } else if (arg === '--token' && args[i + 1]) {
      bearerToken = args[++i];
    } else if (arg === '--max-body-bytes' && args[i + 1]) {
      maxBodyBytes = Number(args[++i]);
    } else if (arg === '--max-batch-size' && args[i + 1]) {
      maxBatchSize = Number(args[++i]);
    }
  }

  const server = new JsonRpcLintServer({
    host,
    port,
    bearerToken,
    maxBodyBytes,
    maxBatchSize,
  });
  const bound = await server.start();
  process.stdout.write(
    `stellar-toml-lint JSON-RPC 2.0 server listening on http://${bound.host}:${bound.port}\n`,
  );

  return new Promise<number>((resolveExit) => {
    const shutdown = () => {
      void server.stop().then(() => resolveExit(0));
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
}

async function generateCollectionCommand(args: string[]): Promise<number> {
  let tomlPath: string | undefined;
  let format: CollectionFormat = 'postman';
  let outPath: string | undefined;
  let deterministic = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--format' && args[i + 1]) {
      const val = args[++i]!;
      if (val !== 'postman' && val !== 'bruno') {
        process.stderr.write(`Error: Unsupported format "${val}". Expected postman or bruno.\n`);
        return 2;
      }
      format = val;
    } else if (arg === '--out' && args[i + 1]) {
      outPath = args[++i];
    } else if (arg === '--deterministic') {
      deterministic = true;
    } else if (!arg.startsWith('-') && !tomlPath) {
      tomlPath = arg;
    }
  }

  if (!tomlPath) {
    process.stderr.write(
      'Usage: stellar-toml-lint generate-collection <stellar.toml> --format postman|bruno [--out <path>] [--deterministic]\n',
    );
    return 2;
  }

  const source = await readFile(tomlPath, 'utf8');
  const exporter = new ApiCollectionExporter();

  if (format === 'postman') {
    const collection = exporter.exportPostmanFromToml(source, { deterministic });
    const json = JSON.stringify(collection, null, 2) + '\n';
    if (outPath) {
      await mkdir(dirname(resolve(outPath)), { recursive: true });
      await writeFile(outPath, json, 'utf8');
      process.stdout.write(`Wrote Postman v2.1 collection to ${outPath}\n`);
    } else {
      process.stdout.write(json);
    }
    return 0;
  }

  const workspace = exporter.exportBrunoFromToml(source, { deterministic });
  if (outPath) {
    const files = exporter.writeBrunoWorkspace(workspace, outPath);
    process.stdout.write(`Wrote ${files.length} Bruno workspace files to ${outPath}\n`);
  } else {
    process.stdout.write(JSON.stringify(workspace, null, 2) + '\n');
  }
  return 0;
}

async function verifyDeepLinksCommand(args: string[]): Promise<number> {
  let domain: string | undefined;
  let asJson = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--domain' && args[i + 1]) {
      domain = args[++i];
    } else if (arg === '--json') {
      asJson = true;
    }
  }

  if (!domain) {
    process.stderr.write('Usage: stellar-toml-lint verify-deeplinks --domain <domain> [--json]\n');
    return 2;
  }

  const verifier = new MobileDeepLinkVerifier();
  const result = await verifier.verify(domain);

  if (asJson) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  } else {
    process.stdout.write(
      `Deep-link verification for ${result.domain}: ${result.valid ? 'PASS' : 'FAIL'}\n`,
    );
    process.stdout.write(
      `  Android (${result.android.url}): ${result.android.valid ? 'OK' : 'FAIL'}\n`,
    );
    process.stdout.write(`  iOS     (${result.ios.url}): ${result.ios.valid ? 'OK' : 'FAIL'}\n`);
    for (const d of result.diagnostics) {
      process.stdout.write(
        `  [${d.severity.toUpperCase()}] (${d.platform}) ${d.code}: ${d.message}\n`,
      );
    }
  }

  return result.valid ? 0 : 1;
}

async function runSpecMatrixSubcommand(argv: string[]): Promise<number> {
  const args = parseSubcommandArgs(argv, ['--compare', '--check', '--format']);
  const format = args.values.get('--format') ?? 'text';
  if (format !== 'text' && format !== 'json' && format !== 'markdown') {
    throw new Error('--format must be text, json or markdown.');
  }
  const checker = new Sep1VersionMatrixChecker();
  const compare = args.values.get('--compare');
  const checkFile = args.values.get('--check');

  const range = compare === undefined ? undefined : parseCompareRange(compare);
  const matrices = range ? [checker.compare(range.from, range.to)] : checker.transitions();

  if (checkFile === undefined) {
    process.stdout.write(
      format === 'json'
        ? `${JSON.stringify(matrices, null, 2)}\n`
        : format === 'markdown'
          ? renderMatrixMarkdown(matrices)
          : renderMatrixText(matrices),
    );
    return 0;
  }

  const source = await readFile(checkFile, 'utf8');
  const index = new SourceIndex(source);
  const check = checker.check(parseToml(source) as Record<string, unknown>, {
    locate: (path) => index.get(path),
  });
  if (format === 'json') {
    process.stdout.write(`${JSON.stringify(check, null, 2)}\n`);
  } else {
    const lines = [
      `${checkFile}: VERSION ${check.declaredVersion ?? '(missing)'}, fields in use need ${check.minimumVersion}`,
      ...check.diagnostics.map((d) => `  ${d.severity}: ${d.message} [${d.rule}]`),
    ];
    if (check.suggestedVersion !== undefined) {
      lines.push(`Suggested: VERSION="${check.suggestedVersion}"`);
    }
    process.stdout.write(`${lines.join('\n')}\n`);
  }
  return check.diagnostics.some((d) => d.severity !== 'info') ? 1 : 0;
}

async function runChaosProxySubcommand(argv: string[]): Promise<number> {
  const args = parseSubcommandArgs(argv, ['--upstream', '--config', '--port', '--seed']);
  const upstream = args.values.get('--upstream');
  const configFile = args.values.get('--config');
  if (!upstream || !configFile) {
    throw new Error('chaos-proxy requires --upstream <url> and --config <faults.json>.');
  }
  const port = Number(args.values.get('--port') ?? '0');
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error('--port expects an integer between 0 and 65535.');
  }
  const config = parseChaosConfig(JSON.parse(await readFile(configFile, 'utf8')));
  const seed = args.values.get('--seed');
  if (seed !== undefined) {
    if (!Number.isInteger(Number(seed))) throw new Error('--seed expects an integer.');
    config.seed = Number(seed);
  }

  const proxy = new HttpChaosProxy({ upstream, config });
  const bound = await proxy.start(port);
  process.stdout.write(
    `Chaos proxy listening on ${bound.url} -> ${upstream} (metrics: ${bound.url}/__chaos/metrics)\n`,
  );
  await new Promise<void>((resolveStop) => {
    const stop = (): void => resolveStop();
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
  });
  await proxy.stop();
  return 0;
}

async function runAuditZeroRttSubcommand(argv: string[]): Promise<number> {
  const args = parseSubcommandArgs(argv, ['--domain', '--format', '--timeout']);
  const domain = args.values.get('--domain') ?? args.positionals[0];
  if (!domain) throw new Error('audit-zero-rtt requires --domain <domain>.');
  const format = args.values.get('--format') ?? 'text';
  if (format !== 'text' && format !== 'json') throw new Error('--format must be text or json.');
  const timeout = args.values.get('--timeout');
  const report = await new TlsZeroRttReplayAuditor(
    timeout === undefined ? {} : { timeoutMs: Number(timeout) },
  ).audit(domain);
  process.stdout.write(
    format === 'json' ? `${JSON.stringify(report, null, 2)}\n` : renderZeroRttReport(report),
  );
  return report.diagnostics.some((d) => d.severity === 'error') ? 1 : 0;
}

/** Parses a positive integer flag value for the resilience commands. */
function positiveIntFlag(value: string, flag: string): number {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 1) {
    throw new Error(`${flag} expects a positive integer.`);
  }
  return parsed;
}

/** Shared `--format text|json` / `--json` handling for the resilience commands. */
function wantsJson(args: string[], index: number, command: string): boolean {
  const arg = args[index] as string;
  if (arg === '--json') return true;
  const format = requireValue(args, index + 1, arg);
  if (format !== 'text' && format !== 'json') {
    throw new Error(`Unknown format ${format} for ${command}.`);
  }
  return format === 'json';
}

/** `stellar-toml-lint trace-redirects --url <url> [--method GET|POST] [--max-hops <n>]` */
async function traceRedirectsCommand(args: string[]): Promise<number> {
  try {
    let url: string | undefined;
    let method: string | undefined;
    let origin: string | undefined;
    let maxHops: number | undefined;
    let timeoutMs: number | undefined;
    let credentialed = false;
    let json = false;
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--url') url = requireValue(args, ++i, arg);
      else if (arg === '--method') method = requireValue(args, ++i, arg);
      else if (arg === '--origin') origin = requireValue(args, ++i, arg);
      else if (arg === '--max-hops') maxHops = positiveIntFlag(requireValue(args, ++i, arg), arg);
      else if (arg === '--timeout') timeoutMs = positiveIntFlag(requireValue(args, ++i, arg), arg);
      else if (arg === '--authorization') credentialed = true;
      else if (arg === '--json' || arg === '--format') {
        json = wantsJson(args, i, 'trace-redirects');
        if (arg === '--format') i++;
      } else {
        process.stderr.write(`Unknown option ${arg} for trace-redirects\n`);
        return 2;
      }
    }
    if (url === undefined) {
      process.stderr.write(
        'Usage: stellar-toml-lint trace-redirects --url <url> [--method GET|POST] [--max-hops <n>] [--origin <origin>] [--authorization] [--timeout <ms>] [--format text|json]\n',
      );
      return 2;
    }
    const report = await new RedirectChainInspector({
      ...(method !== undefined ? { method } : {}),
      ...(origin !== undefined ? { origin } : {}),
      ...(maxHops !== undefined ? { maxHops } : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      credentialed,
    }).inspect(url);
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : renderRedirectTrace(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint audit-http-framing --url <url> | --file <stellar.toml>` */
async function auditHttpFramingCommand(args: string[]): Promise<number> {
  try {
    let url: string | undefined;
    let file: string | undefined;
    let maxHeaderBytes: number | undefined;
    let maxBodyBytes: number | undefined;
    let timeoutMs: number | undefined;
    let json = false;
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--url') url = requireValue(args, ++i, arg);
      else if (arg === '--file') file = requireValue(args, ++i, arg);
      else if (arg === '--max-header-bytes') {
        maxHeaderBytes = positiveIntFlag(requireValue(args, ++i, arg), arg);
      } else if (arg === '--max-body-bytes') {
        maxBodyBytes = positiveIntFlag(requireValue(args, ++i, arg), arg);
      } else if (arg === '--timeout')
        timeoutMs = positiveIntFlag(requireValue(args, ++i, arg), arg);
      else if (arg === '--json' || arg === '--format') {
        json = wantsJson(args, i, 'audit-http-framing');
        if (arg === '--format') i++;
      } else {
        process.stderr.write(`Unknown option ${arg} for audit-http-framing\n`);
        return 2;
      }
    }
    if ((url === undefined) === (file === undefined)) {
      process.stderr.write(
        'Usage: stellar-toml-lint audit-http-framing (--url <url> | --file <stellar.toml>) [--max-header-bytes <n>] [--max-body-bytes <n>] [--timeout <ms>] [--format text|json]\n',
      );
      return 2;
    }
    const verifier = new HttpFramingVerifier({
      limits: {
        ...(maxHeaderBytes !== undefined ? { maxHeaderBytes } : {}),
        ...(maxBodyBytes !== undefined ? { maxBodyBytes } : {}),
      },
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    });
    const reports =
      url !== undefined
        ? [await verifier.audit(url)]
        : await verifier.auditToml(await readFile(resolve(file as string), 'utf8'));
    process.stdout.write(
      json ? `${JSON.stringify(reports, null, 2)}\n` : renderFramingReports(reports),
    );
    return reports.every((report) => report.ok) ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint audit-compression --url <url> [--max-decompressed-bytes <n>]` */
async function auditCompressionCommand(args: string[]): Promise<number> {
  try {
    let url: string | undefined;
    let maxDecompressedBytes: number | undefined;
    let maxRatio: number | undefined;
    let timeoutMs: number | undefined;
    let json = false;
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--url') url = requireValue(args, ++i, arg);
      else if (arg === '--max-decompressed-bytes') {
        maxDecompressedBytes = positiveIntFlag(requireValue(args, ++i, arg), arg);
      } else if (arg === '--max-ratio') {
        maxRatio = positiveIntFlag(requireValue(args, ++i, arg), arg);
      } else if (arg === '--timeout')
        timeoutMs = positiveIntFlag(requireValue(args, ++i, arg), arg);
      else if (arg === '--json' || arg === '--format') {
        json = wantsJson(args, i, 'audit-compression');
        if (arg === '--format') i++;
      } else {
        process.stderr.write(`Unknown option ${arg} for audit-compression\n`);
        return 2;
      }
    }
    if (url === undefined) {
      process.stderr.write(
        'Usage: stellar-toml-lint audit-compression --url <url> [--max-decompressed-bytes <n>] [--max-ratio <n>] [--timeout <ms>] [--format text|json]\n',
      );
      return 2;
    }
    const report = await new CompressionAuditor({
      ...(maxDecompressedBytes !== undefined ? { maxDecompressedBytes } : {}),
      ...(maxRatio !== undefined ? { maxRatio } : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    }).audit(url);
    process.stdout.write(
      json ? `${JSON.stringify(report, null, 2)}\n` : renderCompressionReport(report),
    );
    return report.ok ? 0 : 1;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

/** `stellar-toml-lint rpc-pool [--rpc-pool <url1,url2,...>] [--kind horizon|soroban]` */
async function rpcPoolCommand(args: string[]): Promise<number> {
  try {
    let spec: string | undefined;
    let kind: 'horizon' | 'soroban' = 'horizon';
    let network: string | undefined;
    let path: string | undefined;
    let timeoutMs: number | undefined;
    let json = false;
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] as string;
      if (arg === '--rpc-pool') spec = requireValue(args, ++i, arg);
      else if (arg === '--kind') {
        const value = requireValue(args, ++i, arg);
        if (value !== 'horizon' && value !== 'soroban') {
          process.stderr.write(`Unknown kind ${value} for rpc-pool\n`);
          return 2;
        }
        kind = value;
      } else if (arg === '--network') network = requireValue(args, ++i, arg);
      else if (arg === '--path') path = requireValue(args, ++i, arg);
      else if (arg === '--timeout') timeoutMs = positiveIntFlag(requireValue(args, ++i, arg), arg);
      else if (arg === '--json' || arg === '--format') {
        json = wantsJson(args, i, 'rpc-pool');
        if (arg === '--format') i++;
      } else {
        process.stderr.write(`Unknown option ${arg} for rpc-pool\n`);
        return 2;
      }
    }

    // The flag wins; otherwise the pool comes from the nearest .stellartomlrc.json.
    const endpoints =
      spec !== undefined ? parseRpcPool(spec) : (await loadConfig(process.cwd())).rpcPool;
    if (endpoints === undefined) {
      process.stderr.write(
        'Usage: stellar-toml-lint rpc-pool --rpc-pool <url1,url2,...> [--kind horizon|soroban] [--network public|testnet|futurenet|<passphrase>] [--path <path>] [--timeout <ms>] [--format text|json]\n' +
          'No pool given: pass --rpc-pool or set "rpcPool" in .stellartomlrc.json.\n',
      );
      return 2;
    }

    const pool = new RpcFailoverPool({
      endpoints,
      kind,
      ...(network !== undefined ? { network } : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    });
    try {
      const parity = await pool.verifyParity();
      const response =
        kind === 'horizon'
          ? await pool.request(path ?? '/')
          : await pool.request(path ?? '', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getHealth' }),
            });
      const snapshot = pool.snapshot();
      if (json) {
        process.stdout.write(
          `${JSON.stringify(
            {
              passphrase: parity.passphrase,
              servedBy: response.endpoint,
              status: response.status,
              latencyMs: response.latencyMs,
              members: parity.members,
              snapshot,
            },
            null,
            2,
          )}\n`,
        );
      } else {
        process.stdout.write(
          `Network: ${parity.passphrase ?? '(not verified)'}\nServed by ${response.endpoint}: HTTP ${response.status} in ${response.latencyMs}ms\n${renderPoolSnapshot(snapshot)}`,
        );
      }
      return response.ok ? 0 : 1;
    } catch (error) {
      if (error instanceof NetworkMismatchError || error instanceof RpcPoolExhaustedError) {
        process.stderr.write(`${error.name}: ${error.message}\n`);
        return 1;
      }
      throw error;
    }
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

async function initCommand(args: string[]): Promise<number> {
  let profile: string | undefined;
  let nonInteractive = false;
  let answersFile: string | undefined;
  let outputPath = 'stellar.toml';
  let force = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(
        'Usage: stellar-toml-lint init [--profile <anchor-sep24|anchor-sep31|validator|soroban-issuer>] [--non-interactive] [--answers <file.json>] [--out <path>] [--force]\n',
      );
      return 0;
    }
    if (arg === '--profile') {
      profile = requireValue(args, ++i, arg);
    } else if (arg === '--non-interactive') {
      nonInteractive = true;
    } else if (arg === '--answers') {
      answersFile = requireValue(args, ++i, arg);
    } else if (arg === '--out' || arg === '-o') {
      outputPath = requireValue(args, ++i, arg);
    } else if (arg === '--force') {
      force = true;
    } else {
      process.stderr.write(`Unknown option for init: ${arg}\n`);
      return 2;
    }
  }

  if (profile !== undefined && !isWizardProfile(profile)) {
    process.stderr.write(
      `Invalid profile "${profile}". Expected one of: ${WIZARD_PROFILES.join(', ')}.\n`,
    );
    return 2;
  }

  try {
    const wizard = new TomlInitWizard();
    const res = await wizard.run({
      ...(profile !== undefined ? { profile } : {}),
      nonInteractive,
      ...(answersFile !== undefined ? { answersFile } : {}),
      outputPath,
      force,
    });
    process.stdout.write(`Generated ${res.profile} stellar.toml at ${res.outputPath}\n`);
    return 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

async function generateDashboardsCommand(args: string[]): Promise<number> {
  let tomlPath: string | undefined;
  let target: string | undefined;
  let outPath: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(
        'Usage: stellar-toml-lint generate-dashboards <stellar.toml> --target <grafana|datadog|otel-collector> [--out <path>]\n',
      );
      return 0;
    }
    if (arg === '--target') {
      target = requireValue(args, ++i, arg);
    } else if (arg === '--out' || arg === '-o') {
      outPath = requireValue(args, ++i, arg);
    } else if (!arg.startsWith('-') && tomlPath === undefined) {
      tomlPath = arg;
    } else {
      process.stderr.write(`Unknown option for generate-dashboards: ${arg}\n`);
      return 2;
    }
  }

  if (!tomlPath) {
    process.stderr.write('Missing required <stellar.toml> path for generate-dashboards.\n');
    return 2;
  }
  if (!target || !isDashboardTarget(target)) {
    process.stderr.write(
      `Invalid or missing --target. Expected one of: ${DASHBOARD_TARGETS.join(', ')}.\n`,
    );
    return 2;
  }

  try {
    const raw = await readFile(tomlPath, 'utf8');
    const generator = new ObservabilityDashboardGenerator();
    const rendered = generator.generate(raw, target);
    if (outPath) {
      await mkdir(dirname(outPath), { recursive: true });
      await writeFile(outPath, rendered, 'utf8');
      process.stdout.write(`Wrote ${target} dashboard artifact to ${outPath}\n`);
    } else {
      process.stdout.write(rendered);
    }
    return 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}

async function exportSchemaCommand(args: string[]): Promise<number> {
  let format: string | undefined;
  let outPath: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(
        'Usage: stellar-toml-lint export-schema --format <cue|dhall> [--out <path>]\n',
      );
      return 0;
    }
    if (arg === '--format') {
      format = requireValue(args, ++i, arg);
    } else if (arg === '--out' || arg === '-o') {
      outPath = requireValue(args, ++i, arg);
    } else {
      process.stderr.write(`Unknown option for export-schema: ${arg}\n`);
      return 2;
    }
  }

  if (!format || !isSchemaFormat(format)) {
    process.stderr.write(
      `Invalid or missing --format. Expected one of: ${SCHEMA_FORMATS.join(', ')}.\n`,
    );
    return 2;
  }

  try {
    const exporter = new TypedConfigSchemaExporter();
    if (outPath) {
      const files = await exporter.writeToDisk(format, outPath);
      process.stdout.write(`Exported ${format} schema to ${files.join(', ')}\n`);
    } else if (format === 'cue') {
      process.stdout.write(exporter.exportCue());
    } else {
      process.stdout.write(`${JSON.stringify(exporter.exportDhall(), null, 2)}\n`);
    }
    return 0;
  } catch (error) {
    process.stderr.write(`${message(error)}\n`);
    return 2;
  }
}
