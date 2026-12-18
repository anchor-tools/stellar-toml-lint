/**
 * Protocol Buffers v3 service definition exporter. Implements issue #742.
 */
type Doc = Record<string, unknown>;

function asArray(v: unknown): Record<string, unknown>[] {
  if (!Array.isArray(v)) return [];
  return v.filter((x): x is Record<string, unknown> => typeof x === 'object' && x !== null);
}
function str(v: unknown, fallback = ''): string {
  return typeof v === 'string' ? v : fallback;
}

export interface ToProtoJsonInput {
  messages?: { severity?: string; message?: string; file?: string; line?: number }[];
  currencies?: { code: string; issuer?: string }[];
}

export class ProtobufGenerator {
  private doc: Doc;
  private packageName: string;
  constructor(doc: Doc = {}, packageName = 'stellar.toml.lint') {
    this.doc = doc ?? {};
    this.packageName = packageName;
  }

  generate(): string {
    const currencies = asArray(this.doc.CURRENCIES);
    const lines: string[] = [];
    lines.push('syntax = "proto3";');
    lines.push('');
    lines.push(`package ${this.packageName};`);
    lines.push('');
    lines.push('option go_package = "github.com/stellar/stellar-toml-lint/pb";');
    lines.push('option java_package = "com.stellar.toml.lint";');
    lines.push('option csharp_namespace = "Stellar.Toml.Lint";');
    lines.push('');
    lines.push('service StellarTomlLintService {');
    lines.push('  rpc LintContent (LintRequest) returns (LintResponse);');
    lines.push('  rpc LintBatch (LintBatchRequest) returns (LintBatchResponse);');
    lines.push('  rpc DiffToml (DiffRequest) returns (DiffResponse);');
    lines.push('  rpc GetCapabilities (CapabilitiesRequest) returns (CapabilitiesResponse);');
    lines.push('}');
    lines.push('');
    lines.push('message LintRequest { string content = 1; string domain = 2; }');
    lines.push('message LintResponse { repeated Diagnostic diagnostics = 1; }');
    lines.push('message LintBatchRequest { repeated string contents = 1; }');
    lines.push('message LintBatchResponse { repeated LintResponse responses = 1; }');
    lines.push('message DiffRequest { string a = 1; string b = 2; }');
    lines.push('message DiffResponse { repeated Diagnostic diagnostics = 1; }');
    lines.push('message CapabilitiesRequest {}');
    lines.push('message CapabilitiesResponse { repeated string capabilities = 1; }');
    lines.push('');
    lines.push('enum Severity {');
    lines.push('  SEVERITY_UNSPECIFIED = 0;');
    lines.push('  SEVERITY_ERROR = 1;');
    lines.push('  SEVERITY_WARNING = 2;');
    lines.push('  SEVERITY_INFO = 3;');
    lines.push('}');
    lines.push('');
    lines.push('message Diagnostic {');
    lines.push('  string message = 1;');
    lines.push('  Severity severity = 2;');
    lines.push('  string file = 3;');
    lines.push('  int32 line = 4;');
    lines.push('  int32 column = 5;');
    lines.push('  reserved 6, 7;');
    lines.push('  reserved "deprecated_field";');
    lines.push('}');
    lines.push('');
    lines.push('message Currency {');
    lines.push('  string code = 1;');
    lines.push('  string issuer = 2;');
    lines.push('  string contract = 3;');
    lines.push('}');
    lines.push('');
    lines.push('message Validator {');
    lines.push('  string alias = 1;');
    lines.push('  string public_key = 2;');
    lines.push('  string host = 3;');
    lines.push('}');
    lines.push('');
    // trailing currency count comment
    lines.push(`// currencies: ${currencies.length}`);
    return lines.join('\n') + '\n';
  }

  static generate(doc: Doc, packageName?: string): string {
    return new ProtobufGenerator(doc, packageName).generate();
  }
}

export function generateProtobuf(doc: Doc, packageName?: string): string {
  return new ProtobufGenerator(doc, packageName).generate();
}

/** Proto3 JSON canonical mapping serializer. */
export function toProtoJson(report: ToProtoJsonInput): string {
  const diagnostics = (report.messages ?? []).map((m) => ({
    message: m.message ?? '',
    severity: (m.severity ?? 'SEVERITY_INFO').toUpperCase().replace(/^SEVERITY_/, 'SEVERITY_'),
    file: m.file ?? '',
    line: m.line ?? 0,
  }));
  const currencies = (report.currencies ?? []).map((c) => ({
    code: c.code,
    issuer: c.issuer ?? '',
  }));
  const obj = {
    diagnostics: diagnostics.map((d) => ({
      message: d.message,
      severity: d.severity,
      file: d.file,
      line: d.line,
    })),
    currencies,
    generatedAt: new Date(0).toISOString(),
  };
  return JSON.stringify(obj, null, 2);
}
