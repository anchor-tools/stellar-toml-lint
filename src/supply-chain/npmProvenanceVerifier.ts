/**
 * Verifies the npm provenance of a plugin or rule pack before it is loaded.
 *
 * `npm publish --provenance` attaches a Sigstore bundle to the package: a DSSE
 * envelope holding a SLSA provenance statement, signed with a short-lived
 * Fulcio certificate issued to the GitHub Actions workflow that built it, and
 * recorded in the Rekor transparency log. This module checks every link of
 * that chain with `node:crypto` alone, so no `cosign` binary is needed:
 *
 * - the certificate chains to a Fulcio authority in the trusted root and was
 *   valid when Rekor recorded the entry;
 * - the DSSE signature over the statement verifies with that certificate;
 * - Rekor's signed entry timestamp vouches for the entry and its time;
 * - the RFC 6962 inclusion proof hashes the entry up to the root of the signed
 *   tree head checkpoint, and the checkpoint is signed by the same log;
 * - the statement names the expected package, version and SHA-512 digest;
 * - the workflow in the statement matches the one in the certificate, and the
 *   source repository is on the allowlist.
 */
import {
  createHash,
  createPublicKey,
  timingSafeEqual,
  verify as verifySignature,
  X509Certificate,
  type KeyObject,
} from 'node:crypto';
import { dssePae } from '../gitops/slsaVerifier.js';
import { printable } from './printable.js';
import { SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT } from './sigstoreTrustedRoot.js';

export const SLSA_PROVENANCE_V1 = 'https://slsa.dev/provenance/v1';
export const IN_TOTO_STATEMENT_V1 = 'https://in-toto.io/Statement/v1';
export const IN_TOTO_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
export const GITHUB_ACTIONS_ISSUER = 'https://token.actions.githubusercontent.com';
const BUNDLE_MEDIA_TYPE = 'application/vnd.dev.sigstore.bundle';
const CODE_SIGNING = '1.3.6.1.5.5.7.3.3';
const FULCIO = '1.3.6.1.4.1.57264.1';

/** Fulcio certificate extensions, by the last arc of their OID. */
export const FULCIO_EXTENSIONS = {
  issuerV1: `${FULCIO}.1`,
  issuer: `${FULCIO}.8`,
  buildSignerUri: `${FULCIO}.9`,
  sourceRepositoryUri: `${FULCIO}.12`,
  sourceRepositoryDigest: `${FULCIO}.13`,
  sourceRepositoryRef: `${FULCIO}.14`,
  buildConfigUri: `${FULCIO}.18`,
} as const;

/** A Rekor log the trusted root lists. */
export interface SigstoreTrustedLog {
  baseUrl: string;
  keyId: Buffer;
  key: KeyObject;
  start: number;
  end?: number;
}

/** A Fulcio authority: its chain from the issuing certificate up to the root. */
export interface SigstoreAuthority {
  uri: string;
  chain: X509Certificate[];
  start: number;
  end?: number;
}

export interface SigstoreTrustedRoot {
  logs: SigstoreTrustedLog[];
  authorities: SigstoreAuthority[];
}

export interface NpmProvenanceVerifierOptions {
  /**
   * Source repositories plugins may come from: exact URLs, or an owner followed
   * by `/*` (`https://github.com/anchor-tools/*`) for any of its repositories.
   */
  allowedRepositories: readonly string[];
  /** A Sigstore `trusted_root.json`. Defaults to the public-good instance. */
  trustedRoot?: unknown;
}

export interface NpmProvenanceExpectations {
  /** The package name, scoped names included (`@anchor-tools/rules`). */
  name?: string;
  version?: string;
  /** The SHA-512 digest of the package tarball. */
  sha512?: Buffer;
  /** The Git ref the workflow must have run on (`refs/tags/v1.2.0`). */
  ref?: string;
}

export type NpmProvenanceCheckId =
  | 'bundle'
  | 'timestamp'
  | 'inclusion-proof'
  | 'checkpoint'
  | 'certificate'
  | 'signature'
  | 'tlog-entry'
  | 'subject'
  | 'digest'
  | 'source'
  | 'policy';

export interface NpmProvenanceCheck {
  id: NpmProvenanceCheckId;
  ok: boolean;
  message: string;
}

export interface NpmProvenanceReport {
  ok: boolean;
  package?: string;
  version?: string;
  repository?: string;
  workflow?: string;
  ref?: string;
  commit?: string;
  log?: string;
  logIndex?: number;
  integratedTime?: string;
  checks: NpmProvenanceCheck[];
}

interface InclusionProof {
  logIndex: bigint;
  treeSize: bigint;
  rootHash: Buffer;
  hashes: Buffer[];
  checkpoint: string;
}

interface TlogEntry {
  logIndex: number;
  logId: Buffer;
  kind: string;
  version: string;
  integratedTime: number;
  body: Buffer;
  bodyBase64: string;
  signedEntryTimestamp?: Buffer;
  inclusionProof?: InclusionProof;
}

interface Workflow {
  repository: string;
  ref: string;
  path: string;
}

interface Statement {
  subject: { name: string; version: string; sha512: string };
  workflow: Workflow;
  commit?: string;
}

interface Bundle {
  certificate: X509Certificate;
  extensions: Map<string, string>;
  payload: Buffer;
  payloadType: string;
  signatures: Buffer[];
  entry: TlogEntry;
  statement: Statement;
}

class ProvenanceError extends Error {}

const fail = (message: string): never => {
  throw new ProvenanceError(message);
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

function record(value: unknown, what: string): Record<string, unknown> {
  return isRecord(value) ? value : fail(`${what} must be an object`);
}

function text(value: unknown, what: string): string {
  return typeof value === 'string' && value !== '' ? value : fail(`${what} must be a string`);
}

function base64(value: unknown, what: string): Buffer {
  const encoded = text(value, what);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(encoded) || encoded.length % 4 !== 0) {
    fail(`${what} is not base64`);
  }
  return Buffer.from(encoded, 'base64');
}

/** Rekor writes 64-bit integers as JSON strings; small ones may be numbers. */
function integer(value: unknown, what: string): bigint {
  const digits = typeof value === 'number' ? String(value) : value;
  if (typeof digits !== 'string' || !/^\d{1,19}$/.test(digits)) {
    fail(`${what} must be a non-negative integer`);
  }
  return BigInt(digits as string);
}

const sha256 = (...parts: Buffer[]): Buffer => {
  const hash = createHash('sha256');
  for (const part of parts) hash.update(part);
  return hash.digest();
};

const iso = (seconds: number): string => new Date(seconds * 1000).toISOString();

function parseTime(value: unknown, what: string): number {
  const time = Date.parse(text(value, what)) / 1000;
  return Number.isNaN(time) ? fail(`${what} is not a date`) : time;
}

function validity(value: unknown, what: string): { start: number; end?: number } {
  const window = record(value, what);
  return {
    start: parseTime(window['start'], `${what}.start`),
    ...(window['end'] === undefined ? {} : { end: parseTime(window['end'], `${what}.end`) }),
  };
}

const within = (window: { start: number; end?: number }, time: number): boolean =>
  time >= window.start && (window.end === undefined || time <= window.end);

/** Parses a Sigstore `trusted_root.json`. */
export function parseSigstoreTrustedRoot(input: unknown): SigstoreTrustedRoot {
  const root = record(input, 'trusted root');
  const list = (key: string): unknown[] =>
    Array.isArray(root[key])
      ? (root[key] as unknown[])
      : fail(`trusted root ${key} must be a list`);
  const logs = list('tlogs').map((value, index): SigstoreTrustedLog => {
    const log = record(value, `tlogs[${index}]`);
    const publicKey = record(log['publicKey'], `tlogs[${index}].publicKey`);
    return {
      baseUrl: text(log['baseUrl'], `tlogs[${index}].baseUrl`),
      keyId: base64(record(log['logId'], `tlogs[${index}].logId`)['keyId'], 'logId.keyId'),
      key: createPublicKey({
        key: base64(publicKey['rawBytes'], `tlogs[${index}].publicKey.rawBytes`),
        format: 'der',
        type: 'spki',
      }),
      ...validity(publicKey['validFor'], `tlogs[${index}].publicKey.validFor`),
    };
  });
  const authorities = list('certificateAuthorities').map((value, index): SigstoreAuthority => {
    const authority = record(value, `certificateAuthorities[${index}]`);
    const certificates = record(authority['certChain'], 'certChain')['certificates'];
    if (!Array.isArray(certificates) || certificates.length === 0) {
      fail(`certificateAuthorities[${index}] has no certificates`);
    }
    return {
      uri: text(authority['uri'], `certificateAuthorities[${index}].uri`),
      chain: (certificates as unknown[]).map(
        (cert) => new X509Certificate(base64(record(cert, 'certificate')['rawBytes'], 'rawBytes')),
      ),
      ...validity(authority['validFor'], `certificateAuthorities[${index}].validFor`),
    };
  });
  return { logs, authorities };
}

interface DerNode {
  tag: number;
  value: Buffer;
  next: number;
}

/** Reads one DER element. Only the low tag numbers X.509 uses are supported. */
function readDer(der: Buffer, offset: number): DerNode {
  const tag = der[offset];
  let length = der[offset + 1];
  if (tag === undefined || length === undefined || (tag & 0x1f) === 0x1f) fail('bad DER element');
  let start = offset + 2;
  if ((length as number) >= 0x80) {
    const bytes = (length as number) & 0x7f;
    if (bytes === 0 || bytes > 4 || start + bytes > der.length) fail('bad DER length');
    length = der.readUIntBE(start, bytes);
    start += bytes;
  }
  const next = start + (length as number);
  if (next > der.length) fail('truncated DER element');
  return { tag: tag as number, value: der.subarray(start, next), next };
}

function derChildren(value: Buffer): DerNode[] {
  const children: DerNode[] = [];
  for (let offset = 0; offset < value.length;) {
    const child = readDer(value, offset);
    children.push(child);
    offset = child.next;
  }
  return children;
}

/** The DER content bytes of OID 1.3.6.1.4.1.57264.1, which Fulcio arcs extend. */
const FULCIO_OID = Buffer.from([0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbf, 0x30, 0x01]);

/**
 * Reads the Fulcio extensions (OID 1.3.6.1.4.1.57264.1.*) of a DER certificate.
 * Arcs 1 to 6 hold the raw string; arcs from 8 on hold a DER UTF8String.
 */
export function readFulcioExtensions(der: Buffer): Map<string, string> {
  const certificate = derChildren(readDer(der, 0).value);
  const tbs = derChildren(certificate[0]?.value ?? fail('certificate has no body'));
  const extensions = tbs.find((node) => node.tag === 0xa3);
  const found = new Map<string, string>();
  if (extensions === undefined) return found;
  for (const extension of derChildren(readDer(extensions.value, 0).value)) {
    const [id, ...rest] = derChildren(extension.value);
    const value = rest.at(-1);
    if (id?.tag !== 0x06 || value?.tag !== 0x04) fail('bad certificate extension');
    const name = (id as DerNode).value;
    const prefix = name.subarray(0, FULCIO_OID.length);
    if (name.length === FULCIO_OID.length || !prefix.equals(FULCIO_OID)) continue;
    const arc = [...name.subarray(FULCIO_OID.length)].reduce(
      (n, byte) => n * 128 + (byte & 0x7f),
      0,
    );
    const raw = (value as DerNode).value;
    found.set(`${FULCIO}.${arc}`, (arc >= 8 ? readDer(raw, 0).value : raw).toString('utf8'));
  }
  return found;
}

/** RFC 6962 leaf hash of a log entry. */
export const rfc6962LeafHash = (entry: Buffer): Buffer => sha256(Buffer.from([0]), entry);

/**
 * Recomputes the Merkle tree root from a leaf and its audit path, as RFC 9162
 * section 2.1.3.2 describes, and compares it with `rootHash`.
 */
export function verifyMerkleInclusionProof(
  leafHash: Buffer,
  index: bigint,
  treeSize: bigint,
  path: readonly Buffer[],
  rootHash: Buffer,
): boolean {
  if (index >= treeSize) return false;
  let fn = index;
  let sn = treeSize - 1n;
  let hash = leafHash;
  for (const sibling of path) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      hash = sha256(Buffer.from([1]), sibling, hash);
      while ((fn & 1n) === 0n && fn !== 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      hash = sha256(Buffer.from([1]), hash, sibling);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return sn === 0n && hash.equals(rootHash);
}

/** Verifies a signature with whichever key type signed it. */
function signedBy(key: KeyObject, data: Buffer, signature: Buffer): boolean {
  if (key.asymmetricKeyType === 'ed25519') return verifySignature(null, data, key, signature);
  if (key.asymmetricKeyType !== 'ec') fail(`${key.asymmetricKeyType} keys are not supported`);
  const curve = key.asymmetricKeyDetails?.namedCurve;
  const hash = curve === 'secp384r1' ? 'sha384' : curve === 'secp521r1' ? 'sha512' : 'sha256';
  return verifySignature(hash, data, key, signature);
}

/** Reads `pkg:npm/%40scope/name@1.2.3` into the package name and version. */
export function parseNpmPurl(purl: string): { name: string; version: string } {
  const match = /^pkg:npm\/(.+)@([^@/]+)$/.exec(purl) ?? fail(`${purl} is not an npm package URL`);
  return {
    name: decodeURIComponent((match as RegExpExecArray)[1] as string),
    version: decodeURIComponent((match as RegExpExecArray)[2] as string),
  };
}

/** Reads the SHA-512 digest out of an npm `integrity` string (`sha512-<base64>`). */
export function sha512FromIntegrity(integrity: string): Buffer {
  for (const entry of integrity.trim().split(/\s+/)) {
    const [algorithm, encoded] = entry.split('-', 2) as [string, string?];
    if (algorithm !== 'sha512' || encoded === undefined) continue;
    const digest = base64(encoded.split('?')[0], 'integrity');
    if (digest.length === 64) return digest;
  }
  return fail(`integrity "${integrity}" has no sha512 digest`);
}

/** Lowercases a repository URL and drops a trailing slash or `.git`. */
const normalizeRepository = (url: string): string =>
  url
    .trim()
    .toLowerCase()
    .replace(/\/+$/, '')
    .replace(/\.git$/, '');

/** Whether `repository` is `pattern`, or one repository of an `owner/*` pattern. */
export function repositoryAllowed(repository: string, pattern: string): boolean {
  const repo = normalizeRepository(repository);
  const want = normalizeRepository(pattern);
  if (!want.endsWith('/*')) return repo === want;
  const owner = want.slice(0, -1);
  return repo.startsWith(owner) && /^[^/]+$/.test(repo.slice(owner.length));
}

/** Picks the SLSA provenance bundle out of a registry response or a bare bundle. */
function selectBundle(input: unknown): Record<string, unknown> {
  const doc = record(input, 'attestation file');
  if (Array.isArray(doc['attestations'])) {
    const provenance = (doc['attestations'] as unknown[]).find(
      (item) => isRecord(item) && item['predicateType'] === SLSA_PROVENANCE_V1,
    );
    return record(
      (provenance as Record<string, unknown> | undefined)?.['bundle'] ??
        fail(`no attestation has the ${SLSA_PROVENANCE_V1} predicate`),
      'attestation bundle',
    );
  }
  if ('bundle' in doc) {
    if (doc['predicateType'] !== SLSA_PROVENANCE_V1) {
      fail(`attestation predicate is not ${SLSA_PROVENANCE_V1}`);
    }
    return record(doc['bundle'], 'attestation bundle');
  }
  if (!String(doc['mediaType']).startsWith(BUNDLE_MEDIA_TYPE)) {
    fail('not a Sigstore bundle or npm attestation response');
  }
  return doc;
}

function parseEntry(value: unknown): TlogEntry {
  const entry = record(value, 'tlogEntries[0]');
  const kindVersion = record(entry['kindVersion'], 'kindVersion');
  const promise = entry['inclusionPromise'];
  const proofValue = entry['inclusionProof'];
  let inclusionProof: InclusionProof | undefined;
  if (proofValue !== undefined) {
    const proof = record(proofValue, 'inclusionProof');
    const hashes = proof['hashes'];
    if (!Array.isArray(hashes)) fail('inclusionProof.hashes must be a list');
    inclusionProof = {
      logIndex: integer(proof['logIndex'], 'inclusionProof.logIndex'),
      treeSize: integer(proof['treeSize'], 'inclusionProof.treeSize'),
      rootHash: base64(proof['rootHash'], 'inclusionProof.rootHash'),
      hashes: (hashes as unknown[]).map((hash) => base64(hash, 'inclusionProof.hashes')),
      checkpoint: text(
        record(proof['checkpoint'], 'inclusionProof.checkpoint')['envelope'],
        'checkpoint.envelope',
      ),
    };
  }
  const bodyBase64 = text(entry['canonicalizedBody'], 'canonicalizedBody');
  return {
    logIndex: Number(integer(entry['logIndex'], 'logIndex')),
    logId: base64(record(entry['logId'], 'logId')['keyId'], 'logId.keyId'),
    kind: text(kindVersion['kind'], 'kindVersion.kind'),
    version: text(kindVersion['version'], 'kindVersion.version'),
    integratedTime: Number(integer(entry['integratedTime'], 'integratedTime')),
    body: base64(bodyBase64, 'canonicalizedBody'),
    bodyBase64,
    ...(promise === undefined
      ? {}
      : {
          signedEntryTimestamp: base64(
            record(promise, 'inclusionPromise')['signedEntryTimestamp'],
            'signedEntryTimestamp',
          ),
        }),
    ...(inclusionProof === undefined ? {} : { inclusionProof }),
  };
}

function parseStatement(payload: Buffer): Statement {
  let parsed: unknown;
  try {
    parsed = JSON.parse(payload.toString('utf8'));
  } catch {
    fail('the DSSE payload is not JSON');
  }
  const statement = record(parsed, 'statement');
  if (statement['_type'] !== IN_TOTO_STATEMENT_V1)
    fail(`statement _type is not ${IN_TOTO_STATEMENT_V1}`);
  if (statement['predicateType'] !== SLSA_PROVENANCE_V1) {
    fail(`statement predicateType is not ${SLSA_PROVENANCE_V1}`);
  }
  const subjects = statement['subject'];
  if (!Array.isArray(subjects) || subjects.length !== 1) fail('statement must have one subject');
  const subject = record((subjects as unknown[])[0], 'subject');
  const definition = record(
    record(statement['predicate'], 'predicate')['buildDefinition'],
    'buildDefinition',
  );
  const workflow = record(
    record(definition['externalParameters'], 'externalParameters')['workflow'],
    'externalParameters.workflow',
  );
  const dependencies = definition['resolvedDependencies'];
  const first = Array.isArray(dependencies) ? (dependencies as unknown[])[0] : undefined;
  const commit =
    isRecord(first) && isRecord(first['digest']) ? first['digest']['gitCommit'] : undefined;
  return {
    subject: {
      ...parseNpmPurl(text(subject['name'], 'subject.name')),
      sha512: text(record(subject['digest'], 'subject.digest')['sha512'], 'subject.digest.sha512'),
    },
    workflow: {
      repository: text(workflow['repository'], 'workflow.repository'),
      ref: text(workflow['ref'], 'workflow.ref'),
      path: text(workflow['path'], 'workflow.path'),
    },
    ...(typeof commit === 'string' ? { commit } : {}),
  };
}

function parseBundle(input: unknown): Bundle {
  const bundle = selectBundle(input);
  const material = record(bundle['verificationMaterial'], 'verificationMaterial');
  // Bundle v0.3 carries the leaf alone; v0.1 and v0.2 carry a chain.
  const leaf =
    material['certificate'] === undefined
      ? (
          record(material['x509CertificateChain'], 'x509CertificateChain')['certificates'] as
            unknown[] | undefined
        )?.[0]
      : material['certificate'];
  const der = base64(record(leaf, 'signing certificate')['rawBytes'], 'certificate.rawBytes');
  let certificate: X509Certificate;
  try {
    certificate = new X509Certificate(der);
  } catch {
    return fail('the signing certificate is not valid DER');
  }
  const entries = material['tlogEntries'];
  if (!Array.isArray(entries) || entries.length === 0) fail('the bundle has no Rekor entry');
  const envelope = record(bundle['dsseEnvelope'], 'dsseEnvelope');
  const signatures = envelope['signatures'];
  if (!Array.isArray(signatures)) fail('dsseEnvelope.signatures must be a list');
  const payload = base64(envelope['payload'], 'dsseEnvelope.payload');
  return {
    certificate,
    extensions: readFulcioExtensions(der),
    payload,
    payloadType: text(envelope['payloadType'], 'dsseEnvelope.payloadType'),
    signatures: (signatures as unknown[]).map((sig) =>
      base64(record(sig, 'signature')['sig'], 'sig'),
    ),
    entry: parseEntry((entries as unknown[])[0]),
    statement: parseStatement(payload),
  };
}

/** Reads a certificate that Rekor stores as base64 of its PEM text. */
function pemCertificate(value: unknown, what: string): X509Certificate {
  try {
    return new X509Certificate(base64(value, what));
  } catch (error) {
    if (error instanceof ProvenanceError) throw error;
    return fail(`${what} is not a certificate`);
  }
}

/** The leaf certificate, signature and payload hash the Rekor entry recorded. */
function recordedEntry(entry: TlogEntry): {
  cert: X509Certificate;
  sig: Buffer;
  payloadHash: string;
} {
  let body: Record<string, unknown>;
  try {
    body = record(JSON.parse(entry.body.toString('utf8')), 'entry body');
  } catch (error) {
    if (error instanceof ProvenanceError) throw error;
    return fail('the Rekor entry body is not JSON');
  }
  if (body['kind'] !== entry.kind || body['apiVersion'] !== entry.version) {
    fail('the Rekor entry body does not match its kind and version');
  }
  const spec = record(body['spec'], 'entry spec');
  const kind = `${entry.kind} ${entry.version}`;
  if (kind === 'intoto 0.0.2') {
    const content = record(spec['content'], 'spec.content');
    const signatures = record(content['envelope'], 'spec.content.envelope')['signatures'];
    if (!Array.isArray(signatures) || signatures.length !== 1)
      fail('the entry must record one signature');
    const signature = record((signatures as unknown[])[0], 'recorded signature');
    const payloadHash = record(content['payloadHash'], 'payloadHash');
    if (payloadHash['algorithm'] !== 'sha256') fail('the recorded payload hash is not SHA-256');
    return {
      cert: pemCertificate(signature['publicKey'], 'recorded publicKey'),
      // intoto 0.0.2 stores the envelope's base64 signature base64-encoded again.
      sig: base64(base64(signature['sig'], 'recorded sig').toString('utf8'), 'recorded sig'),
      payloadHash: text(payloadHash['value'], 'payloadHash.value'),
    };
  }
  if (kind === 'dsse 0.0.1') {
    const signatures = spec['signatures'];
    if (!Array.isArray(signatures) || signatures.length !== 1)
      fail('the entry must record one signature');
    const signature = record((signatures as unknown[])[0], 'recorded signature');
    const payloadHash = record(spec['payloadHash'], 'payloadHash');
    if (payloadHash['algorithm'] !== 'sha256') fail('the recorded payload hash is not SHA-256');
    return {
      cert: pemCertificate(signature['verifier'], 'recorded verifier'),
      sig: base64(signature['signature'], 'recorded signature'),
      payloadHash: text(payloadHash['value'], 'payloadHash.value'),
    };
  }
  return fail(`Rekor entries of kind ${kind} are not supported`);
}

/** A checkpoint: the signed note `origin\nsize\nroot\n` and its signature lines. */
function verifyCheckpoint(
  envelope: string,
  log: SigstoreTrustedLog,
  proof: InclusionProof,
): { origin: string; size: bigint } {
  const split = envelope.indexOf('\n\n');
  if (split < 0) fail('the checkpoint has no signature');
  const note = envelope.slice(0, split + 1);
  const [origin = '', size = '', root = ''] = note.split('\n');
  const host = new URL(log.baseUrl).host;
  if (origin !== host && !origin.startsWith(`${host} - `)) {
    fail(`the checkpoint origin "${printable(origin)}" is not ${host}`);
  }
  const signed = envelope
    .slice(split + 2)
    .split('\n')
    .filter((line) => line.startsWith(`\u2014 ${host} `))
    .map((line) => base64(line.slice(host.length + 3), 'checkpoint signature'))
    .some(
      (raw) =>
        raw.length > 4 &&
        raw.subarray(0, 4).equals(log.keyId.subarray(0, 4)) &&
        signedBy(log.key, Buffer.from(note, 'utf8'), raw.subarray(4)),
    );
  if (!signed) fail(`the checkpoint is not signed by ${host}`);
  const treeSize = integer(size, 'checkpoint tree size');
  if (treeSize !== proof.treeSize || !base64(root, 'checkpoint root').equals(proof.rootHash)) {
    fail(`the checkpoint does not commit to the proof's tree of ${proof.treeSize} entries`);
  }
  return { origin, size: treeSize };
}

export class NpmProvenanceVerifier {
  readonly #root: SigstoreTrustedRoot;
  readonly #allowed: readonly string[];

  constructor(options: NpmProvenanceVerifierOptions) {
    if (options.allowedRepositories.length === 0) {
      throw new Error('At least one allowed source repository is required.');
    }
    for (const pattern of options.allowedRepositories) {
      if (!/^https:\/\/[^/\s]+\/[^/\s]+(\/[^/\s]+)?\/?$/.test(pattern.trim())) {
        throw new Error(
          `Allowed repository "${printable(pattern)}" must be an https URL such as ` +
            'https://github.com/owner/repo or https://github.com/owner/*.',
        );
      }
    }
    this.#allowed = options.allowedRepositories;
    this.#root = parseSigstoreTrustedRoot(options.trustedRoot ?? SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT);
  }

  /**
   * Verifies an npm attestation response (`/-/npm/v1/attestations/<pkg>@<v>`),
   * one attestation from it, or a bare Sigstore bundle.
   */
  verify(input: unknown, expected: NpmProvenanceExpectations = {}): NpmProvenanceReport {
    const checks: NpmProvenanceCheck[] = [];
    const run = (id: NpmProvenanceCheckId, check: () => string): void => {
      try {
        checks.push({ id, ok: true, message: check() });
      } catch (error) {
        // Anything that stops a check, expected or not, fails it.
        checks.push({ id, ok: false, message: (error as Error).message });
      }
    };

    let bundle: Bundle | undefined;
    run('bundle', () => {
      bundle = parseBundle(input);
      return 'Sigstore bundle with a DSSE envelope, a signing certificate and a Rekor entry';
    });
    if (bundle === undefined) return { ok: false, checks };
    const { certificate, extensions, payload, payloadType, signatures, entry, statement } = bundle;
    const time = entry.integratedTime;
    const log = this.#root.logs.find((candidate) => candidate.keyId.equals(entry.logId));

    run('timestamp', () => {
      if (log === undefined) fail('the entry is not from a Rekor log in the trusted root');
      const trusted = log as SigstoreTrustedLog;
      if (entry.signedEntryTimestamp === undefined) {
        fail('the entry has no signed entry timestamp, so its time cannot be trusted');
      }
      // The signed entry timestamp covers this canonical JSON, keys sorted.
      const promise = JSON.stringify({
        body: entry.bodyBase64,
        integratedTime: entry.integratedTime,
        logID: entry.logId.toString('hex'),
        logIndex: entry.logIndex,
      });
      if (!signedBy(trusted.key, Buffer.from(promise), entry.signedEntryTimestamp as Buffer)) {
        fail(`the signed entry timestamp does not verify with ${trusted.baseUrl}`);
      }
      if (!within(trusted, time)) fail(`${trusted.baseUrl} was not trusted at ${iso(time)}`);
      return `${trusted.baseUrl} recorded entry ${entry.logIndex} at ${iso(time)}`;
    });

    run('inclusion-proof', () => {
      const proof = entry.inclusionProof ?? fail('the entry has no inclusion proof');
      const leaf = rfc6962LeafHash(entry.body);
      if (
        !verifyMerkleInclusionProof(
          leaf,
          proof.logIndex,
          proof.treeSize,
          proof.hashes,
          proof.rootHash,
        )
      ) {
        fail(`the inclusion proof does not hash up to root ${proof.rootHash.toString('base64')}`);
      }
      return (
        `entry ${proof.logIndex} hashes up to root ${proof.rootHash.toString('base64')} ` +
        `of a tree of ${proof.treeSize} entries`
      );
    });

    run('checkpoint', () => {
      const proof = entry.inclusionProof ?? fail('the entry has no inclusion proof');
      if (log === undefined) fail('the entry is not from a Rekor log in the trusted root');
      const { origin } = verifyCheckpoint(proof.checkpoint, log as SigstoreTrustedLog, proof);
      return `signed tree head from ${printable(origin)} commits to that root`;
    });

    run('certificate', () => {
      if (
        time * 1000 < Date.parse(certificate.validFrom) ||
        time * 1000 > Date.parse(certificate.validTo)
      ) {
        fail(`the certificate was not valid at ${iso(time)}`);
      }
      if (!(certificate.keyUsage ?? []).includes(CODE_SIGNING)) {
        fail('the certificate is not for code signing');
      }
      const authority = this.#root.authorities.find(
        (candidate) =>
          within(candidate, time) &&
          [certificate, ...candidate.chain].every((cert, index, chain) => {
            const issuer = chain[index + 1] ?? cert;
            return cert.checkIssued(issuer) && cert.verify(issuer.publicKey);
          }),
      );
      if (authority === undefined)
        fail('the certificate does not chain to a trusted Fulcio authority');
      return `issued by ${(authority as SigstoreAuthority).uri}, valid when signed at ${iso(time)}`;
    });

    run('signature', () => {
      if (payloadType !== IN_TOTO_PAYLOAD_TYPE) fail(`payloadType is not ${IN_TOTO_PAYLOAD_TYPE}`);
      if (signatures.length !== 1) fail('the envelope must have exactly one signature');
      const pae = dssePae(IN_TOTO_PAYLOAD_TYPE, payload);
      if (!signedBy(certificate.publicKey, pae, signatures[0] as Buffer)) {
        fail('the DSSE signature does not verify with the signing certificate');
      }
      return 'DSSE signature over the provenance statement verifies';
    });

    run('tlog-entry', () => {
      const recorded = recordedEntry(entry);
      if (recorded.payloadHash !== sha256(payload).toString('hex')) {
        fail('the Rekor entry records a different payload');
      }
      if (!recorded.sig.equals(signatures[0] ?? Buffer.alloc(0))) {
        fail('the Rekor entry records a different signature');
      }
      if (!recorded.cert.raw.equals(certificate.raw)) {
        fail('the Rekor entry records a different certificate');
      }
      return `Rekor ${entry.kind} ${entry.version} entry records this signature, payload and certificate`;
    });

    const { subject, workflow } = statement;
    run('subject', () => {
      const id = `${subject.name}@${subject.version}`;
      if (expected.name !== undefined && subject.name !== expected.name) {
        fail(`the provenance is for ${printable(id)}, not ${printable(expected.name)}`);
      }
      if (expected.version !== undefined && subject.version !== expected.version) {
        fail(`the provenance is for ${printable(id)}, not version ${printable(expected.version)}`);
      }
      return `the provenance is for ${printable(id)}`;
    });

    run('digest', () => {
      if (expected.sha512 === undefined) fail('no tarball digest to compare against');
      const want = expected.sha512 as Buffer;
      const got = /^[0-9a-f]{128}$/i.test(subject.sha512)
        ? Buffer.from(subject.sha512, 'hex')
        : fail('the subject digest is not a SHA-512 hex digest');
      if (want.length !== 64 || !timingSafeEqual(got as Buffer, want)) {
        fail('the tarball SHA-512 digest does not match the provenance subject');
      }
      return `tarball SHA-512 matches ${subject.sha512.slice(0, 16)}…`;
    });

    run('source', () => {
      const ext = (name: keyof typeof FULCIO_EXTENSIONS): string | undefined =>
        extensions.get(FULCIO_EXTENSIONS[name]);
      const issuer = ext('issuer') ?? ext('issuerV1');
      if (issuer !== GITHUB_ACTIONS_ISSUER) {
        fail(`the certificate issuer ${printable(String(issuer))} is not GitHub Actions`);
      }
      const config = `${workflow.repository}/${workflow.path}@${workflow.ref}`;
      const pairs: [string, string | undefined, string][] = [
        ['source repository', ext('sourceRepositoryUri'), workflow.repository],
        ['source ref', ext('sourceRepositoryRef'), workflow.ref],
        ['workflow', ext('buildConfigUri') ?? ext('buildSignerUri'), config],
        ...(statement.commit === undefined
          ? []
          : [
              ['commit', ext('sourceRepositoryDigest'), statement.commit] as [
                string,
                string | undefined,
                string,
              ],
            ]),
      ];
      for (const [what, inCertificate, inStatement] of pairs) {
        if (inCertificate !== inStatement) {
          fail(
            `the statement's ${what} ${printable(inStatement)} does not match the certificate's ` +
              `${printable(String(inCertificate))}`,
          );
        }
      }
      return `built by ${printable(config)}${statement.commit === undefined ? '' : ` at ${statement.commit}`}`;
    });

    run('policy', () => {
      if (!this.#allowed.some((pattern) => repositoryAllowed(workflow.repository, pattern))) {
        fail(`${printable(workflow.repository)} is not an allowed source repository`);
      }
      if (expected.ref !== undefined && workflow.ref !== expected.ref) {
        fail(`the workflow ran on ${printable(workflow.ref)}, not ${printable(expected.ref)}`);
      }
      return `${printable(workflow.repository)} is allowed`;
    });

    return {
      ok: checks.every((check) => check.ok),
      package: subject.name,
      version: subject.version,
      repository: workflow.repository,
      workflow: workflow.path,
      ref: workflow.ref,
      ...(statement.commit === undefined ? {} : { commit: statement.commit }),
      ...(log === undefined ? {} : { log: log.baseUrl }),
      logIndex: entry.logIndex,
      integratedTime: iso(time),
      checks,
    };
  }
}

export function renderNpmProvenanceReport(report: NpmProvenanceReport, source: string): string {
  const lines = [`npm provenance for ${printable(source)}`];
  if (report.package !== undefined) {
    lines.push(
      `  package: ${printable(`${report.package}@${report.version}`)}`,
      `  source: ${printable(`${report.repository} ${report.workflow}@${report.ref}`)}`,
    );
    if (report.commit !== undefined) lines.push(`  commit: ${report.commit}`);
    lines.push(
      `  rekor: ${report.log ?? 'untrusted log'} #${report.logIndex} at ${report.integratedTime}`,
    );
  }
  for (const check of report.checks) {
    lines.push(`  ${check.ok ? 'ok  ' : 'FAIL'} ${check.id}: ${check.message}`);
  }
  lines.push(report.ok ? 'VERIFIED' : 'NOT VERIFIED');
  return `${lines.join('\n')}\n`;
}
