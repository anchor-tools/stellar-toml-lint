/**
 * Builds Sigstore provenance bundles signed by a throwaway Fulcio authority and
 * Rekor log, so tests can reach every branch of the verifier. The real npm
 * attestation in `test/fixtures/provenance` covers the public-good instance.
 */
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';

type KeyPair = { publicKey: KeyObject; privateKey: KeyObject };

const encodeLength = (length: number): Buffer => {
  if (length < 0x80) return Buffer.from([length]);
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};

/** Encodes one DER element. */
export const der = (tag: number, ...parts: Buffer[]): Buffer => {
  const value = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), encodeLength(value.length), value]);
};

const seq = (...parts: Buffer[]): Buffer => der(0x30, ...parts);

const base128 = (arc: number): number[] => {
  const bytes = [arc & 0x7f];
  for (let rest = Math.floor(arc / 128); rest > 0; rest = Math.floor(rest / 128)) {
    bytes.unshift(0x80 | (rest & 0x7f));
  }
  return bytes;
};

export const oid = (dotted: string): Buffer => {
  const [first = 0, second = 0, ...rest] = dotted.split('.').map(Number);
  return der(0x06, Buffer.from([first * 40 + second, ...rest.flatMap(base128)]));
};

const utf8 = (value: string): Buffer => der(0x0c, Buffer.from(value));

const time = (date: Date): Buffer => {
  const iso = date.toISOString().replace(/[-:T]/g, '').slice(0, 14);
  return date.getUTCFullYear() < 2050
    ? der(0x17, Buffer.from(`${iso.slice(2)}Z`))
    : der(0x18, Buffer.from(`${iso}Z`));
};

const name = (commonName: string): Buffer =>
  seq(
    der(0x31, seq(oid('2.5.4.10'), utf8('sigstore.test'))),
    der(0x31, seq(oid('2.5.4.3'), utf8(commonName))),
  );

export interface Extension {
  oid: string;
  critical?: boolean;
  value: Buffer;
}

const extension = ({ oid: id, critical, value }: Extension): Buffer =>
  seq(oid(id), ...(critical ? [der(0x01, Buffer.from([0xff]))] : []), der(0x04, value));

const signatureAlgorithm = (key: KeyObject): { alg: Buffer; hash: string | null } =>
  key.asymmetricKeyType === 'ed25519'
    ? { alg: seq(oid('1.3.101.112')), hash: null }
    : { alg: seq(oid('1.2.840.10045.4.3.2')), hash: 'sha256' };

export interface CertificateOptions {
  subject: string;
  issuer: string;
  publicKey: KeyObject;
  signingKey: KeyObject;
  notBefore: Date;
  notAfter: Date;
  extensions: Extension[];
}

let serial = 1;

/** A DER X.509 v3 certificate. */
export function certificate(options: CertificateOptions): Buffer {
  const { alg, hash } = signatureAlgorithm(options.signingKey);
  const tbs = seq(
    der(0xa0, der(0x02, Buffer.from([2]))),
    der(0x02, Buffer.from([serial++])),
    alg,
    name(options.issuer),
    seq(time(options.notBefore), time(options.notAfter)),
    name(options.subject),
    options.publicKey.export({ type: 'spki', format: 'der' }),
    der(0xa3, seq(...options.extensions.map(extension))),
  );
  const signature = sign(hash, tbs, options.signingKey);
  return seq(tbs, alg, der(0x03, Buffer.from([0]), signature));
}

const caExtensions: Extension[] = [
  { oid: '2.5.29.19', critical: true, value: seq(der(0x01, Buffer.from([0xff]))) },
  { oid: '2.5.29.15', critical: true, value: der(0x03, Buffer.from([1, 0x06])) },
];

export const FULCIO = '1.3.6.1.4.1.57264.1';

/** Fulcio extensions for a GitHub Actions workflow run. */
export function fulcioExtensions(workflow: {
  repository: string;
  ref: string;
  path: string;
  commit: string;
  issuer?: string;
}): Extension[] {
  const config = `${workflow.repository}/${workflow.path}@${workflow.ref}`;
  const issuer = workflow.issuer ?? 'https://token.actions.githubusercontent.com';
  return [
    { oid: `${FULCIO}.1`, value: Buffer.from(issuer) },
    { oid: `${FULCIO}.8`, value: utf8(issuer) },
    { oid: `${FULCIO}.9`, value: utf8(config) },
    { oid: `${FULCIO}.12`, value: utf8(workflow.repository) },
    { oid: `${FULCIO}.13`, value: utf8(workflow.commit) },
    { oid: `${FULCIO}.14`, value: utf8(workflow.ref) },
    { oid: `${FULCIO}.18`, value: utf8(config) },
  ];
}

export function leafExtensions(
  sanUri: string,
  fulcio: Extension[],
  codeSigning = true,
): Extension[] {
  return [
    { oid: '2.5.29.15', critical: true, value: der(0x03, Buffer.from([7, 0x80])) },
    ...(codeSigning ? [{ oid: '2.5.29.37', value: seq(oid('1.3.6.1.5.5.7.3.3')) }] : []),
    { oid: '2.5.29.17', critical: true, value: seq(der(0x86, Buffer.from(sanUri))) },
    // An unrelated private extension, as real Fulcio certificates carry (CT SCTs).
    { oid: '1.3.6.1.4.1.11129.2.4.99', value: der(0x04, Buffer.from('sct')) },
    ...fulcio,
  ];
}

const sha256 = (...parts: Buffer[]): Buffer => {
  const hash = createHash('sha256');
  for (const part of parts) hash.update(part);
  return hash.digest();
};

const leafHash = (entry: Buffer): Buffer => sha256(Buffer.from([0]), entry);
const nodeHash = (left: Buffer, right: Buffer): Buffer => sha256(Buffer.from([1]), left, right);

const split = (n: number): number => 2 ** Math.floor(Math.log2(n - 1));

/** RFC 6962 Merkle tree hash over leaf hashes. */
export function treeHash(leaves: Buffer[]): Buffer {
  if (leaves.length === 1) return leaves[0] as Buffer;
  const k = split(leaves.length);
  return nodeHash(treeHash(leaves.slice(0, k)), treeHash(leaves.slice(k)));
}

/** RFC 6962 audit path for leaf `m`. */
export function auditPath(m: number, leaves: Buffer[]): Buffer[] {
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  return m < k
    ? [...auditPath(m, leaves.slice(0, k)), treeHash(leaves.slice(k))]
    : [...auditPath(m - k, leaves.slice(k)), treeHash(leaves.slice(0, k))];
}

export const pemOf = (certDer: Buffer): string =>
  `-----BEGIN CERTIFICATE-----\n${certDer
    .toString('base64')
    .replace(/.{64}/g, '$&\n')
    .replace(/\n?$/, '\n')}-----END CERTIFICATE-----\n`;

export interface Pki {
  rootKey: KeyPair;
  intermediateKey: KeyPair;
  logKey: KeyPair;
  root: Buffer;
  intermediate: Buffer;
  logId: Buffer;
  trustedRoot: Record<string, unknown>;
}

const ec = (curve = 'prime256v1'): KeyPair => generateKeyPairSync('ec', { namedCurve: curve });

/** A Fulcio-like root and intermediate, a Rekor-like log, and their trusted root. */
export function makePki(options: { logKey?: KeyPair; logUrl?: string } = {}): Pki {
  const rootKey = ec();
  const intermediateKey = ec();
  const logKey = options.logKey ?? ec();
  const notBefore = new Date('2024-01-01T00:00:00Z');
  const notAfter = new Date('2034-01-01T00:00:00Z');
  const root = certificate({
    subject: 'test root',
    issuer: 'test root',
    publicKey: rootKey.publicKey,
    signingKey: rootKey.privateKey,
    notBefore,
    notAfter,
    extensions: caExtensions,
  });
  const intermediate = certificate({
    subject: 'test intermediate',
    issuer: 'test root',
    publicKey: intermediateKey.publicKey,
    signingKey: rootKey.privateKey,
    notBefore,
    notAfter,
    extensions: caExtensions,
  });
  const spki = logKey.publicKey.export({ type: 'spki', format: 'der' });
  const logId = sha256(spki);
  const trustedRoot = {
    mediaType: 'application/vnd.dev.sigstore.trustedroot+json;version=0.1',
    tlogs: [
      {
        baseUrl: options.logUrl ?? 'https://rekor.test',
        hashAlgorithm: 'SHA2_256',
        publicKey: {
          rawBytes: spki.toString('base64'),
          keyDetails: 'PKIX_ECDSA_P256_SHA_256',
          validFor: { start: '2024-01-01T00:00:00Z' },
        },
        logId: { keyId: logId.toString('base64') },
      },
    ],
    certificateAuthorities: [
      {
        subject: { organization: 'sigstore.test', commonName: 'test' },
        uri: 'https://fulcio.test',
        certChain: {
          certificates: [
            { rawBytes: intermediate.toString('base64') },
            { rawBytes: root.toString('base64') },
          ],
        },
        validFor: { start: '2024-01-01T00:00:00Z' },
      },
    ],
    ctlogs: [],
    timestampAuthorities: [],
  };
  return { rootKey, intermediateKey, logKey, root, intermediate, logId, trustedRoot };
}

export interface ProvenanceOptions {
  name?: string;
  version?: string;
  tarball?: Buffer;
  repository?: string;
  ref?: string;
  path?: string;
  commit?: string;
  /** Overrides the Fulcio extensions in the leaf certificate. */
  fulcio?: Extension[];
  leafKey?: KeyPair;
  codeSigning?: boolean;
  kind?: 'intoto' | 'dsse';
  bundleVersion?: '0.2' | '0.3';
  integratedTime?: number;
  leafValidFrom?: Date;
  treeSize?: number;
  leafIndex?: number;
  logUrl?: string;
  /** Edits the statement before it is signed. */
  statement?: (statement: Record<string, unknown>) => void;
}

export interface Provenance {
  bundle: Record<string, unknown>;
  tarball: Buffer;
  sha512: Buffer;
  leaf: Buffer;
}

/** A complete provenance bundle as `npm publish --provenance` would attach it. */
export function makeProvenance(pki: Pki, options: ProvenanceOptions = {}): Provenance {
  const pkg = options.name ?? '@anchor-tools/rules';
  const version = options.version ?? '1.2.0';
  const tarball = options.tarball ?? Buffer.from(`${pkg}@${version} tarball`);
  const sha512 = createHash('sha512').update(tarball).digest();
  const repository = options.repository ?? 'https://github.com/anchor-tools/rules';
  const ref = options.ref ?? 'refs/tags/v1.2.0';
  const path = options.path ?? '.github/workflows/release.yml';
  const commit = options.commit ?? 'a'.repeat(40);
  const integratedTime = options.integratedTime ?? 1_767_225_600; // 2026-01-01
  const leafKey = options.leafKey ?? ec();
  const validFrom = options.leafValidFrom ?? new Date((integratedTime - 60) * 1000);

  const purlName = pkg.startsWith('@') ? `%40${pkg.slice(1)}` : pkg;
  const statement: Record<string, unknown> = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: [
      { name: `pkg:npm/${purlName}@${version}`, digest: { sha512: sha512.toString('hex') } },
    ],
    predicateType: 'https://slsa.dev/provenance/v1',
    predicate: {
      buildDefinition: {
        buildType: 'https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1',
        externalParameters: { workflow: { ref, repository, path } },
        internalParameters: {},
        resolvedDependencies: [{ uri: `git+${repository}@${ref}`, digest: { gitCommit: commit } }],
      },
      runDetails: { builder: { id: 'https://github.com/actions/runner/github-hosted' } },
    },
  };
  options.statement?.(statement);
  const payload = Buffer.from(JSON.stringify(statement));
  const payloadType = 'application/vnd.in-toto+json';
  const pae = Buffer.concat([
    Buffer.from(`DSSEv1 ${payloadType.length} ${payloadType} ${payload.length} `),
    payload,
  ]);
  const signature = signWith(leafKey.privateKey, pae);

  const config = `${repository}/${path}@${ref}`;
  const leaf = certificate({
    subject: '',
    issuer: 'test intermediate',
    publicKey: leafKey.publicKey,
    signingKey: pki.intermediateKey.privateKey,
    notBefore: validFrom,
    notAfter: new Date(validFrom.getTime() + 10 * 60 * 1000),
    extensions: leafExtensions(
      config,
      options.fulcio ?? fulcioExtensions({ repository, ref, path, commit }),
      options.codeSigning ?? true,
    ),
  });
  const pem = Buffer.from(pemOf(leaf)).toString('base64');
  const payloadHash = { algorithm: 'sha256', value: sha256(payload).toString('hex') };
  const kind = options.kind ?? 'intoto';
  const body =
    kind === 'intoto'
      ? {
          apiVersion: '0.0.2',
          kind: 'intoto',
          spec: {
            content: {
              envelope: {
                payloadType,
                signatures: [
                  {
                    publicKey: pem,
                    sig: Buffer.from(signature.toString('base64')).toString('base64'),
                  },
                ],
              },
              hash: { algorithm: 'sha256', value: '00' },
              payloadHash,
            },
          },
        }
      : {
          apiVersion: '0.0.1',
          kind: 'dsse',
          spec: {
            envelopeHash: { algorithm: 'sha256', value: '00' },
            payloadHash,
            signatures: [{ signature: signature.toString('base64'), verifier: pem }],
          },
        };
  const bodyBytes = Buffer.from(JSON.stringify(body));

  const treeSize = options.treeSize ?? 7;
  const index = options.leafIndex ?? 4;
  const leaves = Array.from({ length: treeSize }, (_, i) =>
    i === index ? leafHash(bodyBytes) : leafHash(Buffer.from(`entry ${i}`)),
  );
  const rootHash = treeHash(leaves);
  const logIndex = 1000 + index;
  const host = new URL(options.logUrl ?? 'https://rekor.test').host;
  const note = `${host} - 42\n${treeSize}\n${rootHash.toString('base64')}\n`;
  const noteSig = signWith(pki.logKey.privateKey, Buffer.from(note));
  const checkpoint = `${note}\n\u2014 ${host} ${Buffer.concat([pki.logId.subarray(0, 4), noteSig]).toString('base64')}\n`;
  const set = signWith(
    pki.logKey.privateKey,
    Buffer.from(
      JSON.stringify({
        body: bodyBytes.toString('base64'),
        integratedTime,
        logID: pki.logId.toString('hex'),
        logIndex,
      }),
    ),
  );

  const certificateMaterial =
    (options.bundleVersion ?? '0.2') === '0.3'
      ? { certificate: { rawBytes: leaf.toString('base64') } }
      : { x509CertificateChain: { certificates: [{ rawBytes: leaf.toString('base64') }] } };
  const bundle = {
    mediaType: `application/vnd.dev.sigstore.bundle+json;version=${options.bundleVersion ?? '0.2'}`,
    verificationMaterial: {
      ...certificateMaterial,
      tlogEntries: [
        {
          logIndex: String(logIndex),
          logId: { keyId: pki.logId.toString('base64') },
          kindVersion: { kind, version: body.apiVersion },
          integratedTime: String(integratedTime),
          inclusionPromise: { signedEntryTimestamp: set.toString('base64') },
          inclusionProof: {
            logIndex: String(index),
            rootHash: rootHash.toString('base64'),
            treeSize: String(treeSize),
            hashes: auditPath(index, leaves).map((hash) => hash.toString('base64')),
            checkpoint: { envelope: checkpoint },
          },
          canonicalizedBody: bodyBytes.toString('base64'),
        },
      ],
      timestampVerificationData: {},
    },
    dsseEnvelope: {
      payload: payload.toString('base64'),
      payloadType,
      signatures: [{ sig: signature.toString('base64'), keyid: '' }],
    },
  };
  return { bundle, tarball, sha512, leaf };
}

const HASH_FOR_CURVE: Record<string, string> = { secp384r1: 'sha384', secp521r1: 'sha512' };

/** Signs with the hash the verifier expects for the key's type and curve. */
export const signWith = (key: KeyObject, data: Buffer): Buffer =>
  key.asymmetricKeyType === 'ed25519'
    ? sign(null, data, key)
    : sign(HASH_FOR_CURVE[key.asymmetricKeyDetails?.namedCurve ?? ''] ?? 'sha256', data, key);

export { ec };
