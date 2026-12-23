import { createHash, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  NpmProvenanceVerifier,
  parseNpmPurl,
  parseSigstoreTrustedRoot,
  readFulcioExtensions,
  renderNpmProvenanceReport,
  repositoryAllowed,
  rfc6962LeafHash,
  sha512FromIntegrity,
  verifyMerkleInclusionProof,
  type NpmProvenanceExpectations,
  type NpmProvenanceReport,
} from '../../src/supply-chain/npmProvenanceVerifier.js';
import { SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT } from '../../src/supply-chain/sigstoreTrustedRoot.js';
import {
  auditPath,
  der,
  ec,
  FULCIO,
  fulcioExtensions,
  makePki,
  makeProvenance,
  oid,
  pemOf,
  signWith,
  treeHash,
  type ProvenanceOptions,
} from './provenanceFixtures.js';

const fixture = join(import.meta.dirname, '..', 'fixtures', 'provenance', 'sigstore-3.0.0.json');
const registryResponse = (): unknown => JSON.parse(readFileSync(fixture, 'utf8'));
const SIGSTORE_SHA512 = sha512FromIntegrity(
  'sha512-PHMifhh3EN4loMcHCz6l3v/luzgT3za+9f8subGgeMNjbJjzH4Ij/YoX3Gvu+kaouJRIlVdTHHCREADYf+ZteA==',
);
const SIGSTORE: NpmProvenanceExpectations = {
  name: 'sigstore',
  version: '3.0.0',
  sha512: SIGSTORE_SHA512,
  ref: 'refs/heads/main',
};

/** Walks into a JSON document; array indexes are given as numbers. */
function at(doc: unknown, ...path: (string | number)[]): Record<string, unknown> {
  let node = doc as Record<string, unknown>;
  for (const key of path) node = node[key as string] as Record<string, unknown>;
  return node;
}

const failures = (report: NpmProvenanceReport): [string, string][] =>
  report.checks.filter((check) => !check.ok).map((check) => [check.id, check.message]);

const provenanceOf = (response: unknown): Record<string, unknown> =>
  (at(response, 'attestations') as unknown as Record<string, unknown>[]).find(
    (item) => item['predicateType'] === 'https://slsa.dev/provenance/v1',
  ) as Record<string, unknown>;

describe('NpmProvenanceVerifier on a real npm attestation', () => {
  const verifier = new NpmProvenanceVerifier({
    allowedRepositories: ['https://github.com/sigstore/*'],
  });

  it('verifies sigstore@3.0.0 from the registry response', () => {
    const report = verifier.verify(registryResponse(), SIGSTORE);
    expect(failures(report)).toEqual([]);
    expect(report).toMatchObject({
      ok: true,
      package: 'sigstore',
      version: '3.0.0',
      repository: 'https://github.com/sigstore/sigstore-js',
      workflow: '.github/workflows/release.yml',
      ref: 'refs/heads/main',
      commit: '3a57a741bfb9f7c3bca69b63e170fc28e9432e69',
      log: 'https://rekor.sigstore.dev',
      logIndex: 139985224,
      integratedTime: '2024-10-14T16:13:45.000Z',
    });
    expect(report.checks.map((check) => check.id)).toEqual([
      'bundle',
      'timestamp',
      'inclusion-proof',
      'checkpoint',
      'certificate',
      'signature',
      'tlog-entry',
      'subject',
      'digest',
      'source',
      'policy',
    ]);
  });

  it('takes one attestation or a bare bundle as well', () => {
    const attestation = provenanceOf(registryResponse());
    expect(verifier.verify(attestation, SIGSTORE).ok).toBe(true);
    expect(verifier.verify(attestation['bundle'], SIGSTORE).ok).toBe(true);
  });

  it('rejects the npm publish attestation and responses without provenance', () => {
    const response = registryResponse();
    const publish = (at(response, 'attestations') as unknown as unknown[]).find(
      (item) => item !== provenanceOf(response),
    );
    expect(failures(verifier.verify(publish, SIGSTORE))).toEqual([
      ['bundle', 'attestation predicate is not https://slsa.dev/provenance/v1'],
    ]);
    expect(failures(verifier.verify({ attestations: [publish] }, SIGSTORE))).toEqual([
      ['bundle', 'no attestation has the https://slsa.dev/provenance/v1 predicate'],
    ]);
  });

  it('fails a tampered tarball digest', () => {
    const report = verifier.verify(registryResponse(), {
      ...SIGSTORE,
      sha512: createHash('sha512').update('a different tarball').digest(),
    });
    expect(failures(report)).toEqual([
      ['digest', 'the tarball SHA-512 digest does not match the provenance subject'],
    ]);
  });

  it('fails an inclusion proof with a tampered Merkle hash', () => {
    const response = registryResponse();
    const hashes = at(provenanceOf(response), 'bundle', 'verificationMaterial', 'tlogEntries', 0)[
      'inclusionProof'
    ] as { hashes: string[] };
    hashes.hashes[3] = Buffer.alloc(32, 7).toString('base64');
    expect(failures(verifier.verify(response, SIGSTORE))).toEqual([
      [
        'inclusion-proof',
        'the inclusion proof does not hash up to root fM8KxP/V5eJtk7Dsf1sQAGWiC/L3QYumuzrRdhTc6Qc=',
      ],
    ]);
  });

  it('fails a checkpoint whose signed tree head was edited', () => {
    const response = registryResponse();
    const checkpoint = at(
      provenanceOf(response),
      'bundle',
      'verificationMaterial',
      'tlogEntries',
      0,
      'inclusionProof',
      'checkpoint',
    );
    checkpoint['envelope'] = String(checkpoint['envelope']).replace('\n18080963\n', '\n18080964\n');
    expect(failures(verifier.verify(response, SIGSTORE))).toEqual([
      ['checkpoint', 'the checkpoint is not signed by rekor.sigstore.dev'],
    ]);
  });

  it('fails a statement edited after signing', () => {
    const response = registryResponse();
    const envelope = at(provenanceOf(response), 'bundle', 'dsseEnvelope');
    const statement = Buffer.from(String(envelope['payload']), 'base64')
      .toString()
      .replace('sigstore@3.0.0', 'sigstore@3.0.1');
    envelope['payload'] = Buffer.from(statement).toString('base64');
    expect(failures(verifier.verify(response, SIGSTORE))).toEqual([
      ['signature', 'the DSSE signature does not verify with the signing certificate'],
      ['tlog-entry', 'the Rekor entry records a different payload'],
      ['subject', 'the provenance is for sigstore@3.0.1, not version 3.0.0'],
    ]);
  });

  it('fails a source repository outside the allowlist', () => {
    const strict = new NpmProvenanceVerifier({
      allowedRepositories: ['https://github.com/anchor-tools/*'],
    });
    expect(failures(strict.verify(registryResponse(), SIGSTORE))).toEqual([
      ['policy', 'https://github.com/sigstore/sigstore-js is not an allowed source repository'],
    ]);
  });

  it('fails against a trusted root that does not list its log or authority', () => {
    const other = new NpmProvenanceVerifier({
      allowedRepositories: ['https://github.com/sigstore/*'],
      trustedRoot: makePki().trustedRoot,
    });
    expect(failures(other.verify(registryResponse(), SIGSTORE))).toEqual([
      ['timestamp', 'the entry is not from a Rekor log in the trusted root'],
      ['checkpoint', 'the entry is not from a Rekor log in the trusted root'],
      ['certificate', 'the certificate does not chain to a trusted Fulcio authority'],
    ]);
  });
});

describe('NpmProvenanceVerifier on generated bundles', () => {
  const pki = makePki();
  const allowed = ['https://github.com/anchor-tools/*'];
  const verifier = new NpmProvenanceVerifier({
    allowedRepositories: allowed,
    trustedRoot: pki.trustedRoot,
  });

  /** Builds a bundle, edits it, and returns the failing checks. */
  function failing(
    options: ProvenanceOptions = {},
    edit: (bundle: Record<string, unknown>) => void = () => {},
    expected: NpmProvenanceExpectations = {},
    using = verifier,
  ): [string, string][] {
    const provenance = makeProvenance(pki, options);
    edit(provenance.bundle);
    return failures(using.verify(provenance.bundle, { sha512: provenance.sha512, ...expected }));
  }
  const entryOf = (bundle: unknown): Record<string, unknown> =>
    at(bundle, 'verificationMaterial', 'tlogEntries', 0);
  /** Rewrites the Rekor entry body: edits its JSON, or replaces it with raw text. */
  const editBody = (
    bundle: unknown,
    edit: ((body: Record<string, unknown>) => void) | string,
  ): void => {
    const entry = entryOf(bundle);
    let text = typeof edit === 'string' ? edit : '';
    if (typeof edit !== 'string') {
      const body = JSON.parse(Buffer.from(String(entry['canonicalizedBody']), 'base64').toString());
      edit(body);
      text = JSON.stringify(body);
    }
    entry['canonicalizedBody'] = Buffer.from(text).toString('base64');
  };
  const ignoreLog = (checks: [string, string][]): [string, string][] =>
    checks.filter(([id]) => !['timestamp', 'inclusion-proof'].includes(id));

  it('verifies intoto and dsse entries, v0.2 and v0.3 bundles and unscoped names', () => {
    expect(failing()).toEqual([]);
    expect(failing({ kind: 'dsse', bundleVersion: '0.3', name: 'rules-pack' })).toEqual([]);
  });

  it('verifies P-384, P-521 and Ed25519 signing keys and an Ed25519 log', () => {
    for (const leafKey of [ec('secp384r1'), ec('secp521r1'), generateKeyPairSync('ed25519')]) {
      expect(failing({ leafKey })).toEqual([]);
    }
    const edPki = makePki({ logKey: generateKeyPairSync('ed25519'), logUrl: 'https://log.test' });
    const provenance = makeProvenance(edPki, { logUrl: 'https://log.test' });
    const edVerifier = new NpmProvenanceVerifier({
      allowedRepositories: allowed,
      trustedRoot: edPki.trustedRoot,
    });
    expect(failures(edVerifier.verify(provenance.bundle, { sha512: provenance.sha512 }))).toEqual(
      [],
    );
  });

  it('refuses signing keys of other types', () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    expect(failing({ leafKey: rsa })).toEqual([['signature', 'rsa keys are not supported']]);
  });

  it('accepts a tree of one entry and a checkpoint origin without a tree id', () => {
    expect(failing({ treeSize: 1, leafIndex: 0 })).toEqual([]);
    expect(
      failing({}, (bundle) => {
        const checkpoint = at(entryOf(bundle), 'inclusionProof', 'checkpoint');
        // The origin line is part of the signed note, so re-sign it.
        const envelope = String(checkpoint['envelope']);
        const body = envelope
          .slice(0, envelope.indexOf('\n\n') + 1)
          .replace('rekor.test - 42', 'rekor.test');
        const sig = Buffer.concat([
          pki.logId.subarray(0, 4),
          signWith(pki.logKey.privateKey, Buffer.from(body)),
        ]);
        checkpoint['envelope'] =
          `${body}\n\u2014 other.test AAAA\n\u2014 rekor.test ${sig.toString('base64')}\n`;
      }),
    ).toEqual([]);
  });

  it('checks the signed entry timestamp and the log it names', () => {
    expect(failing({}, (bundle) => delete entryOf(bundle)['inclusionPromise'])).toEqual([
      ['timestamp', 'the entry has no signed entry timestamp, so its time cannot be trusted'],
    ]);
    expect(failing({}, (bundle) => (entryOf(bundle)['integratedTime'] = 1_767_225_601))).toEqual([
      ['timestamp', 'the signed entry timestamp does not verify with https://rekor.test'],
    ]);
    expect(
      failing(
        {},
        (bundle) => (at(entryOf(bundle), 'logId')['keyId'] = Buffer.alloc(32).toString('base64')),
      ),
    ).toEqual([
      ['timestamp', 'the entry is not from a Rekor log in the trusted root'],
      ['checkpoint', 'the entry is not from a Rekor log in the trusted root'],
    ]);
  });

  it('only trusts logs and authorities inside their validity windows', () => {
    const root = structuredClone(pki.trustedRoot);
    at(root, 'tlogs', 0, 'publicKey', 'validFor')['end'] = '2025-01-01T00:00:00Z';
    at(root, 'certificateAuthorities', 0, 'validFor')['end'] = '2025-01-01T00:00:00Z';
    const expired = new NpmProvenanceVerifier({ allowedRepositories: allowed, trustedRoot: root });
    expect(failing({}, undefined, {}, expired)).toEqual([
      ['timestamp', 'https://rekor.test was not trusted at 2026-01-01T00:00:00.000Z'],
      ['certificate', 'the certificate does not chain to a trusted Fulcio authority'],
    ]);
  });

  it('checks the RFC 6962 inclusion proof', () => {
    expect(failing({}, (bundle) => delete entryOf(bundle)['inclusionProof'])).toEqual([
      ['inclusion-proof', 'the entry has no inclusion proof'],
      ['checkpoint', 'the entry has no inclusion proof'],
    ]);
    const outside = failing(
      {},
      (bundle) => (at(entryOf(bundle), 'inclusionProof')['logIndex'] = '7'),
    );
    expect(outside[0]?.[0]).toBe('inclusion-proof');
  });

  it('checks the checkpoint text, origin, signature and tree head', () => {
    const checkpointFailure = (edit: (envelope: string) => string): [string, string][] =>
      failing({}, (bundle) => {
        const checkpoint = at(entryOf(bundle), 'inclusionProof', 'checkpoint');
        checkpoint['envelope'] = edit(String(checkpoint['envelope']));
      });
    expect(checkpointFailure((envelope) => envelope.replace('\n\n', '\n'))).toEqual([
      ['checkpoint', 'the checkpoint has no signature'],
    ]);
    expect(
      checkpointFailure((envelope) => envelope.replace('rekor.test - 42', 'evil.test - 42')),
    ).toEqual([['checkpoint', 'the checkpoint origin "evil.test - 42" is not rekor.test']]);
    const signature = (envelope: string, raw: Buffer): string =>
      envelope.replace(/\u2014 rekor\.test \S+/, `\u2014 rekor.test ${raw.toString('base64')}`);
    for (const raw of [Buffer.from([1, 2, 3, 4]), Buffer.alloc(70, 1)]) {
      expect(checkpointFailure((envelope) => signature(envelope, raw))).toEqual([
        ['checkpoint', 'the checkpoint is not signed by rekor.test'],
      ]);
    }
    // Signed correctly, but for a tree other than the one the proof is for.
    const forged = failing({}, (bundle) => {
      const proof = at(entryOf(bundle), 'inclusionProof');
      const note = `rekor.test - 42\n9\n${String(proof['rootHash'])}\n`;
      const sig = Buffer.concat([
        pki.logId.subarray(0, 4),
        signWith(pki.logKey.privateKey, Buffer.from(note)),
      ]);
      at(proof, 'checkpoint')['envelope'] =
        `${note}\n\u2014 rekor.test ${sig.toString('base64')}\n`;
    });
    expect(forged).toEqual([
      ['checkpoint', "the checkpoint does not commit to the proof's tree of 7 entries"],
    ]);
  });

  it('checks the certificate validity, usage and issuer', () => {
    expect(failing({ leafValidFrom: new Date('2025-12-01T00:00:00Z') })).toEqual([
      ['certificate', 'the certificate was not valid at 2026-01-01T00:00:00.000Z'],
    ]);
    expect(failing({ leafValidFrom: new Date('2026-01-01T00:00:01Z') })).toEqual([
      ['certificate', 'the certificate was not valid at 2026-01-01T00:00:00.000Z'],
    ]);
    expect(failing({ codeSigning: false })).toEqual([
      ['certificate', 'the certificate is not for code signing'],
    ]);
    const stranger = makePki();
    const provenance = makeProvenance(stranger);
    expect(failures(verifier.verify(provenance.bundle, { sha512: provenance.sha512 }))).toEqual([
      ['timestamp', 'the entry is not from a Rekor log in the trusted root'],
      ['checkpoint', 'the entry is not from a Rekor log in the trusted root'],
      ['certificate', 'the certificate does not chain to a trusted Fulcio authority'],
    ]);
  });

  it('checks the DSSE envelope', () => {
    expect(
      failing({}, (bundle) => (at(bundle, 'dsseEnvelope')['payloadType'] = 'application/json')),
    ).toEqual([['signature', 'payloadType is not application/vnd.in-toto+json']]);
    expect(
      failing({}, (bundle) => {
        const signatures = at(bundle, 'dsseEnvelope', 'signatures') as unknown as unknown[];
        signatures.push(signatures[0]);
      }),
    ).toEqual([['signature', 'the envelope must have exactly one signature']]);
    expect(failing({}, (bundle) => (at(bundle, 'dsseEnvelope')['signatures'] = []))).toEqual([
      ['signature', 'the envelope must have exactly one signature'],
      ['tlog-entry', 'the Rekor entry records a different signature'],
    ]);
  });

  it('checks that the Rekor entry recorded this signature, payload and certificate', () => {
    const otherCert = Buffer.from(pemOf(makeProvenance(pki).leaf)).toString('base64');
    const cases: [ProvenanceOptions, ((body: Record<string, unknown>) => void) | string, string][] =
      [
        [
          {},
          (body) => (at(body, 'spec', 'content', 'payloadHash')['value'] = '00'),
          'the Rekor entry records a different payload',
        ],
        [
          {},
          (body) => (at(body, 'spec', 'content', 'envelope', 'signatures', 0)['sig'] = 'QUFBQQ=='),
          'the Rekor entry records a different signature',
        ],
        [
          {},
          (body) =>
            (at(body, 'spec', 'content', 'envelope', 'signatures', 0)['publicKey'] = otherCert),
          'the Rekor entry records a different certificate',
        ],
        [
          {},
          (body) =>
            (at(body, 'spec', 'content', 'envelope', 'signatures', 0)['publicKey'] = 'anVuaw=='),
          'recorded publicKey is not a certificate',
        ],
        [
          {},
          (body) => (at(body, 'spec', 'content', 'envelope', 'signatures', 0)['publicKey'] = '!'),
          'recorded publicKey is not base64',
        ],
        [
          {},
          (body) => (at(body, 'spec', 'content', 'payloadHash')['algorithm'] = 'sha512'),
          'the recorded payload hash is not SHA-256',
        ],
        [
          {},
          (body) => (at(body, 'spec', 'content', 'envelope')['signatures'] = []),
          'the entry must record one signature',
        ],
        [
          {},
          (body) => (body['kind'] = 'dsse'),
          'the Rekor entry body does not match its kind and version',
        ],
        [{}, '{', 'the Rekor entry body is not JSON'],
        [{}, '[]', 'entry body must be an object'],
        [
          { kind: 'dsse' },
          (body) => (at(body, 'spec')['signatures'] = {}),
          'the entry must record one signature',
        ],
        [
          { kind: 'dsse' },
          (body) => (at(body, 'spec', 'payloadHash')['algorithm'] = 'sha1'),
          'the recorded payload hash is not SHA-256',
        ],
      ];
    for (const [options, edit, message] of cases) {
      expect(ignoreLog(failing(options, (bundle) => editBody(bundle, edit)))).toEqual([
        ['tlog-entry', message],
      ]);
    }
    const unsupported = failing({}, (bundle) => {
      at(entryOf(bundle), 'kindVersion')['kind'] = 'hashedrekord';
      editBody(bundle, (body) => (body['kind'] = 'hashedrekord'));
    });
    expect(ignoreLog(unsupported)).toEqual([
      ['tlog-entry', 'Rekor entries of kind hashedrekord 0.0.2 are not supported'],
    ]);
  });

  it('checks the package name, version and tarball digest', () => {
    expect(failing({}, undefined, { name: '@anchor-tools/other', version: '1.2.0' })).toEqual([
      ['subject', 'the provenance is for @anchor-tools/rules@1.2.0, not @anchor-tools/other'],
    ]);
    expect(failing({}, undefined, { name: '@anchor-tools/rules', version: '1.2.1' })).toEqual([
      ['subject', 'the provenance is for @anchor-tools/rules@1.2.0, not version 1.2.1'],
    ]);
    const provenance = makeProvenance(pki);
    expect(failures(verifier.verify(provenance.bundle))).toEqual([
      ['digest', 'no tarball digest to compare against'],
    ]);
    expect(failures(verifier.verify(provenance.bundle, { sha512: Buffer.alloc(32) }))).toEqual([
      ['digest', 'the tarball SHA-512 digest does not match the provenance subject'],
    ]);
    const notHex = failing({
      statement: (statement) => (at(statement, 'subject', 0, 'digest')['sha512'] = 'zz'),
    });
    expect(notHex).toEqual([['digest', 'the subject digest is not a SHA-512 hex digest']]);
  });

  it('checks the workflow in the statement against the certificate', () => {
    const workflow = {
      repository: 'https://github.com/anchor-tools/rules',
      ref: 'refs/tags/v1.2.0',
      path: '.github/workflows/release.yml',
      commit: 'a'.repeat(40),
    };
    const sourceFailure = (fulcio: ReturnType<typeof fulcioExtensions>): [string, string][] =>
      failing({ fulcio });
    const without = (n: number) =>
      fulcioExtensions(workflow).filter((extension) => extension.oid !== `${FULCIO}.${n}`);

    expect(sourceFailure(fulcioExtensions({ ...workflow, issuer: 'https://gitlab.com' }))).toEqual([
      ['source', 'the certificate issuer https://gitlab.com is not GitHub Actions'],
    ]);
    // Older certificates carry the issuer in the raw .1 extension only.
    expect(sourceFailure(without(8))).toEqual([]);
    expect(sourceFailure(without(8).filter((e) => e.oid !== `${FULCIO}.1`))).toEqual([
      ['source', 'the certificate issuer undefined is not GitHub Actions'],
    ]);
    // Without the build config extension, the build signer is compared instead.
    expect(sourceFailure(without(18))).toEqual([]);
    expect(
      sourceFailure(
        fulcioExtensions({ ...workflow, repository: 'https://github.com/anchor-tools/evil' }),
      ),
    ).toEqual([
      [
        'source',
        "the statement's source repository https://github.com/anchor-tools/rules does not match " +
          "the certificate's https://github.com/anchor-tools/evil",
      ],
    ]);
    expect(
      sourceFailure(fulcioExtensions({ ...workflow, ref: 'refs/heads/dev' }))[0]?.[1],
    ).toContain("the statement's source ref refs/tags/v1.2.0");
    expect(
      sourceFailure(fulcioExtensions({ ...workflow, path: '.github/workflows/x.yml' }))[0]?.[1],
    ).toContain("the statement's workflow");
    expect(
      sourceFailure(fulcioExtensions({ ...workflow, commit: 'b'.repeat(40) }))[0]?.[1],
    ).toContain("the statement's commit");
    expect(sourceFailure(without(13))[0]?.[1]).toContain("the certificate's undefined");
  });

  it('works without a commit in the statement', () => {
    const provenance = makeProvenance(pki, {
      statement: (statement) =>
        delete at(statement, 'predicate', 'buildDefinition')['resolvedDependencies'],
    });
    const report = verifier.verify(provenance.bundle, { sha512: provenance.sha512 });
    expect(report.ok).toBe(true);
    expect(report.commit).toBeUndefined();
    expect(report.checks.find((check) => check.id === 'source')?.message).not.toContain(' at ');
    expect(renderNpmProvenanceReport(report, 'bundle.json')).not.toContain('commit:');
    const odd = makeProvenance(pki, {
      statement: (statement) =>
        (at(statement, 'predicate', 'buildDefinition')['resolvedDependencies'] = [
          { uri: 'git+x' },
        ]),
    });
    expect(verifier.verify(odd.bundle, { sha512: odd.sha512 }).commit).toBeUndefined();
  });

  it('enforces the repository allowlist and the expected ref', () => {
    const exact = new NpmProvenanceVerifier({
      allowedRepositories: ['https://github.com/anchor-tools/rules.git'],
      trustedRoot: pki.trustedRoot,
    });
    expect(failing({}, undefined, {}, exact)).toEqual([]);
    expect(failing({ repository: 'https://github.com/someone/rules' })).toEqual([
      ['policy', 'https://github.com/someone/rules is not an allowed source repository'],
    ]);
    expect(failing({}, undefined, { ref: 'refs/heads/main' })).toEqual([
      ['policy', 'the workflow ran on refs/tags/v1.2.0, not refs/heads/main'],
    ]);
  });

  it('reports unreadable bundles as a failed bundle check', () => {
    const cases: [unknown, string][] = [
      [null, 'attestation file must be an object'],
      [{ mediaType: 'application/json' }, 'not a Sigstore bundle or npm attestation response'],
      [
        { attestations: [{ predicateType: 'https://slsa.dev/provenance/v1', bundle: 'x' }] },
        'attestation bundle must be an object',
      ],
      [
        { predicateType: 'https://slsa.dev/provenance/v1', bundle: [] },
        'attestation bundle must be an object',
      ],
    ];
    for (const [input, message] of cases) {
      const report = verifier.verify(input);
      expect(report).toEqual({ ok: false, checks: [{ id: 'bundle', ok: false, message }] });
    }
    const edits: [(bundle: Record<string, unknown>) => void, string][] = [
      [(b) => delete b['verificationMaterial'], 'verificationMaterial must be an object'],
      [
        (b) => (at(b, 'verificationMaterial')['x509CertificateChain'] = {}),
        'signing certificate must be an object',
      ],
      [
        (b) => (at(b, 'verificationMaterial')['x509CertificateChain'] = 1),
        'x509CertificateChain must be an object',
      ],
      [
        (b) =>
          (at(b, 'verificationMaterial', 'x509CertificateChain', 'certificates', 0)['rawBytes'] =
            'anVuaw=='),
        'the signing certificate is not valid DER',
      ],
      [(b) => (at(b, 'verificationMaterial')['tlogEntries'] = []), 'the bundle has no Rekor entry'],
      [(b) => delete b['dsseEnvelope'], 'dsseEnvelope must be an object'],
      [(b) => (at(b, 'dsseEnvelope')['signatures'] = {}), 'dsseEnvelope.signatures must be a list'],
      [(b) => (at(b, 'dsseEnvelope')['payload'] = 5), 'dsseEnvelope.payload must be a string'],
      [(b) => (at(b, 'dsseEnvelope')['payload'] = 'a*b='), 'dsseEnvelope.payload is not base64'],
      [(b) => (at(b, 'dsseEnvelope')['payload'] = 'abc'), 'dsseEnvelope.payload is not base64'],
      [(b) => (at(b, 'dsseEnvelope', 'signatures')[0] = 'sig'), 'signature must be an object'],
      [(b) => delete entryOf(b)['kindVersion'], 'kindVersion must be an object'],
      [(b) => (entryOf(b)['logIndex'] = '-1'), 'logIndex must be a non-negative integer'],
      [(b) => (entryOf(b)['logIndex'] = 1.5), 'logIndex must be a non-negative integer'],
      [(b) => delete entryOf(b)['canonicalizedBody'], 'canonicalizedBody must be a string'],
      [(b) => (entryOf(b)['inclusionPromise'] = 'x'), 'inclusionPromise must be an object'],
      [(b) => (entryOf(b)['inclusionProof'] = 'x'), 'inclusionProof must be an object'],
      [
        (b) => (at(entryOf(b), 'inclusionProof')['hashes'] = 'x'),
        'inclusionProof.hashes must be a list',
      ],
      [
        (b) => delete at(entryOf(b), 'inclusionProof')['checkpoint'],
        'inclusionProof.checkpoint must be an object',
      ],
    ];
    for (const [edit, message] of edits) {
      expect(failing({}, edit)).toEqual([['bundle', message]]);
    }
    // Small integers may come as JSON numbers.
    expect(failing({}, (b) => (entryOf(b)['logIndex'] = 1004))).toEqual([]);
  });

  it('reports statements that are not SLSA provenance for one npm package', () => {
    const statementFailure = (
      edit: (statement: Record<string, unknown>) => void,
    ): [string, string][] => failing({ statement: edit });
    const cases: [(statement: Record<string, unknown>) => void, string][] = [
      [
        (s) => (s['_type'] = 'https://in-toto.io/Statement/v0.1'),
        'statement _type is not https://in-toto.io/Statement/v1',
      ],
      [
        (s) => (s['predicateType'] = 'https://slsa.dev/provenance/v0.2'),
        'statement predicateType is not https://slsa.dev/provenance/v1',
      ],
      [(s) => (s['subject'] = []), 'statement must have one subject'],
      [(s) => (s['subject'] = ['x']), 'subject must be an object'],
      [
        (s) => (at(s, 'subject', 0)['name'] = 'pkg:pypi/rules@1.0'),
        'pkg:pypi/rules@1.0 is not an npm package URL',
      ],
      [
        (s) => (at(s, 'subject', 0)['digest'] = { sha256: 'aa' }),
        'subject.digest.sha512 must be a string',
      ],
      [(s) => delete s['predicate'], 'predicate must be an object'],
      [
        (s) => delete at(s, 'predicate', 'buildDefinition', 'externalParameters')['workflow'],
        'externalParameters.workflow must be an object',
      ],
      [
        (s) =>
          (at(s, 'predicate', 'buildDefinition', 'externalParameters', 'workflow')['ref'] = ''),
        'workflow.ref must be a string',
      ],
    ];
    for (const [edit, message] of cases) {
      expect(statementFailure(edit)).toEqual([['bundle', message]]);
    }
    for (const payload of ['{', '[]']) {
      expect(
        failing(
          {},
          (b) => (at(b, 'dsseEnvelope')['payload'] = Buffer.from(payload).toString('base64')),
        ),
      ).toEqual([
        [
          'bundle',
          payload === '{' ? 'the DSSE payload is not JSON' : 'statement must be an object',
        ],
      ]);
    }
  });
});

describe('NpmProvenanceVerifier options', () => {
  it('requires an allowlist of https repository URLs', () => {
    expect(() => new NpmProvenanceVerifier({ allowedRepositories: [] })).toThrow(
      'At least one allowed source repository is required.',
    );
    for (const pattern of [
      'github.com/anchor-tools/*',
      'https://github.com',
      'https://github.com/a/b/c',
    ]) {
      expect(() => new NpmProvenanceVerifier({ allowedRepositories: [pattern] })).toThrow(
        'must be an https URL',
      );
    }
  });

  it('parses the embedded public-good trusted root', () => {
    const root = parseSigstoreTrustedRoot(SIGSTORE_PUBLIC_GOOD_TRUSTED_ROOT);
    expect(root.logs.map((log) => log.baseUrl)).toEqual([
      'https://rekor.sigstore.dev',
      'https://log2025-1.rekor.sigstore.dev',
    ]);
    expect(root.authorities.map((authority) => authority.chain.length)).toEqual([1, 2]);
    expect(root.authorities[0]?.end).toBeDefined();
  });

  it('rejects malformed trusted roots', () => {
    const pki = makePki();
    const broken = (edit: (root: Record<string, unknown>) => void): unknown => {
      const root = structuredClone(pki.trustedRoot);
      edit(root);
      return root;
    };
    const cases: [unknown, string][] = [
      [[], 'trusted root must be an object'],
      [broken((r) => delete r['tlogs']), 'trusted root tlogs must be a list'],
      [
        broken((r) => (at(r, 'certificateAuthorities', 0, 'certChain')['certificates'] = [])),
        'certificateAuthorities[0] has no certificates',
      ],
      [
        broken((r) => (at(r, 'certificateAuthorities', 0, 'validFor')['start'] = 'soon')),
        'certificateAuthorities[0].validFor.start is not a date',
      ],
      [
        broken((r) => (at(r, 'tlogs', 0, 'publicKey')['validFor'] = 'always')),
        'tlogs[0].publicKey.validFor must be an object',
      ],
    ];
    for (const [root, message] of cases) {
      expect(() => parseSigstoreTrustedRoot(root)).toThrow(message);
    }
  });
});

describe('provenance building blocks', () => {
  it('verifies RFC 6962 inclusion proofs for every leaf of uneven trees', () => {
    for (const size of [1, 2, 3, 5, 8, 13]) {
      const leaves = Array.from({ length: size }, (_, i) =>
        rfc6962LeafHash(Buffer.from(`leaf ${i}`)),
      );
      const root = treeHash(leaves);
      leaves.forEach((leaf, index) => {
        const path = auditPath(index, leaves);
        expect(verifyMerkleInclusionProof(leaf, BigInt(index), BigInt(size), path, root)).toBe(
          true,
        );
        expect(
          verifyMerkleInclusionProof(leaf, BigInt(index), BigInt(size), path, Buffer.alloc(32)),
        ).toBe(false);
      });
    }
    const leaf = rfc6962LeafHash(Buffer.from('x'));
    expect(verifyMerkleInclusionProof(leaf, 1n, 1n, [], leaf)).toBe(false);
    // A path longer than the tree is tall.
    expect(verifyMerkleInclusionProof(leaf, 0n, 1n, [leaf], leaf)).toBe(false);
  });

  it('reads the Fulcio extensions of a certificate', () => {
    const response = JSON.parse(readFileSync(fixture, 'utf8')) as unknown;
    const raw = String(
      at(
        provenanceOf(response),
        'bundle',
        'verificationMaterial',
        'x509CertificateChain',
        'certificates',
        0,
      )['rawBytes'],
    );
    const extensions = readFulcioExtensions(Buffer.from(raw, 'base64'));
    expect(extensions.get(`${FULCIO}.1`)).toBe('https://token.actions.githubusercontent.com');
    expect(extensions.get(`${FULCIO}.8`)).toBe('https://token.actions.githubusercontent.com');
    expect(extensions.get(`${FULCIO}.12`)).toBe('https://github.com/sigstore/sigstore-js');
    expect(extensions.get(`${FULCIO}.14`)).toBe('refs/heads/main');
    expect(extensions.get(`${FULCIO}.21`)).toBe(
      'https://github.com/sigstore/sigstore-js/actions/runs/11331290387/attempts/1',
    );
  });

  it('rejects malformed DER', () => {
    const seq = (...parts: Buffer[]): Buffer => der(0x30, ...parts);
    const cases: [Buffer, string][] = [
      [Buffer.alloc(0), 'bad DER element'],
      [Buffer.from([0x30]), 'bad DER element'],
      [Buffer.from([0x1f, 0x00]), 'bad DER element'],
      [Buffer.from([0x30, 0x80]), 'bad DER length'],
      [Buffer.from([0x30, 0x85, 1, 1, 1, 1, 1]), 'bad DER length'],
      [Buffer.from([0x30, 0x82, 1]), 'bad DER length'],
      [Buffer.from([0x30, 0x05]), 'truncated DER element'],
      [seq(), 'certificate has no body'],
      [seq(seq(der(0xa3, seq(seq(der(0x02, Buffer.from([1]))))))), 'bad certificate extension'],
      [
        seq(seq(der(0xa3, seq(seq(oid('2.5.29.15'), der(0x01, Buffer.from([0xff]))))))),
        'bad certificate extension',
      ],
      [seq(seq(der(0xa3, seq(seq())))), 'bad certificate extension'],
    ];
    for (const [input, message] of cases) {
      expect(() => readFulcioExtensions(input)).toThrow(message);
    }
    expect(readFulcioExtensions(seq(seq(der(0x02, Buffer.from([1])))))).toEqual(new Map());
    // A long-form length.
    const long = seq(seq(der(0x04, Buffer.alloc(300))));
    expect(readFulcioExtensions(long)).toEqual(new Map());
  });

  it('reads npm package URLs', () => {
    expect(parseNpmPurl('pkg:npm/%40anchor-tools/rules@1.2.0')).toEqual({
      name: '@anchor-tools/rules',
      version: '1.2.0',
    });
    expect(parseNpmPurl('pkg:npm/left-pad@1.3.0')).toEqual({ name: 'left-pad', version: '1.3.0' });
    expect(() => parseNpmPurl('pkg:npm/left-pad')).toThrow('is not an npm package URL');
  });

  it('reads SHA-512 digests out of integrity strings', () => {
    const digest = createHash('sha512').update('x').digest();
    const integrity = `sha512-${digest.toString('base64')}`;
    expect(sha512FromIntegrity(integrity)).toEqual(digest);
    expect(sha512FromIntegrity(`sha256-abc= ${integrity}?opts`)).toEqual(digest);
    for (const bad of ['sha512', 'sha1-abc=', `sha512-${Buffer.alloc(32).toString('base64')}`]) {
      expect(() => sha512FromIntegrity(bad)).toThrow('has no sha512 digest');
    }
  });

  it('matches repositories against exact URLs and owner patterns', () => {
    expect(
      repositoryAllowed(
        'https://github.com/Anchor-Tools/Rules',
        'https://github.com/anchor-tools/rules/',
      ),
    ).toBe(true);
    expect(
      repositoryAllowed(
        'https://github.com/anchor-tools/rules',
        'https://github.com/anchor-tools/*',
      ),
    ).toBe(true);
    expect(
      repositoryAllowed(
        'https://github.com/anchor-tools-evil/rules',
        'https://github.com/anchor-tools/*',
      ),
    ).toBe(false);
    expect(
      repositoryAllowed('https://github.com/anchor-tools/a/b', 'https://github.com/anchor-tools/*'),
    ).toBe(false);
    expect(
      repositoryAllowed('https://github.com/anchor-tools', 'https://github.com/anchor-tools/*'),
    ).toBe(false);
  });

  it('renders reports', () => {
    const failed = renderNpmProvenanceReport(
      { ok: false, checks: [{ id: 'bundle', ok: false, message: 'not a Sigstore bundle' }] },
      'x.json',
    );
    expect(failed).toBe(
      'npm provenance for x.json\n  FAIL bundle: not a Sigstore bundle\nNOT VERIFIED\n',
    );
    const untrusted = renderNpmProvenanceReport(
      {
        ok: false,
        package: 'a',
        version: '1.0.0',
        repository: 'https://github.com/o/a',
        workflow: 'w.yml',
        ref: 'refs/heads/main',
        logIndex: 3,
        integratedTime: '2026-01-01T00:00:00.000Z',
        checks: [],
      },
      'a.json',
    );
    expect(untrusted).toContain('  rekor: untrusted log #3 at 2026-01-01T00:00:00.000Z');
    const verified = renderNpmProvenanceReport(
      new NpmProvenanceVerifier({
        allowedRepositories: ['https://github.com/sigstore/sigstore-js'],
      }).verify(JSON.parse(readFileSync(fixture, 'utf8')), SIGSTORE),
      'sigstore.json',
    );
    expect(verified).toContain('  commit: 3a57a741bfb9f7c3bca69b63e170fc28e9432e69\n');
    expect(verified).toContain(
      '  ok   policy: https://github.com/sigstore/sigstore-js is allowed\n',
    );
    expect(verified.endsWith('VERIFIED\n')).toBe(true);
  });

  it('builds certificates Node can read', () => {
    const pki = makePki();
    expect(new X509Certificate(pki.intermediate).checkIssued(new X509Certificate(pki.root))).toBe(
      true,
    );
  });
});
