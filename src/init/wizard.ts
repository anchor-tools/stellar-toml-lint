/**
 * Interactive and non-interactive scaffolding wizard (`stellar-toml-lint init`)
 * for generating valid, richly commented SEP-1 `stellar.toml` files.
 */
import { access, mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { createInterface } from 'node:readline/promises';
import type { Readable, Writable } from 'node:stream';
import { StrKey } from '@stellar/stellar-base';

export const WIZARD_PROFILES = [
  'anchor-sep24',
  'anchor-sep31',
  'validator',
  'soroban-issuer',
] as const;

export type WizardProfile = (typeof WIZARD_PROFILES)[number];

export interface WizardAnswers {
  profile: WizardProfile;
  networkPassphrase: string;
  orgName: string;
  orgUrl: string;
  orgDescription: string;
  orgOfficialEmail: string;
  orgSupportEmail: string;
  principalName: string;
  principalEmail: string;
  signingKey?: string;
  apiBaseUrl?: string;
  assetCode?: string;
  assetName?: string;
  assetDesc?: string;
  assetIssuer?: string;
  assetContract?: string;
  anchorAsset?: string;
  validatorAlias?: string;
  validatorDisplayName?: string;
  validatorHost?: string;
  validatorPublicKey?: string;
  validatorHistoryUrl?: string;
}

export interface WizardRunOptions {
  profile?: WizardProfile;
  nonInteractive?: boolean;
  answers?: Partial<WizardAnswers>;
  answersFile?: string;
  outputPath?: string;
  force?: boolean;
  input?: Readable;
  output?: Writable;
}

export interface WizardResult {
  profile: WizardProfile;
  toml: string;
  outputPath?: string;
  written: boolean;
}

export const DEFAULT_PUBLIC_KEY = 'GCM5YCQPFIW4ICBPPSKACX56ZTGG6KZ7A53JGUWWAFRZW462YFIK4BZS';
export const DEFAULT_ISSUER_KEY = 'GAZ3V7WDE3TADF6UQWU3TAWQPVSW6ZV3NCCW6A7UN6HUDI5WXPMLQDFY';
export const DEFAULT_VALIDATOR_KEY = 'GC7T6T56DX23PT7Q6WGCTIJT5O6TP6SJ47RP73JCA3ISLVCCVMGHNSDI';
export const DEFAULT_CONTRACT_ID = 'CACTZSQPCQSSZ5YG3PI3N7WO6JEERKEUHTPILKB4MBANF2K4D2UHKDDU';
export const PUBLIC_NETWORK_PASSPHRASE = 'Public Global Stellar Network ; September 2015';

export function isWizardProfile(value: string): value is WizardProfile {
  return (WIZARD_PROFILES as readonly string[]).includes(value);
}

/** Validates an HTTPS URL with a valid hostname. */
export function validateHttpsUrl(value: string): string | undefined {
  try {
    const u = new URL(value);
    if (u.protocol !== 'https:') return 'Must use the https:// scheme.';
    if (!u.hostname) return 'URL must include a hostname.';
    return undefined;
  } catch {
    return 'Must be a valid https:// URL.';
  }
}

/** Validates a Stellar Ed25519 public key (`G...`) including CRC-16 checksum. */
export function validatePublicKey(value: string): string | undefined {
  if (!StrKey.isValidEd25519PublicKey(value)) {
    return 'Must be a valid Stellar Ed25519 public key (G..., 56 chars with valid Strkey checksum).';
  }
  return undefined;
}

/** Validates a Soroban contract ID (`C...`) including CRC-16 checksum. */
export function validateContractId(value: string): string | undefined {
  if (!StrKey.isValidContract(value)) {
    return 'Must be a valid Soroban contract ID (C..., 56 chars with valid Strkey checksum).';
  }
  return undefined;
}

/** Validates a basic email address. */
export function validateEmail(value: string): string | undefined {
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
    return 'Must be a valid email address.';
  }
  return undefined;
}

/** Validates a validator `host:port` string. */
export function validateHostPort(value: string): string | undefined {
  const match = /^([a-zA-Z0-9.-]+):(\d+)$/.exec(value);
  if (!match) return 'Must be in host:port format (e.g. core.example.com:11625).';
  const port = Number(match[2]);
  if (port < 1 || port > 65535) return 'Port must be between 1 and 65535.';
  return undefined;
}

/** Validates a non-empty string. */
export function validateNonEmpty(value: string): string | undefined {
  return value.trim().length > 0 ? undefined : 'Value cannot be empty.';
}

/** Escapes a string for safe inclusion inside a double-quoted TOML basic string. */
function tomlString(value: string): string {
  const escaped = value
    .replaceAll('\\', '\\\\')
    .replaceAll('"', '\\"')
    .replaceAll('\n', '\\n')
    .replaceAll('\r', '\\r')
    .replaceAll('\t', '\\t');
  return `"${escaped}"`;
}

function defaultAnswersFor(profile: WizardProfile): WizardAnswers {
  const base: WizardAnswers = {
    profile,
    networkPassphrase: PUBLIC_NETWORK_PASSPHRASE,
    orgName: 'Example Stellar Organization',
    orgUrl: 'https://example.com',
    orgDescription: 'A Stellar ecosystem service publishing a SEP-1 stellar.toml.',
    orgOfficialEmail: 'contact@example.com',
    orgSupportEmail: 'support@example.com',
    principalName: 'Jane Doe',
    principalEmail: 'jane@example.com',
  };

  switch (profile) {
    case 'anchor-sep24':
      return {
        ...base,
        signingKey: DEFAULT_PUBLIC_KEY,
        apiBaseUrl: 'https://api.example.com',
        assetCode: 'USDX',
        assetName: 'Example US Dollar',
        assetDesc: 'One USDX is redeemable 1:1 for USD held in reserve.',
        assetIssuer: DEFAULT_ISSUER_KEY,
        anchorAsset: 'USD',
      };
    case 'anchor-sep31':
      return {
        ...base,
        signingKey: DEFAULT_PUBLIC_KEY,
        apiBaseUrl: 'https://api.example.com',
        assetCode: 'EURX',
        assetName: 'Example Euro',
        assetDesc: 'Cross-border settlement asset for SEP-31 direct payments.',
        assetIssuer: DEFAULT_ISSUER_KEY,
        anchorAsset: 'EUR',
      };
    case 'validator':
      return {
        ...base,
        validatorAlias: 'example-val',
        validatorDisplayName: 'Example Core Validator',
        validatorHost: 'core.example.com:11625',
        validatorPublicKey: DEFAULT_VALIDATOR_KEY,
        validatorHistoryUrl: 'https://history.example.com/prd/core-live/core_live_001/',
      };
    case 'soroban-issuer':
      return {
        ...base,
        assetCode: 'SRBN',
        assetName: 'Soroban Token',
        assetDesc: 'A SEP-41 Soroban smart-contract token issued on Stellar.',
        assetContract: DEFAULT_CONTRACT_ID,
      };
  }
}

/** Renders a richly commented, SEP-1 strict-compliant `stellar.toml` for the given answers. */
export function renderTomlBlueprint(answers: WizardAnswers): string {
  const lines: string[] = [
    `# Stellar Info File (SEP-1) — generated by stellar-toml-lint init (${answers.profile})`,
    '# Specification: https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0001.md',
    '',
    '# SEP-1 schema version and target Stellar network passphrase.',
    'VERSION = "2.7.0"',
    `NETWORK_PASSPHRASE = ${tomlString(answers.networkPassphrase)}`,
    '',
  ];

  const apiBase = (answers.apiBaseUrl ?? 'https://api.example.com').replace(/\/+$/, '');

  if (answers.profile === 'anchor-sep24') {
    lines.push(
      '# SEP-10 authentication, SEP-12 KYC, and SEP-24 hosted deposit/withdrawal endpoints.',
      `WEB_AUTH_ENDPOINT = ${tomlString(`${apiBase}/auth`)}`,
      `KYC_SERVER = ${tomlString(`${apiBase}/kyc`)}`,
      `TRANSFER_SERVER_SEP0024 = ${tomlString(`${apiBase}/sep24`)}`,
      `SIGNING_KEY = ${tomlString(answers.signingKey ?? DEFAULT_PUBLIC_KEY)}`,
      '',
    );
  } else if (answers.profile === 'anchor-sep31') {
    lines.push(
      '# SEP-10 authentication, SEP-12 KYC, SEP-24 transfer, SEP-31 direct payments, and SEP-38 quotes.',
      `WEB_AUTH_ENDPOINT = ${tomlString(`${apiBase}/auth`)}`,
      `KYC_SERVER = ${tomlString(`${apiBase}/kyc`)}`,
      `TRANSFER_SERVER_SEP0024 = ${tomlString(`${apiBase}/sep24`)}`,
      `DIRECT_PAYMENT_SERVER = ${tomlString(`${apiBase}/sep31`)}`,
      `ANCHOR_QUOTE_SERVER = ${tomlString(`${apiBase}/sep38`)}`,
      `SIGNING_KEY = ${tomlString(answers.signingKey ?? DEFAULT_PUBLIC_KEY)}`,
      '',
    );
  } else if (answers.profile === 'validator') {
    lines.push(
      '# Public accounts associated with this validator organization.',
      `ACCOUNTS = [${tomlString(answers.validatorPublicKey ?? DEFAULT_VALIDATOR_KEY)}]`,
      '',
    );
  }

  const orgBase = answers.orgUrl.replace(/\/+$/, '');
  lines.push(
    '# Organization identity and support contact metadata.',
    '[DOCUMENTATION]',
    `ORG_NAME = ${tomlString(answers.orgName)}`,
    `ORG_URL = ${tomlString(answers.orgUrl)}`,
    `ORG_LOGO = ${tomlString(`${orgBase}/logo.png`)}`,
    `ORG_DESCRIPTION = ${tomlString(answers.orgDescription)}`,
    `ORG_OFFICIAL_EMAIL = ${tomlString(answers.orgOfficialEmail)}`,
    `ORG_SUPPORT_EMAIL = ${tomlString(answers.orgSupportEmail)}`,
    '',
    '# Primary point of contact for operational and compliance inquiries.',
    '[[PRINCIPALS]]',
    `name = ${tomlString(answers.principalName)}`,
    `email = ${tomlString(answers.principalEmail)}`,
    '',
  );

  if (answers.profile === 'anchor-sep24' || answers.profile === 'anchor-sep31') {
    const code = answers.assetCode ?? 'USDX';
    const anchorAsset = answers.anchorAsset ?? 'USD';
    lines.push(
      '# Anchored asset issued by this organization.',
      '[[CURRENCIES]]',
      `code = ${tomlString(code)}`,
      `issuer = ${tomlString(answers.assetIssuer ?? DEFAULT_ISSUER_KEY)}`,
      'display_decimals = 2',
      `name = ${tomlString(answers.assetName ?? 'Example Asset')}`,
      `desc = ${tomlString(answers.assetDesc ?? 'Anchored asset issued on Stellar.')}`,
      'is_unlimited = true',
      'is_asset_anchored = true',
      'anchor_asset_type = "fiat"',
      `anchor_asset = ${tomlString(anchorAsset)}`,
      `redemption_instructions = ${tomlString(`Contact ${answers.orgSupportEmail} or initiate a withdrawal flow.`)}`,
      'status = "live"',
      '',
    );
  } else if (answers.profile === 'soroban-issuer') {
    lines.push(
      '# Soroban smart-contract token (SEP-41).',
      '[[CURRENCIES]]',
      `code = ${tomlString(answers.assetCode ?? 'SRBN')}`,
      `contract = ${tomlString(answers.assetContract ?? DEFAULT_CONTRACT_ID)}`,
      'display_decimals = 7',
      `name = ${tomlString(answers.assetName ?? 'Soroban Token')}`,
      `desc = ${tomlString(answers.assetDesc ?? 'A SEP-41 Soroban smart-contract token.')}`,
      'fixed_number = 1000000',
      'is_asset_anchored = false',
      'status = "live"',
      '',
    );
  } else if (answers.profile === 'validator') {
    lines.push(
      '# Stellar Core validator node and history archive.',
      '[[VALIDATORS]]',
      `ALIAS = ${tomlString(answers.validatorAlias ?? 'example-validator')}`,
      `DISPLAY_NAME = ${tomlString(answers.validatorDisplayName ?? 'Example Core Validator')}`,
      `HOST = ${tomlString(answers.validatorHost ?? 'core.example.com:11625')}`,
      `PUBLIC_KEY = ${tomlString(answers.validatorPublicKey ?? DEFAULT_VALIDATOR_KEY)}`,
      `HISTORY = ${tomlString(answers.validatorHistoryUrl ?? 'https://history.example.com/prd/core-live/core_live_001/')}`,
      '',
    );
  }

  return lines.join('\n');
}

function validateAnswers(answers: WizardAnswers): void {
  const checks: [string, string | undefined][] = [
    ['orgName', validateNonEmpty(answers.orgName)],
    ['orgUrl', validateHttpsUrl(answers.orgUrl)],
    ['orgDescription', validateNonEmpty(answers.orgDescription)],
    ['orgOfficialEmail', validateEmail(answers.orgOfficialEmail)],
    ['orgSupportEmail', validateEmail(answers.orgSupportEmail)],
    ['principalName', validateNonEmpty(answers.principalName)],
    ['principalEmail', validateEmail(answers.principalEmail)],
  ];

  if (answers.profile === 'anchor-sep24' || answers.profile === 'anchor-sep31') {
    checks.push(
      ['signingKey', validatePublicKey(answers.signingKey ?? '')],
      ['apiBaseUrl', validateHttpsUrl(answers.apiBaseUrl ?? '')],
      ['assetIssuer', validatePublicKey(answers.assetIssuer ?? '')],
      ['assetCode', validateNonEmpty(answers.assetCode ?? '')],
    );
  } else if (answers.profile === 'validator') {
    checks.push(
      ['validatorAlias', validateNonEmpty(answers.validatorAlias ?? '')],
      ['validatorHost', validateHostPort(answers.validatorHost ?? '')],
      ['validatorPublicKey', validatePublicKey(answers.validatorPublicKey ?? '')],
      ['validatorHistoryUrl', validateHttpsUrl(answers.validatorHistoryUrl ?? '')],
    );
  } else if (answers.profile === 'soroban-issuer') {
    checks.push(
      ['assetCode', validateNonEmpty(answers.assetCode ?? '')],
      ['assetContract', validateContractId(answers.assetContract ?? '')],
    );
  }

  for (const [field, err] of checks) {
    if (err) {
      throw new Error(`Invalid value for "${field}": ${err}`);
    }
  }
}

export class TomlInitWizard {
  async run(options: WizardRunOptions = {}): Promise<WizardResult> {
    let fileAnswers: Partial<WizardAnswers> = {};
    if (options.answersFile) {
      const raw = await readFile(options.answersFile, 'utf8');
      fileAnswers = JSON.parse(raw) as Partial<WizardAnswers>;
    }

    const mergedInput: Partial<WizardAnswers> = {
      ...fileAnswers,
      ...options.answers,
      ...(options.profile ? { profile: options.profile } : {}),
    };

    const answers = options.nonInteractive
      ? this.resolveNonInteractive(mergedInput)
      : await this.collectInteractive(
          mergedInput,
          options.input ?? process.stdin,
          options.output ?? process.stdout,
        );

    validateAnswers(answers);
    const toml = renderTomlBlueprint(answers);

    let written = false;
    if (options.outputPath) {
      if (!options.force) {
        const exists = await access(options.outputPath).then(
          () => true,
          () => false,
        );
        if (exists) {
          throw new Error(
            `Refusing to overwrite existing file "${options.outputPath}". Pass --force to overwrite.`,
          );
        }
      }
      await mkdir(dirname(options.outputPath), { recursive: true });
      await writeFile(options.outputPath, toml, 'utf8');
      written = true;
    }

    return {
      profile: answers.profile,
      toml,
      outputPath: options.outputPath,
      written,
    };
  }

  private resolveNonInteractive(partial: Partial<WizardAnswers>): WizardAnswers {
    const profile = partial.profile ?? 'anchor-sep24';
    if (!isWizardProfile(profile)) {
      throw new Error(
        `Unknown profile "${String(profile)}". Expected one of: ${WIZARD_PROFILES.join(', ')}.`,
      );
    }
    return {
      ...defaultAnswersFor(profile),
      ...partial,
      profile,
    };
  }

  private async collectInteractive(
    initial: Partial<WizardAnswers>,
    input: Readable,
    output: Writable,
  ): Promise<WizardAnswers> {
    const rl = createInterface({ input, output });
    try {
      const promptField = async (
        label: string,
        defaultValue: string,
        validator: (value: string) => string | undefined,
      ): Promise<string> => {
        for (;;) {
          const raw = await rl.question(`${label} [${defaultValue}]: `);
          const value = raw.trim() || defaultValue;
          const error = validator(value);
          if (!error) return value;
          output.write(`  Invalid input: ${error}\n`);
        }
      };

      const profileStr = await promptField(
        `Profile (${WIZARD_PROFILES.join(' | ')})`,
        initial.profile ?? 'anchor-sep24',
        (v) => (isWizardProfile(v) ? undefined : `Expected one of: ${WIZARD_PROFILES.join(', ')}.`),
      );
      const profile = profileStr as WizardProfile;
      const defaults = { ...defaultAnswersFor(profile), ...initial, profile };

      const orgName = await promptField('Organization name', defaults.orgName, validateNonEmpty);
      const orgUrl = await promptField('Organization URL', defaults.orgUrl, validateHttpsUrl);
      const orgDescription = await promptField(
        'Organization description',
        defaults.orgDescription,
        validateNonEmpty,
      );
      const orgOfficialEmail = await promptField(
        'Official email',
        defaults.orgOfficialEmail,
        validateEmail,
      );
      const orgSupportEmail = await promptField(
        'Support email',
        defaults.orgSupportEmail,
        validateEmail,
      );
      const principalName = await promptField(
        'Principal name',
        defaults.principalName,
        validateNonEmpty,
      );
      const principalEmail = await promptField(
        'Principal email',
        defaults.principalEmail,
        validateEmail,
      );

      const answers: WizardAnswers = {
        ...defaults,
        profile,
        orgName,
        orgUrl,
        orgDescription,
        orgOfficialEmail,
        orgSupportEmail,
        principalName,
        principalEmail,
      };

      if (profile === 'anchor-sep24' || profile === 'anchor-sep31') {
        answers.apiBaseUrl = await promptField(
          'API base URL',
          defaults.apiBaseUrl!,
          validateHttpsUrl,
        );
        answers.signingKey = await promptField(
          'SEP-10 Signing key (G...)',
          defaults.signingKey!,
          validatePublicKey,
        );
        answers.assetCode = await promptField('Asset code', defaults.assetCode!, validateNonEmpty);
        answers.assetIssuer = await promptField(
          'Asset issuer public key (G...)',
          defaults.assetIssuer!,
          validatePublicKey,
        );
      } else if (profile === 'validator') {
        answers.validatorAlias = await promptField(
          'Validator alias',
          defaults.validatorAlias!,
          validateNonEmpty,
        );
        answers.validatorHost = await promptField(
          'Validator host:port',
          defaults.validatorHost!,
          validateHostPort,
        );
        answers.validatorPublicKey = await promptField(
          'Validator public key (G...)',
          defaults.validatorPublicKey!,
          validatePublicKey,
        );
        answers.validatorHistoryUrl = await promptField(
          'Validator history archive URL',
          defaults.validatorHistoryUrl!,
          validateHttpsUrl,
        );
      } else if (profile === 'soroban-issuer') {
        answers.assetCode = await promptField('Token code', defaults.assetCode!, validateNonEmpty);
        answers.assetContract = await promptField(
          'Soroban contract ID (C...)',
          defaults.assetContract!,
          validateContractId,
        );
      }

      return answers;
    } finally {
      rl.close();
    }
  }
}
