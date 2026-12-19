import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { isEmail } from '../predicates.js';
import { isBlockedIp } from '../security/ssrfScanner.js';
import { durationEnd, errorMessage, record, text } from './common.js';
import type { ComplianceFinding } from './common.js';

const EU = 'AT BE BG HR CY CZ DK EE FI FR DE GR HU IE IT LV LT LU MT NL PL PT RO SK SI ES SE'.split(
  ' ',
);
const REGIONS: Record<string, readonly string[]> = {
  EU,
  EEA: [...EU, 'IS', 'LI', 'NO'],
  UK: ['GB'],
  GB: ['GB'],
  US: ['US'],
  BR: ['BR'],
  SG: ['SG'],
  'eu-central-1': ['DE'],
  'eu-west-1': ['IE'],
  'eu-west-2': ['GB'],
  'eu-west-3': ['FR'],
  'eu-north-1': ['SE'],
  'eu-south-1': ['IT'],
  'eu-south-2': ['ES'],
  'eu-central-2': ['CH'],
  'us-east-1': ['US'],
  'us-east-2': ['US'],
  'us-west-1': ['US'],
  'us-west-2': ['US'],
  'sa-east-1': ['BR'],
  'ap-southeast-1': ['SG'],
};
const TRANSFERS = ['SCC', 'BCR', 'ADEQUACY', 'CONSENT', 'NONE'];
const COUNTRY_CODES = new Set(
  'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'.split(
    ' ',
  ),
);

export interface DataResidencyOptions {
  dnsResolver?: (hostname: string) => Promise<string[]>;
  /** Return an ISO 3166-1 alpha-2 code from a trusted IP database, or null if unknown. */
  geoLookup?: (ip: string) => Promise<string | null>;
  fetchImpl?: typeof fetch;
  now?: () => number;
  amlMinimumRetention?: string;
  timeoutMs?: number;
}
export interface DataGovernanceMatrix {
  ok: boolean;
  complete: boolean;
  checkedAt: string;
  declaredStorageRegions: string[];
  retentionPeriod: string | null;
  amlMinimumRetention: string;
  deletionAfterClosure: string | null;
  dpoEmail: string | null;
  transferMechanism: string | null;
  kycHostname: string | null;
  hostingScope: 'KYC endpoint only; IP geolocation does not establish storage residency';
  hosting: { ip: string; countryCode: string | null; matchesDisclosure: boolean | null }[];
  findings: ComplianceFinding[];
}

function regionCountries(region: string): readonly string[] {
  if (Object.hasOwn(REGIONS, region)) return REGIONS[region]!;
  if (COUNTRY_CODES.has(region)) return [region];
  throw new Error(
    `Unsupported storage region ${region}; use an ISO country, EU/EEA/UK, or a documented cloud region`,
  );
}

async function timed<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout>;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('Hosting lookup timed out')), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer!);
  }
}

/** Audit disclosure consistency. Hosting is evidence about an endpoint, never proof of storage. */
export class DataResidencyAuditor {
  private readonly now: () => number;
  private readonly timeout: number;
  private readonly minimum: string;
  private readonly resolver: (hostname: string) => Promise<string[]>;
  private readonly locate: (ip: string) => Promise<string | null>;

  constructor(options: DataResidencyOptions = {}) {
    this.now = options.now ?? Date.now;
    this.timeout = options.timeoutMs ?? 5000;
    this.minimum = options.amlMinimumRetention ?? 'P5Y';
    if (!Number.isSafeInteger(this.timeout) || this.timeout <= 0 || this.timeout > 60000)
      throw new Error('timeoutMs must be in 1–60000');
    durationEnd(this.minimum, Date.UTC(2024, 0, 1));
    this.resolver =
      options.dnsResolver ??
      (async (host) => (await lookup(host, { all: true })).map((answer) => answer.address));
    const fetchImpl = options.fetchImpl ?? fetch;
    this.locate =
      options.geoLookup ??
      (async (ip) => {
        // No hostname heuristics: use actual IP country evidence or report an incomplete audit.
        const response = await fetchImpl(`https://ipwho.is/${encodeURIComponent(ip)}`, {
          redirect: 'error',
          signal: AbortSignal.timeout(this.timeout),
        });
        if (!response.ok) throw new Error(`IP geolocation returned HTTP ${response.status}`);
        const body = record(await response.json());
        return body.success === true && typeof body.country_code === 'string'
          ? body.country_code
          : null;
      });
  }

  async audit(input: unknown): Promise<DataGovernanceMatrix> {
    const now = this.now();
    if (!Number.isFinite(now) || Math.abs(now) > 8.64e15)
      throw new Error('Invalid reference clock');
    const result: DataGovernanceMatrix = {
      ok: false,
      complete: false,
      checkedAt: new Date(now).toISOString(),
      declaredStorageRegions: [],
      retentionPeriod: null,
      amlMinimumRetention: this.minimum,
      deletionAfterClosure: null,
      dpoEmail: null,
      transferMechanism: null,
      kycHostname: null,
      hostingScope: 'KYC endpoint only; IP geolocation does not establish storage residency',
      hosting: [],
      findings: [],
    };
    const add = (
      rule: string,
      path: string,
      message: string,
      severity: ComplianceFinding['severity'] = 'error',
    ): void => {
      result.findings.push({ rule: `residency/${rule}`, path, message, severity });
    };
    let document: Record<string, unknown>;
    try {
      document = record(input);
    } catch (error) {
      add('invalid-document', '', errorMessage(error));
      return result;
    }
    let documentation: Record<string, unknown> = {};
    try {
      if (document.DOCUMENTATION !== undefined) documentation = record(document.DOCUMENTATION);
    } catch (error) {
      add('invalid-documentation', 'DOCUMENTATION', errorMessage(error));
    }
    const allowed = new Set<string>();
    try {
      const compliance = record(document.COMPLIANCE);
      const governance = record(compliance.DATA_GOVERNANCE);
      if (!Array.isArray(governance.storage_regions) || governance.storage_regions.length === 0)
        throw new Error('Disclose at least one storage region');
      for (const raw of governance.storage_regions) {
        const region = text(raw);
        if (result.declaredStorageRegions.includes(region))
          throw new Error('Duplicate storage region');
        const countries = regionCountries(region);
        result.declaredStorageRegions.push(region);
        countries.forEach((country) => allowed.add(country));
      }
      const contact = governance.dpo_email ?? documentation.ORG_DPO_EMAIL;
      if (!isEmail(contact))
        add(
          'missing-dpo',
          'DOCUMENTATION.ORG_DPO_EMAIL',
          'Disclose a valid DPO email in DATA_GOVERNANCE.dpo_email or DOCUMENTATION.ORG_DPO_EMAIL',
        );
      else result.dpoEmail = text(contact);
      const retention = text(governance.retention_period);
      result.retentionPeriod = retention;
      const declaredMinimum =
        governance.aml_minimum_retention === undefined
          ? this.minimum
          : text(governance.aml_minimum_retention);
      // Compare calendar durations at the audit date, preserving leap years and month ends.
      const baselineEnd = durationEnd(this.minimum, now),
        minimumEnd = durationEnd(declaredMinimum, now);
      if (minimumEnd < baselineEnd)
        add(
          'minimum-weakened',
          'COMPLIANCE.DATA_GOVERNANCE.aml_minimum_retention',
          'Declared AML minimum is shorter than the configured minimum',
        );
      result.amlMinimumRetention = declaredMinimum;
      const requiredEnd = Math.max(baselineEnd, minimumEnd);
      const retentionEnd = durationEnd(retention, now);
      if (retentionEnd < requiredEnd)
        add(
          'retention-too-short',
          'COMPLIANCE.DATA_GOVERNANCE.retention_period',
          'Disclosed retention is shorter than the AML minimum',
        );
      const deletion = text(governance.deletion_after_closure);
      result.deletionAfterClosure = deletion;
      const deletionEnd = durationEnd(deletion, now);
      if (deletionEnd < requiredEnd || deletionEnd < retentionEnd)
        add(
          'contradictory-deletion',
          'COMPLIANCE.DATA_GOVERNANCE.deletion_after_closure',
          'Deletion is promised before the disclosed retention or AML minimum expires',
        );
      if (governance.transfer_mechanism !== undefined) {
        const mechanism = text(governance.transfer_mechanism);
        if (!TRANSFERS.includes(mechanism))
          throw new Error('Unknown cross-border transfer mechanism');
        result.transferMechanism = mechanism;
      }
      const countries = [...allowed];
      const zones = new Set(
        countries.map((country) =>
          EU.includes(country) || ['IS', 'LI', 'NO'].includes(country) ? 'EEA' : country,
        ),
      );
      if (
        zones.size > 1 &&
        (result.transferMechanism === null || result.transferMechanism === 'NONE')
      )
        add(
          'missing-transfer-mechanism',
          'COMPLIANCE.DATA_GOVERNANCE.transfer_mechanism',
          'Cross-border storage must disclose a transfer mechanism',
        );
      // A second public policy statement cannot silently contradict the structured declaration.
      if (
        documentation.ORG_RETENTION_PERIOD !== undefined &&
        durationEnd(documentation.ORG_RETENTION_PERIOD, now) !== retentionEnd
      )
        add(
          'conflicting-disclosure',
          'DOCUMENTATION.ORG_RETENTION_PERIOD',
          'Documentation and governance retention periods disagree',
        );
    } catch (error) {
      add('invalid-governance', 'COMPLIANCE.DATA_GOVERNANCE', errorMessage(error));
    }
    try {
      const url = new URL(text(document.KYC_SERVER));
      if (url.protocol !== 'https:' || url.username || url.password)
        throw new Error('KYC_SERVER must be HTTPS without credentials');
      result.kycHostname = url.hostname;
      const ips = [...new Set(await timed(this.resolver(url.hostname), this.timeout))];
      if (ips.length === 0 || ips.length > 64)
        throw new Error('Expected 1–64 resolved KYC endpoint addresses');
      for (const ip of ips) {
        if (!isIP(ip) || isBlockedIp(ip).blocked)
          throw new Error('KYC_SERVER resolved to a non-public or invalid IP address');
        const raw = await timed(this.locate(ip), this.timeout);
        const country = raw !== null && COUNTRY_CODES.has(raw) ? raw : null;
        const matchesDisclosure =
          country === null || allowed.size === 0 ? null : allowed.has(country);
        result.hosting.push({ ip, countryCode: country, matchesDisclosure });
        if (matchesDisclosure === null)
          add(
            'hosting-unverified',
            'KYC_SERVER',
            `No usable country or residency disclosure for ${ip}`,
            'warning',
          );
        else if (!matchesDisclosure)
          add(
            'hosting-mismatch',
            'KYC_SERVER',
            `KYC endpoint ${ip} is located in ${country}, outside the disclosed storage regions`,
          );
      }
      result.complete = result.hosting.every((host) => host.matchesDisclosure !== null);
    } catch (error) {
      add('hosting-unverified', 'KYC_SERVER', errorMessage(error), 'warning');
    }
    result.ok =
      result.complete && !result.findings.some((finding) => finding.severity !== 'warning');
    return result;
  }
}
