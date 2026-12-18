import { errorMessage, record, text, timestamp } from './common.js';
import type { ComplianceFinding } from './common.js';

const LEI = /^[0-9A-Z]{18}[0-9]{2}$/;
function mod97(value: string): bigint {
  let remainder = 0n;
  for (const character of value) {
    const digits = /[A-Z]/.test(character) ? String(character.charCodeAt(0) - 55) : character;
    for (const digit of digits) remainder = (remainder * 10n + BigInt(digit)) % 97n;
  }
  return remainder;
}

/** ISO 7064 Mod 97-10 check digits for an uppercase, 18-character LEI prefix. */
export function leiCheckDigits(prefix: string): string {
  if (!/^[0-9A-Z]{18}$/.test(prefix))
    throw new Error('LEI prefix must be 18 uppercase alphanumeric characters');
  return String(98n - mod97(prefix + '00')).padStart(2, '0');
}
export interface LeiOptions {
  fetchImpl?: typeof fetch;
  now?: () => number;
  timeoutMs?: number;
}
export interface LeiEvidence {
  online?: boolean;
  /** A recorded GLEIF JSON:API response; supplying evidence never enables network access. */
  gleifRecord?: unknown;
  documentation?: unknown;
}
export interface LeiVerification {
  ok: boolean;
  complete: boolean;
  lei: string | null;
  syntaxValid: boolean;
  checksumValid: boolean;
  registrationVerified: boolean;
  registrationStatus: string | null;
  legalName: string | null;
  jurisdiction: string | null;
  nextRenewalDate: string | null;
  checkedAt: string;
  findings: ComplianceFinding[];
}
function normalized(value: string): string {
  return value.normalize('NFKC').trim().replace(/\s+/g, ' ').toLocaleLowerCase('en');
}

/** Verify identifier arithmetic offline, and registration only from explicit GLEIF evidence. */
export class LeiComplianceVerifier {
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly timeout: number;
  constructor(options: LeiOptions = {}) {
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.now = options.now ?? Date.now;
    this.timeout = options.timeoutMs ?? 5000;
    if (!Number.isSafeInteger(this.timeout) || this.timeout < 1 || this.timeout > 60000)
      throw new Error('timeoutMs must be in 1–60000');
  }
  async verify(input: unknown, evidence: LeiEvidence = {}): Promise<LeiVerification> {
    const now = this.now();
    if (!Number.isFinite(now) || Math.abs(now) > 8.64e15)
      throw new Error('Invalid reference clock');
    const result: LeiVerification = {
      ok: false,
      complete: false,
      lei: typeof input === 'string' ? input : null,
      syntaxValid: typeof input === 'string' && LEI.test(input),
      checksumValid: false,
      registrationVerified: false,
      registrationStatus: null,
      legalName: null,
      jurisdiction: null,
      nextRenewalDate: null,
      checkedAt: new Date(now).toISOString(),
      findings: [],
    };
    const add = (
      rule: string,
      message: string,
      severity: ComplianceFinding['severity'] = 'error',
    ): void => {
      result.findings.push({
        rule: 'lei/' + rule,
        path: 'DOCUMENTATION.ORG_LEI',
        message,
        severity,
      });
    };
    if (!result.syntaxValid) {
      add(
        'syntax',
        'ISO 17442 LEI must contain 18 uppercase alphanumeric characters followed by two digits',
      );
      return result;
    }
    const lei = input as string;
    result.checksumValid = mod97(lei) === 1n;
    if (!result.checksumValid) {
      add(
        'checksum',
        `ISO 7064 Mod 97-10 check digits should be ${leiCheckDigits(lei.slice(0, 18))}`,
      );
      return result;
    }
    result.ok = true;
    let raw = evidence.gleifRecord;
    if (raw === undefined && evidence.online === true) {
      try {
        const response = await this.fetchImpl(`https://api.gleif.org/api/v1/lei-records/${lei}`, {
          redirect: 'error',
          signal: AbortSignal.timeout(this.timeout),
        });
        if (!response.ok) throw new Error(`GLEIF returned HTTP ${response.status}`);
        const body = await response.text();
        if (Buffer.byteLength(body, 'utf8') > 102400)
          throw new Error('GLEIF record exceeds 100 KiB');
        raw = JSON.parse(body) as unknown;
      } catch (error) {
        add(
          'unavailable',
          `Registration verification unavailable: ${errorMessage(error)}`,
          'warning',
        );
        return result;
      }
    }
    if (raw === undefined) {
      add(
        'not-checked',
        'Check digits are valid; GLEIF registration, entity and renewal status have not been checked',
        'warning',
      );
      return result;
    }
    try {
      const data = record(record(raw).data);
      const attributes = record(data.attributes);
      if (data.id !== lei || attributes.lei !== lei)
        throw new Error('GLEIF record does not identify the requested LEI');
      const entity = record(attributes.entity),
        registration = record(attributes.registration);
      result.registrationStatus = text(registration.status);
      result.legalName = text(record(entity.legalName).name);
      result.jurisdiction = text(entity.jurisdiction);
      result.nextRenewalDate = text(registration.nextRenewalDate);
      const renewal = timestamp(result.nextRenewalDate);
      result.registrationVerified = true;
      result.complete = true;
      if (result.registrationStatus !== 'ISSUED')
        add(
          'registration-status',
          `GLEIF registration status is ${result.registrationStatus}, not ISSUED; LAPSED describes an unrenewed registration, not entity inactivity`,
        );
      if (renewal <= now)
        add('renewal-overdue', `GLEIF renewal was due ${result.nextRenewalDate}`, 'warning');
      else if (renewal - now <= 30 * 86400000)
        add(
          'renewal-due',
          `GLEIF renewal is due within 30 days: ${result.nextRenewalDate}`,
          'warning',
        );
      if (evidence.documentation !== undefined) {
        const documentation = record(evidence.documentation);
        if (
          documentation.ORG_NAME !== undefined &&
          normalized(text(documentation.ORG_NAME)) !== normalized(result.legalName)
        )
          add('entity-name', 'Declared ORG_NAME does not match the GLEIF legal entity name');
        const declaredJurisdiction = documentation.ORG_JURISDICTION;
        if (
          declaredJurisdiction !== undefined &&
          text(declaredJurisdiction) !== result.jurisdiction
        )
          add(
            'jurisdiction',
            'Declared ORG_JURISDICTION does not match the GLEIF legal jurisdiction',
          );
        if (documentation.ORG_PHYSICAL_ADDRESS !== undefined) {
          const country = text(record(entity.legalAddress).country);
          const tail = text(documentation.ORG_PHYSICAL_ADDRESS).split(',').at(-1)!.trim();
          const countryName = new Intl.DisplayNames(['en'], { type: 'region' }).of(country);
          if (
            normalized(tail) !== normalized(country) &&
            normalized(tail) !== normalized(countryName!)
          )
            add(
              'address-country',
              'The final country component of ORG_PHYSICAL_ADDRESS does not match GLEIF legalAddress.country; provide a comma-separated ISO country code or English country name',
            );
        }
      }
    } catch (error) {
      result.complete = false;
      result.registrationVerified = false;
      add('invalid-evidence', `Cannot verify GLEIF evidence: ${errorMessage(error)}`);
    }
    result.ok = !result.findings.some(
      (finding) => finding.severity === 'error' || finding.severity === 'critical',
    );
    return result;
  }
}
