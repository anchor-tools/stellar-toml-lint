import { record, text, errorMessage } from './common.js';
import type { ComplianceFinding } from './common.js';
import { LeiComplianceVerifier } from './leiVerifier.js';
import { Iso4217CurrencyValidator } from './iso4217Validator.js';
import { probePublicDisclosure } from './disclosureProbe.js';
import { isEmail } from '../predicates.js';

export type MicaClassification = 'EMT' | 'ART' | 'OTHER' | 'UNDETERMINED';
export interface MicaCurrencyReadiness {
  code: string | null;
  classification: MicaClassification;
  checksPassed: number;
  checksTotal: number;
  whitepaperReachable: boolean | null;
}
export interface MicaReadiness {
  ok: boolean;
  complete: boolean;
  scope: 'Technical disclosure readiness; metadata classification is not a legal determination';
  checkedAt: string;
  currencies: MicaCurrencyReadiness[];
  findings: ComplianceFinding[];
}
export interface MicaOptions {
  online?: boolean;
  now?: () => number;
  /** Trusted probe injection for offline fixtures; called only with online=true. */
  probeUrl?: (url: string) => Promise<boolean>;
}
const ARTICLE =
  'https://www.esma.europa.eu/publications-and-data/interactive-single-rulebook/mica/';
function httpsUrl(value: unknown): string {
  const source = text(value),
    url = new URL(source);
  if (url.protocol !== 'https:' || url.username || url.password || (url.port && url.port !== '443'))
    throw new Error('Use an HTTPS disclosure URL without embedded credentials on port 443');
  return source;
}

/** MiCA metadata checklist, with explicit unknown reachability and no legal certification. */
export class MicaComplianceValidator {
  constructor(private readonly options: MicaOptions = {}) {}
  async validate(input: unknown): Promise<MicaReadiness> {
    const now = this.options.now?.() ?? Date.now();
    if (!Number.isFinite(now) || Math.abs(now) > 8.64e15)
      throw new Error('Invalid reference clock');
    const result: MicaReadiness = {
      ok: false,
      complete: true,
      scope: 'Technical disclosure readiness; metadata classification is not a legal determination',
      checkedAt: new Date(now).toISOString(),
      currencies: [],
      findings: [],
    };
    const add = (
      rule: string,
      path: string,
      message: string,
      severity: ComplianceFinding['severity'] = 'error',
    ): void => {
      result.findings.push({ rule: 'mica/' + rule, path, message, severity });
    };
    try {
      const doc = record(input),
        documentation = doc.DOCUMENTATION === undefined ? {} : record(doc.DOCUMENTATION);
      const compliance = doc.COMPLIANCE === undefined ? {} : record(doc.COMPLIANCE);
      const policy = compliance.MICA === undefined ? {} : record(compliance.MICA);
      if (!Array.isArray(doc.CURRENCIES) || doc.CURRENCIES.length === 0)
        throw new Error('Provide at least one CURRENCIES entry');
      for (let i = 0; i < doc.CURRENCIES.length; i++) {
        const currency = record(doc.CURRENCIES[i]),
          path = `CURRENCIES[${i}]`;
        const local = currency.mica === undefined ? {} : record(currency.mica);
        const declaration = { ...policy, ...local };
        const references = declaration.reference_assets;
        let classification: MicaClassification = 'UNDETERMINED';
        if (references !== undefined) {
          if (
            !Array.isArray(references) ||
            references.length === 0 ||
            references.some((value) => typeof value !== 'string' || value.trim() === '')
          )
            throw new Error('reference_assets must be a nonempty array of asset identifiers');
          const unique = [...new Set(references as string[])];
          classification =
            unique.length === 1 &&
            new Iso4217CurrencyValidator().validateAsset(unique[0]).kind === 'currency'
              ? 'EMT'
              : 'ART';
        } else if (currency.anchor_asset_type === 'fiat') {
          if (
            new Iso4217CurrencyValidator().validateAsset(currency.anchor_asset).kind === 'currency'
          )
            classification = 'EMT';
        } else if (
          currency.anchor_asset_type === 'commodity' ||
          currency.anchor_asset_type === 'basket'
        )
          classification = 'ART';
        else if (
          currency.is_asset_anchored === false ||
          currency.anchor_asset_type === 'crypto' ||
          currency.anchor_asset_type === 'utility'
        )
          classification = 'OTHER';
        const item: MicaCurrencyReadiness = {
          code: typeof currency.code === 'string' ? currency.code : null,
          classification,
          checksPassed: 0,
          checksTotal: 0,
          whitepaperReachable: null,
        };
        result.currencies.push(item);
        if (classification === 'UNDETERMINED') {
          add(
            'classification',
            path,
            'MiCA Article 3: declared metadata does not establish a single official-currency peg, asset basket, or other token; classification remains undetermined',
          );
          result.complete = false;
          continue;
        }
        if (
          declaration.classification !== undefined &&
          declaration.classification !== classification
        )
          add(
            'contradictory-classification',
            path + '.mica.classification',
            `MiCA Article 3: declared ${String(declaration.classification)} conflicts with metadata-derived ${classification}`,
          );
        if (classification === 'OTHER') {
          result.complete = false;
          add(
            'other-unassessed',
            path,
            'MiCA Title II / Article 6 disclosures for other tokens are outside this EMT/ART checklist',
            'warning',
          );
          continue;
        }
        const check = (rule: string, field: string, action: () => void): void => {
          item.checksTotal++;
          try {
            action();
            item.checksPassed++;
          } catch (error) {
            add(rule, field, `MiCA Articles 19/51 disclosure checklist: ${errorMessage(error)}`);
          }
        };
        let whitepaper: string | undefined;
        check('whitepaper', path + '.mica.whitepaper_url', () => {
          whitepaper = httpsUrl(declaration.whitepaper_url);
        });
        const lei = await new LeiComplianceVerifier({ now: () => now }).verify(
          documentation.ORG_LEI,
        );
        check('lei', 'DOCUMENTATION.ORG_LEI', () => {
          if (!lei.syntaxValid || !lei.checksumValid)
            throw new Error(
              'MiCA whitepaper issuer identification (Articles 19/51 and Annexes II/III): publish a valid ISO 17442 LEI',
            );
        });
        check('authority', 'DOCUMENTATION.ORG_LICENSING_AUTHORITY', () => {
          text(documentation.ORG_LICENSING_AUTHORITY);
        });
        check('license-id', 'COMPLIANCE.MICA.licensing_id', () => {
          text(declaration.licensing_id);
        });
        check('redemption', path + '.mica.redemption_policy_url', () => {
          httpsUrl(declaration.redemption_policy_url);
          if (classification === 'EMT' && declaration.redemption_at_par !== true)
            throw new Error(
              'MiCA Article 49: declare redemption at par for an EMT; a published policy must support the declaration',
            );
        });
        check('reserves', path + '.mica.reserve_composition_url', () => {
          httpsUrl(declaration.reserve_composition_url);
        });
        check('complaints', 'COMPLIANCE.MICA.complaints_email', () => {
          if (!isEmail(declaration.complaints_email))
            throw new Error(
              'MiCA Article 31 (ART) / issuer disclosure checklist: provide a complaints/dispute contact email',
            );
        });
        if (classification === 'EMT') {
          check('emt-interest', path + '.mica', () => {
            if (
              declaration.offers_interest === true ||
              declaration.offers_yield === true ||
              (declaration.interest_rate !== undefined &&
                declaration.interest_rate !== '0' &&
                declaration.interest_rate !== 0)
            )
              throw new Error(
                'MiCA Article 50 prohibits EMT holding-time interest or equivalent yield; the declared remuneration contradicts the EMT claim',
              );
          });
          const marketing = [currency.desc, currency.conditions]
            .filter((value) => typeof value === 'string')
            .join(' ');
          if (
            /\b(?:earn|earns|earning|paying|pays|guaranteed)\b.{0,50}\b(?:interest|yield|apy)\b/i.test(
              marketing,
            )
          )
            add(
              'emt-yield-claim',
              path + '.desc',
              'MiCA Article 50: possible interest/yield marketing claim requires review; text matching does not determine legal applicability',
              'warning',
            );
        }
        item.checksTotal++;
        if (whitepaper !== undefined && this.options.online === true) {
          try {
            item.whitepaperReachable = await (this.options.probeUrl ?? probePublicDisclosure)(
              whitepaper,
            );
            if (item.whitepaperReachable) item.checksPassed++;
            else
              add(
                'whitepaper-unreachable',
                path + '.mica.whitepaper_url',
                'MiCA Articles 19/51: whitepaper HEAD probe did not return a successful HTTPS response',
              );
          } catch (error) {
            add(
              'whitepaper-unavailable',
              path + '.mica.whitepaper_url',
              `Whitepaper reachability undetermined: ${errorMessage(error)}`,
              'warning',
            );
            result.complete = false;
          }
        } else {
          add(
            'whitepaper-not-checked',
            path + '.mica.whitepaper_url',
            'Whitepaper reachability has not been checked; use explicit online mode or recorded probe evidence',
            'warning',
          );
          result.complete = false;
        }
      }
    } catch (error) {
      add('invalid-document', '', errorMessage(error));
      result.complete = false;
    }
    result.ok = result.complete && result.findings.length === 0;
    return result;
  }
  toMarkdown(report: MicaReadiness): string {
    const escape = (value: string): string =>
      value.replace(/[|\r\n]/g, ' ').replace(/[\\`*_{}[\]<>]/g, '\\$&');
    const lines = [
      '# MiCA technical readiness',
      '',
      report.scope,
      '',
      `Checked: ${report.checkedAt}`,
      '',
      '| Token | Metadata class | Checks passed | Whitepaper reachable |',
      '|---|---|---|---|',
    ];
    for (const currency of report.currencies)
      lines.push(
        `| ${escape(currency.code ?? '(missing code)')} | ${currency.classification} | ${currency.checksPassed}/${currency.checksTotal} | ${currency.whitepaperReachable === null ? 'unconfirmed' : String(currency.whitepaperReachable)} |`,
      );
    lines.push('', 'Rule references: ' + ARTICLE, '');
    for (const finding of report.findings)
      lines.push(`- ${finding.rule}: ${escape(finding.message)} (${escape(finding.path)})`);
    return lines.join('\n') + '\n';
  }
}
