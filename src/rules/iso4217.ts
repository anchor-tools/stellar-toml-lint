import type { Rule } from '../types.js';
import { Iso4217CurrencyValidator } from '../compliance/iso4217Validator.js';

/** The schema check is opt-in: ISO display precision is stricter than SEP-1. */
export const iso4217Rules: Rule[] = [
  {
    id: 'currencies/iso4217',
    category: 'currencies',
    severity: 'warning',
    description: 'Check fiat anchor codes and display scales against the dated ISO 4217 registry',
    run(ctx) {
      if (
        ctx.options.rules?.['currencies/iso4217'] === undefined ||
        ctx.options.rules['currencies/iso4217'] === 'off'
      )
        return;
      for (const finding of new Iso4217CurrencyValidator().validate(ctx.doc).findings) {
        ctx.report({
          rule: 'currencies/iso4217',
          category: 'currencies',
          message: finding.message,
          path: finding.path,
          position: ctx.locate(finding.path),
          helpUri:
            'https://www.six-group.com/en/products-services/financial-information/market-reference-data/data-standards.html',
          suggestion:
            'Verify the currency code and official minor units; document intentional sub-cent display precision explicitly.',
        });
      }
    },
  },
];
