import { ISO3166_ALPHA2_TO_ALPHA3, ISO3166_ALPHA3_TO_ALPHA2 } from '../compliance/iso3166Data.js';

export type Sep9FieldType = 'string' | 'date' | 'number' | 'binary';
export type Sep9FieldCategory = 'natural' | 'organization' | 'financial' | 'card';

export type Sep9ValueFormat =
  | 'text'
  | 'e164'
  | 'iso-date'
  | 'country-alpha2'
  | 'country-alpha3'
  | 'bcp47'
  | 'email'
  | 'url'
  | 'ip'
  | 'sex'
  | 'bank-account-type'
  | 'card-expiry'
  | 'cvc'
  | 'isco'
  | 'binary'
  | 'number';

export interface Sep9FieldDefinition {
  readonly name: string;
  readonly type: Sep9FieldType;
  readonly category: Sep9FieldCategory;
  readonly description: string;
  readonly format: Sep9ValueFormat;
  readonly pattern: RegExp;
  readonly required: boolean;
  readonly aliases?: readonly string[];
  readonly values?: readonly string[];
  readonly deprecated?: boolean;
}

export const SEP9_E164_PATTERN = /^\+[1-9]\d{1,14}$/;
export const SEP9_ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
export const SEP9_ALPHA2_PATTERN = /^[A-Za-z]{2}$/;
export const SEP9_ALPHA3_PATTERN = /^[A-Za-z]{3}$/;
export const SEP9_EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export const SEP9_URL_PATTERN = /^https?:\/\/[^\s/$.?#].[^\s]*$/i;
export const SEP9_BCP47_PATTERN = /^(?:x|[A-Za-z]{2,8})(?:-[A-Za-z0-9]{1,8})*$/;
export const SEP9_CARD_EXPIRY_PATTERN = /^\d{2}-(?:0[1-9]|1[0-2])$/;
export const SEP9_CVC_PATTERN = /^\d{3,4}$/;
export const SEP9_CARD_NUMBER_PATTERN = /^\d{12,19}$/;
export const SEP9_ISCO_PATTERN = /^\d{1,4}$/;
export const SEP9_NUMBER_PATTERN = /^-?\d+(?:\.\d+)?$/;
export const SEP9_TEXT_PATTERN = /^[\s\S]*$/;
export const SEP9_BINARY_PATTERN = /^[\s\S]+$/;
export const SEP9_IP_PATTERN = /^[0-9A-Fa-f:.]+$/;

export const SEP9_COUNTRY_ALPHA2: ReadonlySet<string> = new Set(
  Object.keys(ISO3166_ALPHA2_TO_ALPHA3),
);
export const SEP9_COUNTRY_ALPHA3: ReadonlySet<string> = new Set(
  Object.keys(ISO3166_ALPHA3_TO_ALPHA2),
);

export const ISO639_1_CODES: ReadonlySet<string> = new Set(
  'aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce ch co cr cs cu cv cy da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia id ie ig ii ik io is it iu ja jv ka kg ki kj kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo lt lu lv mg mh mi mk ml mn mr ms mt my na nb nd ne ng nl nn no nr nv ny oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg si sk sl sm sn so sq sr ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty ug uk ur uz ve vi vo wa wo xh yi yo za zh zu'.split(
    ' ',
  ),
);

export const ISO639_2_CODES: ReadonlySet<string> = new Set(
  'aar abk ace ach ada ady afa afh afr ain aka akk alb ale alg alt amh ang anp apa ara arc arg arm arn arp art arw asm ast ath aus ava ave awa aym aze bad bai bak bal bam ban baq bas bat bej bel bem ben ber bho bih bik bin bis bla bnt bod bos bra bre btk bua bug bul bur byn cad cai car cat cau ceb cel ces cha chb che chg chi chk chm chn cho chp chr chu chv chy cmc cnr cop cor cos cpe cpf cpp cre crh crp csb cus cym cze dak dan dar day del den deu dgr din div doi dra dsb dua dum dut dyu dzo efi egy eka ell elx eng enm epo est eus ewe ewo fan fao fas fat fij fil fin fiu fon fra fre frm fro frr frs fry ful fur gaa gay gba gem geo ger gez gil gla gle glg glv gmh goh gon gor got grb grc gre grn gsw guj gwi hai hat hau haw heb her hil him hin hit hmn hmo hrv hsb hun hup hye iba ibo ice ido iii ijo iku ile ilo ina inc ind ine inh ipk ira iro isl ita jav jbo jpn jpr jrb kaa kab kac kal kam kan kar kas kat kau kaw kaz kbd kha khi khm kho kik kin kir kmb kok kom kon kor kos kpe krc krl kro kru kua kum kur kut lad lah lam lao lat lav lez lim lin lit lol loz ltz lua lub lug lui lun luo lus mac mad mag mah mai mak mal man mao map mar mas may mdf mdr men mga mic min mis mkd mkh mlg mlt mnc mni mno moh mon mos mri msa mul mun mus mwl mwr mya myn myv nah nai nap nau nav nbl nde ndo nds nep new nia nic niu nld nno nob nog non nor nqo nso nub nwc nya nym nyn nyo nzi oci oji ori orm osa oss ota oto paa pag pal pam pan pap pau peo per phi phn pli pol pon por pra pro pus que raj rap rar roa roh rom ron rum run rup rus sad sag sah sai sal sam san sas sat scn sco sel sem sga sgn shn sid sin sio sit sla slk slo slv sma sme smi smj smn smo sms sna snd snk sog som son sot spa sqi srd srn srp srr ssa ssw suk sun sus sux swa swe syc syr tah tai tam tat tel tem ter tet tgk tgl tha tib tig tir tiv tkl tlh tli tmh tog ton tpi tsi tsn tso tuk tum tup tur tut tvl twi tyv udm uga uig ukr umb und urd uzb vai ven vie vol vot wak wal war was wel wen wln wol xal xho yao yap yid yor ypk zap zbl zen zgh zha zho znd zul zun zxx zza'.split(
    ' ',
  ),
);

interface FieldOptions {
  format?: Sep9ValueFormat;
  pattern?: RegExp;
  aliases?: readonly string[];
  values?: readonly string[];
  deprecated?: boolean;
}

function field(
  name: string,
  type: Sep9FieldType,
  category: Sep9FieldCategory,
  description: string,
  options: FieldOptions = {},
): Sep9FieldDefinition {
  const format =
    options.format ??
    (type === 'date'
      ? 'iso-date'
      : type === 'number'
        ? 'number'
        : type === 'binary'
          ? 'binary'
          : 'text');
  const pattern =
    options.pattern ??
    (format === 'e164'
      ? SEP9_E164_PATTERN
      : format === 'iso-date'
        ? SEP9_ISO_DATE_PATTERN
        : format === 'email'
          ? SEP9_EMAIL_PATTERN
          : format === 'url'
            ? SEP9_URL_PATTERN
            : format === 'bcp47'
              ? SEP9_BCP47_PATTERN
              : format === 'country-alpha2'
                ? SEP9_ALPHA2_PATTERN
                : format === 'country-alpha3'
                  ? SEP9_ALPHA3_PATTERN
                  : format === 'card-expiry'
                    ? SEP9_CARD_EXPIRY_PATTERN
                    : format === 'cvc'
                      ? SEP9_CVC_PATTERN
                      : format === 'isco'
                        ? SEP9_ISCO_PATTERN
                        : format === 'number'
                          ? SEP9_NUMBER_PATTERN
                          : format === 'binary'
                            ? SEP9_BINARY_PATTERN
                            : format === 'ip'
                              ? SEP9_IP_PATTERN
                              : SEP9_TEXT_PATTERN);
  return {
    name,
    type,
    category,
    description,
    format,
    pattern,
    required: false,
    ...(options.aliases === undefined ? {} : { aliases: options.aliases }),
    ...(options.values === undefined ? {} : { values: options.values }),
    ...(options.deprecated === undefined ? {} : { deprecated: options.deprecated }),
  };
}

export const SEP9_FIELDS: readonly Sep9FieldDefinition[] = [
  field('family_name', 'string', 'natural', 'Family or last name', {
    aliases: ['last_name'],
  }),
  field('last_name', 'string', 'natural', 'Family or last name'),
  field('given_name', 'string', 'natural', 'Given or first name', {
    aliases: ['first_name'],
  }),
  field('first_name', 'string', 'natural', 'Given or first name'),
  field('additional_name', 'string', 'natural', 'Middle name or other additional name'),
  field('address_country_code', 'string', 'natural', 'Country code for current address', {
    format: 'country-alpha3',
  }),
  field('state_or_province', 'string', 'natural', 'Name of state, province, region or prefecture'),
  field('city', 'string', 'natural', 'Name of city or town'),
  field('postal_code', 'string', 'natural', 'Postal or other code identifying the locale'),
  field('address', 'string', 'natural', 'Entire address as a multi-line string'),
  field('mobile_number', 'string', 'natural', 'Mobile phone number in E.164 format', {
    format: 'e164',
  }),
  field('mobile_number_format', 'string', 'natural', 'Expected format of mobile_number'),
  field('email_address', 'string', 'natural', 'Email address', { format: 'email' }),
  field('birth_date', 'date', 'natural', 'Date of birth'),
  field('birth_place', 'string', 'natural', 'Place of birth'),
  field('birth_country_code', 'string', 'natural', 'Country of birth code', {
    format: 'country-alpha3',
  }),
  field('tax_id', 'string', 'natural', 'Tax identifier in the customer country'),
  field('tax_id_name', 'string', 'natural', 'Name of the tax identifier'),
  field('occupation', 'number', 'natural', 'ISCO occupation code', { format: 'isco' }),
  field('employer_name', 'string', 'natural', 'Name of employer'),
  field('employer_address', 'string', 'natural', 'Address of employer'),
  field('language_code', 'string', 'natural', 'Primary language as a BCP-47 language tag', {
    format: 'bcp47',
  }),
  field('id_type', 'string', 'natural', 'Type of identity document'),
  field('id_country_code', 'string', 'natural', 'Country issuing the identity document', {
    format: 'country-alpha3',
  }),
  field('id_issue_date', 'date', 'natural', 'Identity document issue date'),
  field('id_expiration_date', 'date', 'natural', 'Identity document expiration date'),
  field('id_number', 'string', 'natural', 'Passport or identity document number'),
  field('photo_id_front', 'binary', 'natural', 'Image of the front of the photo ID'),
  field('photo_id_back', 'binary', 'natural', 'Image of the back of the photo ID'),
  field('notary_approval_of_photo_id', 'binary', 'natural', 'Image of notary approval'),
  field('ip_address', 'string', 'natural', 'IP address of the customer computer', {
    format: 'ip',
  }),
  field('photo_proof_residence', 'binary', 'natural', 'Image proving residence'),
  field('sex', 'string', 'natural', 'Sex of the customer', {
    values: ['male', 'female', 'other'],
  }),
  field('proof_of_income', 'binary', 'natural', 'Image of proof of income'),
  field('proof_of_liveness', 'binary', 'natural', 'Image or video proof of liveness'),
  field('referral_id', 'string', 'natural', 'Referral identifier or origin'),

  field('bank_name', 'string', 'financial', 'Name of the bank'),
  field('bank_account_type', 'string', 'financial', 'Bank account type', {
    values: ['checking', 'savings'],
  }),
  field('bank_account_number', 'string', 'financial', 'Number identifying the bank account'),
  field('bank_number', 'string', 'financial', 'Number identifying the bank'),
  field('bank_phone_number', 'string', 'financial', 'Bank phone number in E.164 format', {
    format: 'e164',
  }),
  field('bank_branch_number', 'string', 'financial', 'Number identifying the bank branch'),
  field('external_transfer_memo', 'string', 'financial', 'Destination tag or memo'),
  field('clabe_number', 'string', 'financial', 'Mexican CLABE bank account number'),
  field('cbu_number', 'string', 'financial', 'Argentine CBU or CVU number'),
  field('cbu_alias', 'string', 'financial', 'Argentine CBU or CVU alias'),
  field('mobile_money_number', 'string', 'financial', 'Mobile money number in E.164 format', {
    format: 'e164',
  }),
  field('mobile_money_provider', 'string', 'financial', 'Mobile money service provider'),
  field('crypto_address', 'string', 'financial', 'Cryptocurrency account address'),
  field('crypto_memo', 'string', 'financial', 'Deprecated destination tag or memo', {
    deprecated: true,
  }),

  field('organization.name', 'string', 'organization', 'Full organization name'),
  field('organization.VAT_number', 'string', 'organization', 'Organization VAT number'),
  field(
    'organization.registration_number',
    'string',
    'organization',
    'Organization registration number',
  ),
  field(
    'organization.registration_date',
    'string',
    'organization',
    'Organization registration date',
    {
      format: 'iso-date',
    },
  ),
  field('organization.registered_address', 'string', 'organization', 'Registered address'),
  field(
    'organization.number_of_shareholders',
    'number',
    'organization',
    'Number of organization shareholders',
    { format: 'number' },
  ),
  field('organization.shareholder_name', 'string', 'organization', 'Organization shareholder name'),
  field(
    'organization.photo_incorporation_doc',
    'binary',
    'organization',
    'Image of incorporation documents',
  ),
  field(
    'organization.photo_proof_address',
    'binary',
    'organization',
    'Image proving organization address',
  ),
  field(
    'organization.address_country_code',
    'string',
    'organization',
    'Country code for current organization address',
    { format: 'country-alpha3' },
  ),
  field(
    'organization.state_or_province',
    'string',
    'organization',
    'Organization state, province, region or prefecture',
  ),
  field('organization.city', 'string', 'organization', 'Organization city or town'),
  field('organization.postal_code', 'string', 'organization', 'Organization postal code'),
  field(
    'organization.director_name',
    'string',
    'organization',
    'Organization registered managing director',
  ),
  field('organization.website', 'string', 'organization', 'Organization website', {
    format: 'url',
  }),
  field('organization.email', 'string', 'organization', 'Organization contact email', {
    format: 'email',
  }),
  field('organization.phone', 'string', 'organization', 'Organization contact phone', {
    format: 'e164',
  }),

  field('card.number', 'string', 'card', 'Card number', {
    pattern: SEP9_CARD_NUMBER_PATTERN,
  }),
  field('card.expiration_date', 'date', 'card', 'Card expiration month and year', {
    format: 'card-expiry',
  }),
  field('card.cvc', 'string', 'card', 'Card verification code', { format: 'cvc' }),
  field('card.holder_name', 'string', 'card', 'Name of the card holder'),
  field('card.network', 'string', 'card', 'Card network or brand'),
  field('card.postal_code', 'string', 'card', 'Card billing postal code'),
  field('card.country_code', 'string', 'card', 'Card billing country code', {
    format: 'country-alpha2',
  }),
  field('card.state_or_province', 'string', 'card', 'Card billing state or province'),
  field('card.city', 'string', 'card', 'Card billing city or town'),
  field('card.address', 'string', 'card', 'Card billing address'),
  field('card.token', 'string', 'card', 'Token representation of the card'),
];

export const SEP9_FIELD_NAMES: readonly string[] = SEP9_FIELDS.map((entry) => entry.name);

export const SEP9_REGISTRY: Readonly<Record<string, Sep9FieldDefinition>> = Object.freeze(
  Object.fromEntries(SEP9_FIELDS.map((entry) => [entry.name, entry])),
);

export const SEP9_FIELD_DICTIONARY: Readonly<Record<string, Sep9FieldDefinition>> = SEP9_REGISTRY;

export const SEP9_NATURAL_PERSON_FIELDS: readonly Sep9FieldDefinition[] = SEP9_FIELDS.filter(
  (entry) => entry.category === 'natural',
);

export const SEP9_ORGANIZATION_FIELDS: readonly Sep9FieldDefinition[] = SEP9_FIELDS.filter(
  (entry) => entry.category === 'organization',
);

export const SEP9_FINANCIAL_ACCOUNT_FIELDS: readonly Sep9FieldDefinition[] = SEP9_FIELDS.filter(
  (entry) => entry.category === 'financial',
);

export const SEP9_CARD_FIELDS: readonly Sep9FieldDefinition[] = SEP9_FIELDS.filter(
  (entry) => entry.category === 'card',
);

export const SEP9_ALIASES: Readonly<Record<string, string>> = Object.freeze(
  Object.fromEntries(
    SEP9_FIELDS.flatMap((entry) =>
      (entry.aliases ?? []).map((alias) => [alias, entry.name] as const),
    ),
  ),
);

export const SEP9_LEGACY_ALIASES: Readonly<Record<string, string>> = Object.freeze({
  phone_number: 'mobile_number',
  mobile: 'mobile_number',
  firstname: 'first_name',
  lastname: 'family_name',
  birthdate: 'birth_date',
  organization_name: 'organization.name',
  organization_email: 'organization.email',
  organization_phone: 'organization.phone',
  vat_number: 'organization.VAT_number',
});

export const SEP9_TYPE_NAMES: ReadonlySet<string> = new Set(['string', 'date', 'number', 'binary']);
