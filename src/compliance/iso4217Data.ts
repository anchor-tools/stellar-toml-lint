/** ISO 4217 Maintenance Agency (SIX) data; retrieved 2026-12-18.
 * https://www.six-group.com/dam/download/financial-information/data-center/iso-currrency/lists/list-one.xml
 * SHA-256 33139b438657d1cee116ba737807ea71d19d6de4b90f799a09c56f0cc6a1b0ff
 * https://www.six-group.com/dam/download/financial-information/data-center/iso-currrency/lists/list-three.xml
 * SHA-256 98fde2423cdb916dd59dcf5fe96222edad8fa198d865c1c83dbc464b9cc52387
 * Publication dates: active 2026-09-17; historic 2026-01-01.
 * Duplicate country rows collapse to currency codes; N.A. minor units remain null.
 */
export const ISO4217_SNAPSHOT_DATE = '2026-12-18';
export interface Iso4217Entry {
  numeric: string | null;
  minorUnits: number | null;
}
export const ISO4217_ACTIVE: Readonly<Record<string, Iso4217Entry>> = {
  AED: {
    numeric: '784',
    minorUnits: 2,
  },
  AFN: {
    numeric: '971',
    minorUnits: 2,
  },
  ALL: {
    numeric: '008',
    minorUnits: 2,
  },
  AMD: {
    numeric: '051',
    minorUnits: 2,
  },
  AOA: {
    numeric: '973',
    minorUnits: 2,
  },
  ARS: {
    numeric: '032',
    minorUnits: 2,
  },
  AUD: {
    numeric: '036',
    minorUnits: 2,
  },
  AWG: {
    numeric: '533',
    minorUnits: 2,
  },
  AZN: {
    numeric: '944',
    minorUnits: 2,
  },
  BAM: {
    numeric: '977',
    minorUnits: 2,
  },
  BBD: {
    numeric: '052',
    minorUnits: 2,
  },
  BDT: {
    numeric: '050',
    minorUnits: 2,
  },
  BHD: {
    numeric: '048',
    minorUnits: 3,
  },
  BIF: {
    numeric: '108',
    minorUnits: 0,
  },
  BMD: {
    numeric: '060',
    minorUnits: 2,
  },
  BND: {
    numeric: '096',
    minorUnits: 2,
  },
  BOB: {
    numeric: '068',
    minorUnits: 2,
  },
  BOV: {
    numeric: '984',
    minorUnits: 2,
  },
  BRL: {
    numeric: '986',
    minorUnits: 2,
  },
  BSD: {
    numeric: '044',
    minorUnits: 2,
  },
  BTN: {
    numeric: '064',
    minorUnits: 2,
  },
  BWP: {
    numeric: '072',
    minorUnits: 2,
  },
  BYN: {
    numeric: '933',
    minorUnits: 2,
  },
  BZD: {
    numeric: '084',
    minorUnits: 2,
  },
  CAD: {
    numeric: '124',
    minorUnits: 2,
  },
  CDF: {
    numeric: '976',
    minorUnits: 2,
  },
  CHE: {
    numeric: '947',
    minorUnits: 2,
  },
  CHF: {
    numeric: '756',
    minorUnits: 2,
  },
  CHW: {
    numeric: '948',
    minorUnits: 2,
  },
  CLF: {
    numeric: '990',
    minorUnits: 4,
  },
  CLP: {
    numeric: '152',
    minorUnits: 0,
  },
  CNY: {
    numeric: '156',
    minorUnits: 2,
  },
  COP: {
    numeric: '170',
    minorUnits: 2,
  },
  COU: {
    numeric: '970',
    minorUnits: 2,
  },
  CRC: {
    numeric: '188',
    minorUnits: 2,
  },
  CUP: {
    numeric: '192',
    minorUnits: 2,
  },
  CVE: {
    numeric: '132',
    minorUnits: 2,
  },
  CZK: {
    numeric: '203',
    minorUnits: 2,
  },
  DJF: {
    numeric: '262',
    minorUnits: 0,
  },
  DKK: {
    numeric: '208',
    minorUnits: 2,
  },
  DOP: {
    numeric: '214',
    minorUnits: 2,
  },
  DZD: {
    numeric: '012',
    minorUnits: 2,
  },
  EGP: {
    numeric: '818',
    minorUnits: 2,
  },
  ERN: {
    numeric: '232',
    minorUnits: 2,
  },
  ETB: {
    numeric: '230',
    minorUnits: 2,
  },
  EUR: {
    numeric: '978',
    minorUnits: 2,
  },
  FJD: {
    numeric: '242',
    minorUnits: 2,
  },
  FKP: {
    numeric: '238',
    minorUnits: 2,
  },
  GBP: {
    numeric: '826',
    minorUnits: 2,
  },
  GEL: {
    numeric: '981',
    minorUnits: 2,
  },
  GHS: {
    numeric: '936',
    minorUnits: 2,
  },
  GIP: {
    numeric: '292',
    minorUnits: 2,
  },
  GMD: {
    numeric: '270',
    minorUnits: 2,
  },
  GNF: {
    numeric: '324',
    minorUnits: 0,
  },
  GTQ: {
    numeric: '320',
    minorUnits: 2,
  },
  GYD: {
    numeric: '328',
    minorUnits: 2,
  },
  HKD: {
    numeric: '344',
    minorUnits: 2,
  },
  HNL: {
    numeric: '340',
    minorUnits: 2,
  },
  HTG: {
    numeric: '332',
    minorUnits: 2,
  },
  HUF: {
    numeric: '348',
    minorUnits: 2,
  },
  IDR: {
    numeric: '360',
    minorUnits: 2,
  },
  ILS: {
    numeric: '376',
    minorUnits: 2,
  },
  INR: {
    numeric: '356',
    minorUnits: 2,
  },
  IQD: {
    numeric: '368',
    minorUnits: 3,
  },
  IRR: {
    numeric: '364',
    minorUnits: 2,
  },
  ISK: {
    numeric: '352',
    minorUnits: 0,
  },
  JMD: {
    numeric: '388',
    minorUnits: 2,
  },
  JOD: {
    numeric: '400',
    minorUnits: 3,
  },
  JPY: {
    numeric: '392',
    minorUnits: 0,
  },
  KES: {
    numeric: '404',
    minorUnits: 2,
  },
  KGS: {
    numeric: '417',
    minorUnits: 2,
  },
  KHR: {
    numeric: '116',
    minorUnits: 2,
  },
  KMF: {
    numeric: '174',
    minorUnits: 0,
  },
  KPW: {
    numeric: '408',
    minorUnits: 2,
  },
  KRW: {
    numeric: '410',
    minorUnits: 0,
  },
  KWD: {
    numeric: '414',
    minorUnits: 3,
  },
  KYD: {
    numeric: '136',
    minorUnits: 2,
  },
  KZT: {
    numeric: '398',
    minorUnits: 2,
  },
  LAK: {
    numeric: '418',
    minorUnits: 2,
  },
  LBP: {
    numeric: '422',
    minorUnits: 2,
  },
  LKR: {
    numeric: '144',
    minorUnits: 2,
  },
  LRD: {
    numeric: '430',
    minorUnits: 2,
  },
  LSL: {
    numeric: '426',
    minorUnits: 2,
  },
  LYD: {
    numeric: '434',
    minorUnits: 3,
  },
  MAD: {
    numeric: '504',
    minorUnits: 2,
  },
  MDL: {
    numeric: '498',
    minorUnits: 2,
  },
  MGA: {
    numeric: '969',
    minorUnits: 2,
  },
  MKD: {
    numeric: '807',
    minorUnits: 2,
  },
  MMK: {
    numeric: '104',
    minorUnits: 2,
  },
  MNT: {
    numeric: '496',
    minorUnits: 2,
  },
  MOP: {
    numeric: '446',
    minorUnits: 2,
  },
  MRU: {
    numeric: '929',
    minorUnits: 2,
  },
  MUR: {
    numeric: '480',
    minorUnits: 2,
  },
  MVR: {
    numeric: '462',
    minorUnits: 2,
  },
  MWK: {
    numeric: '454',
    minorUnits: 2,
  },
  MXN: {
    numeric: '484',
    minorUnits: 2,
  },
  MXV: {
    numeric: '979',
    minorUnits: 2,
  },
  MYR: {
    numeric: '458',
    minorUnits: 2,
  },
  MZN: {
    numeric: '943',
    minorUnits: 2,
  },
  NAD: {
    numeric: '516',
    minorUnits: 2,
  },
  NGN: {
    numeric: '566',
    minorUnits: 2,
  },
  NIO: {
    numeric: '558',
    minorUnits: 2,
  },
  NOK: {
    numeric: '578',
    minorUnits: 2,
  },
  NPR: {
    numeric: '524',
    minorUnits: 2,
  },
  NZD: {
    numeric: '554',
    minorUnits: 2,
  },
  OMR: {
    numeric: '512',
    minorUnits: 3,
  },
  PAB: {
    numeric: '590',
    minorUnits: 2,
  },
  PEN: {
    numeric: '604',
    minorUnits: 2,
  },
  PGK: {
    numeric: '598',
    minorUnits: 2,
  },
  PHP: {
    numeric: '608',
    minorUnits: 2,
  },
  PKR: {
    numeric: '586',
    minorUnits: 2,
  },
  PLN: {
    numeric: '985',
    minorUnits: 2,
  },
  PYG: {
    numeric: '600',
    minorUnits: 0,
  },
  QAR: {
    numeric: '634',
    minorUnits: 2,
  },
  RON: {
    numeric: '946',
    minorUnits: 2,
  },
  RSD: {
    numeric: '941',
    minorUnits: 2,
  },
  RUB: {
    numeric: '643',
    minorUnits: 2,
  },
  RWF: {
    numeric: '646',
    minorUnits: 0,
  },
  SAR: {
    numeric: '682',
    minorUnits: 2,
  },
  SBD: {
    numeric: '090',
    minorUnits: 2,
  },
  SCR: {
    numeric: '690',
    minorUnits: 2,
  },
  SDG: {
    numeric: '938',
    minorUnits: 2,
  },
  SEK: {
    numeric: '752',
    minorUnits: 2,
  },
  SGD: {
    numeric: '702',
    minorUnits: 2,
  },
  SHP: {
    numeric: '654',
    minorUnits: 2,
  },
  SLE: {
    numeric: '925',
    minorUnits: 2,
  },
  SOS: {
    numeric: '706',
    minorUnits: 2,
  },
  SRD: {
    numeric: '968',
    minorUnits: 2,
  },
  SSP: {
    numeric: '728',
    minorUnits: 2,
  },
  STN: {
    numeric: '930',
    minorUnits: 2,
  },
  SVC: {
    numeric: '222',
    minorUnits: 2,
  },
  SYP: {
    numeric: '760',
    minorUnits: 2,
  },
  SZL: {
    numeric: '748',
    minorUnits: 2,
  },
  THB: {
    numeric: '764',
    minorUnits: 2,
  },
  TJS: {
    numeric: '972',
    minorUnits: 2,
  },
  TMT: {
    numeric: '934',
    minorUnits: 2,
  },
  TND: {
    numeric: '788',
    minorUnits: 3,
  },
  TOP: {
    numeric: '776',
    minorUnits: 2,
  },
  TRY: {
    numeric: '949',
    minorUnits: 2,
  },
  TTD: {
    numeric: '780',
    minorUnits: 2,
  },
  TWD: {
    numeric: '901',
    minorUnits: 2,
  },
  TZS: {
    numeric: '834',
    minorUnits: 2,
  },
  UAH: {
    numeric: '980',
    minorUnits: 2,
  },
  UGX: {
    numeric: '800',
    minorUnits: 0,
  },
  USD: {
    numeric: '840',
    minorUnits: 2,
  },
  USN: {
    numeric: '997',
    minorUnits: 2,
  },
  UYI: {
    numeric: '940',
    minorUnits: 0,
  },
  UYU: {
    numeric: '858',
    minorUnits: 2,
  },
  UYW: {
    numeric: '927',
    minorUnits: 4,
  },
  UZS: {
    numeric: '860',
    minorUnits: 2,
  },
  VED: {
    numeric: '926',
    minorUnits: 2,
  },
  VES: {
    numeric: '928',
    minorUnits: 2,
  },
  VND: {
    numeric: '704',
    minorUnits: 0,
  },
  VUV: {
    numeric: '548',
    minorUnits: 0,
  },
  WST: {
    numeric: '882',
    minorUnits: 2,
  },
  XAD: {
    numeric: '396',
    minorUnits: 2,
  },
  XAF: {
    numeric: '950',
    minorUnits: 0,
  },
  XAG: {
    numeric: '961',
    minorUnits: null,
  },
  XAU: {
    numeric: '959',
    minorUnits: null,
  },
  XBA: {
    numeric: '955',
    minorUnits: null,
  },
  XBB: {
    numeric: '956',
    minorUnits: null,
  },
  XBC: {
    numeric: '957',
    minorUnits: null,
  },
  XBD: {
    numeric: '958',
    minorUnits: null,
  },
  XCD: {
    numeric: '951',
    minorUnits: 2,
  },
  XCG: {
    numeric: '532',
    minorUnits: 2,
  },
  XDR: {
    numeric: '960',
    minorUnits: null,
  },
  XOF: {
    numeric: '952',
    minorUnits: 0,
  },
  XPD: {
    numeric: '964',
    minorUnits: null,
  },
  XPF: {
    numeric: '953',
    minorUnits: 0,
  },
  XPT: {
    numeric: '962',
    minorUnits: null,
  },
  XSU: {
    numeric: '994',
    minorUnits: null,
  },
  XTS: {
    numeric: '963',
    minorUnits: null,
  },
  XUA: {
    numeric: '965',
    minorUnits: null,
  },
  XXX: {
    numeric: '999',
    minorUnits: null,
  },
  YER: {
    numeric: '886',
    minorUnits: 2,
  },
  ZAR: {
    numeric: '710',
    minorUnits: 2,
  },
  ZMW: {
    numeric: '967',
    minorUnits: 2,
  },
  ZWG: {
    numeric: '924',
    minorUnits: 2,
  },
};
export const ISO4217_WITHDRAWN: Readonly<
  Record<string, { numeric: string | null; withdrawn: string | null }>
> = {
  ADP: {
    numeric: '020',
    withdrawn: '2003-07',
  },
  AFA: {
    numeric: '004',
    withdrawn: '2003-01',
  },
  ALK: {
    numeric: '008',
    withdrawn: '1989-12',
  },
  ANG: {
    numeric: '532',
    withdrawn: '2025-03',
  },
  AOK: {
    numeric: '024',
    withdrawn: '1991-03',
  },
  AON: {
    numeric: '024',
    withdrawn: '2000-02',
  },
  AOR: {
    numeric: '982',
    withdrawn: '2000-02',
  },
  ARA: {
    numeric: '032',
    withdrawn: '1992-01',
  },
  ARP: {
    numeric: '032',
    withdrawn: '1985-07',
  },
  ARY: {
    numeric: '032',
    withdrawn: '1989 to 1990',
  },
  ATS: {
    numeric: '040',
    withdrawn: '2002-03',
  },
  AYM: {
    numeric: '945',
    withdrawn: '2005-10',
  },
  AZM: {
    numeric: '031',
    withdrawn: '2005-12',
  },
  BAD: {
    numeric: '070',
    withdrawn: '1998-07',
  },
  BEC: {
    numeric: '993',
    withdrawn: '1990-03',
  },
  BEF: {
    numeric: '056',
    withdrawn: '2002-03',
  },
  BEL: {
    numeric: '992',
    withdrawn: '1990-03',
  },
  BGJ: {
    numeric: '100',
    withdrawn: '1989 to 1990',
  },
  BGK: {
    numeric: '100',
    withdrawn: '1989 to 1990',
  },
  BGL: {
    numeric: '100',
    withdrawn: '2003-11',
  },
  BGN: {
    numeric: '975',
    withdrawn: '2026-01',
  },
  BOP: {
    numeric: '068',
    withdrawn: '1987-02',
  },
  BRB: {
    numeric: '076',
    withdrawn: '1986-03',
  },
  BRC: {
    numeric: '076',
    withdrawn: '1989-02',
  },
  BRE: {
    numeric: '076',
    withdrawn: '1993-03',
  },
  BRN: {
    numeric: '076',
    withdrawn: '1990-03',
  },
  BRR: {
    numeric: '987',
    withdrawn: '1994-07',
  },
  BUK: {
    numeric: '104',
    withdrawn: '1990-02',
  },
  BYB: {
    numeric: '112',
    withdrawn: '2001-01',
  },
  BYR: {
    numeric: '974',
    withdrawn: '2017-01',
  },
  CHC: {
    numeric: '948',
    withdrawn: '2004-11',
  },
  CSD: {
    numeric: '891',
    withdrawn: '2006-10',
  },
  CSJ: {
    numeric: '203',
    withdrawn: '1989 to 1990',
  },
  CSK: {
    numeric: '200',
    withdrawn: '1993-03',
  },
  CUC: {
    numeric: '931',
    withdrawn: '2021-06',
  },
  CYP: {
    numeric: '196',
    withdrawn: '2008-01',
  },
  DDM: {
    numeric: '278',
    withdrawn: '1990-07 to 1990-09',
  },
  DEM: {
    numeric: '276',
    withdrawn: '2002-03',
  },
  ECS: {
    numeric: '218',
    withdrawn: '2000-09',
  },
  ECV: {
    numeric: '983',
    withdrawn: '2000-09',
  },
  EEK: {
    numeric: '233',
    withdrawn: '2011-01',
  },
  ESA: {
    numeric: '996',
    withdrawn: '1978 to 1981',
  },
  ESB: {
    numeric: '995',
    withdrawn: '1994-12',
  },
  ESP: {
    numeric: '724',
    withdrawn: '2002-03',
  },
  FIM: {
    numeric: '246',
    withdrawn: '2002-03',
  },
  FRF: {
    numeric: '250',
    withdrawn: '2002-03',
  },
  GEK: {
    numeric: '268',
    withdrawn: '1995-10',
  },
  GHC: {
    numeric: '288',
    withdrawn: '2008-01',
  },
  GHP: {
    numeric: '939',
    withdrawn: '2007-06',
  },
  GNE: {
    numeric: '324',
    withdrawn: '1989-12',
  },
  GNS: {
    numeric: '324',
    withdrawn: '1986-02',
  },
  GQE: {
    numeric: '226',
    withdrawn: '1986-06',
  },
  GRD: {
    numeric: '300',
    withdrawn: '2002-03',
  },
  GWE: {
    numeric: '624',
    withdrawn: '1978 to 1981',
  },
  GWP: {
    numeric: '624',
    withdrawn: '1997-05',
  },
  HRD: {
    numeric: '191',
    withdrawn: '1995-01',
  },
  HRK: {
    numeric: '191',
    withdrawn: '2015-06',
  },
  IEP: {
    numeric: '372',
    withdrawn: '2002-03',
  },
  ILP: {
    numeric: '376',
    withdrawn: '1978 to 1981',
  },
  ILR: {
    numeric: '376',
    withdrawn: '1989 to 1990',
  },
  ISJ: {
    numeric: '352',
    withdrawn: '1989 to 1990',
  },
  ITL: {
    numeric: '380',
    withdrawn: '2002-03',
  },
  LAJ: {
    numeric: '418',
    withdrawn: '1979-12',
  },
  LSM: {
    numeric: '426',
    withdrawn: '1985-05',
  },
  LTL: {
    numeric: '440',
    withdrawn: '2014-12',
  },
  LTT: {
    numeric: '440',
    withdrawn: '1993-07',
  },
  LUC: {
    numeric: '989',
    withdrawn: '1990-03',
  },
  LUF: {
    numeric: '442',
    withdrawn: '2002-03',
  },
  LUL: {
    numeric: '988',
    withdrawn: '1990-03',
  },
  LVL: {
    numeric: '428',
    withdrawn: '2014-01',
  },
  LVR: {
    numeric: '428',
    withdrawn: '1994-12',
  },
  MGF: {
    numeric: '450',
    withdrawn: '2004-12',
  },
  MLF: {
    numeric: '466',
    withdrawn: '1984-11',
  },
  MRO: {
    numeric: '478',
    withdrawn: '2017-12',
  },
  MTL: {
    numeric: '470',
    withdrawn: '2008-01',
  },
  MTP: {
    numeric: '470',
    withdrawn: '1983-06',
  },
  MVQ: {
    numeric: '462',
    withdrawn: '1989-12',
  },
  MXP: {
    numeric: '484',
    withdrawn: '1993-01',
  },
  MZE: {
    numeric: '508',
    withdrawn: '1978 to 1981',
  },
  MZM: {
    numeric: '508',
    withdrawn: '2006-06',
  },
  NIC: {
    numeric: '558',
    withdrawn: '1990-10',
  },
  NLG: {
    numeric: '528',
    withdrawn: '2002-03',
  },
  PEH: {
    numeric: '604',
    withdrawn: '1989 to 1990',
  },
  PEI: {
    numeric: '604',
    withdrawn: '1991-07',
  },
  PES: {
    numeric: '604',
    withdrawn: '1986-02',
  },
  PLZ: {
    numeric: '616',
    withdrawn: '1997-01',
  },
  PTE: {
    numeric: '620',
    withdrawn: '2002-03',
  },
  RHD: {
    numeric: '716',
    withdrawn: '1978 to 1981',
  },
  ROK: {
    numeric: '642',
    withdrawn: '1989 to 1990',
  },
  ROL: {
    numeric: '642',
    withdrawn: '2005-06',
  },
  RUR: {
    numeric: '810',
    withdrawn: '1994-08',
  },
  SDD: {
    numeric: '736',
    withdrawn: '2007-07',
  },
  SDP: {
    numeric: '736',
    withdrawn: '1998-06',
  },
  SIT: {
    numeric: '705',
    withdrawn: '2007-01',
  },
  SKK: {
    numeric: '703',
    withdrawn: '2009-01',
  },
  SLL: {
    numeric: '694',
    withdrawn: '2023-12',
  },
  SRG: {
    numeric: '740',
    withdrawn: '2003-12',
  },
  STD: {
    numeric: '678',
    withdrawn: '2017-12',
  },
  SUR: {
    numeric: '810',
    withdrawn: '1990-12',
  },
  TJR: {
    numeric: '762',
    withdrawn: '2001-04',
  },
  TMM: {
    numeric: '795',
    withdrawn: '2009-01',
  },
  TPE: {
    numeric: '626',
    withdrawn: '2002-11',
  },
  TRL: {
    numeric: '792',
    withdrawn: '2005-12',
  },
  UAK: {
    numeric: '804',
    withdrawn: '1996-09',
  },
  UGS: {
    numeric: '800',
    withdrawn: '1987-05',
  },
  UGW: {
    numeric: '800',
    withdrawn: '1989 to 1990',
  },
  USS: {
    numeric: '998',
    withdrawn: '2014-03',
  },
  UYN: {
    numeric: '858',
    withdrawn: '1989-12',
  },
  UYP: {
    numeric: '858',
    withdrawn: '1993-03',
  },
  VEB: {
    numeric: '862',
    withdrawn: '2008-01',
  },
  VEF: {
    numeric: '937',
    withdrawn: '2011-12',
  },
  VNC: {
    numeric: '704',
    withdrawn: '1989-1990',
  },
  XEU: {
    numeric: '954',
    withdrawn: '1999-01',
  },
  XFO: {
    numeric: null,
    withdrawn: '2006-10',
  },
  XFU: {
    numeric: null,
    withdrawn: '2013-11',
  },
  XRE: {
    numeric: null,
    withdrawn: '1999-11',
  },
  YDD: {
    numeric: '720',
    withdrawn: '1991-09',
  },
  YUD: {
    numeric: '890',
    withdrawn: '1990-01',
  },
  YUM: {
    numeric: '891',
    withdrawn: '2003-07',
  },
  YUN: {
    numeric: '890',
    withdrawn: '1995-11',
  },
  ZAL: {
    numeric: '991',
    withdrawn: '1995-03',
  },
  ZMK: {
    numeric: '894',
    withdrawn: '2012-12',
  },
  ZRN: {
    numeric: '180',
    withdrawn: '1999-06',
  },
  ZRZ: {
    numeric: '180',
    withdrawn: '1994-02',
  },
  ZWC: {
    numeric: '716',
    withdrawn: '1989-12',
  },
  ZWD: {
    numeric: '716',
    withdrawn: '2006-08',
  },
  ZWL: {
    numeric: '932',
    withdrawn: '2024-09',
  },
  ZWN: {
    numeric: '942',
    withdrawn: '2006-09',
  },
  ZWR: {
    numeric: '935',
    withdrawn: '2009-06',
  },
};
/** Selected successor currencies; not exchange rates or a claim of universal convertibility. */
export const ISO4217_REPLACEMENTS: Readonly<Record<string, string>> = {
  HRK: 'EUR',
  BGN: 'EUR',
  VEF: 'VES',
  VEB: 'VES',
  ZWD: 'ZWG',
  ZWL: 'ZWG',
  SLL: 'SLE',
  STD: 'STN',
  MRO: 'MRU',
  BYR: 'BYN',
  ROL: 'RON',
  TRL: 'TRY',
};
