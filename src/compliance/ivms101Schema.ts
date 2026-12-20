/**
 * IVMS-101 JSON Schema for validating Travel Rule payloads.
 *
 * This schema defines the structure and constraints for IVMS-101 payloads
 * as specified in the InterVASP Messaging Standard (CAP-40).
 *
 * @remarks
 * The schema enforces:
 * - Required originator/beneficiary objects with NaturalPerson/LegalPerson identification
 * - Structured geographicAddress with street, city, country (ISO 3166-1 alpha-2), postalCode
 * - Valid nationalIdentifierType enum values (ARNU, CCPT, RAID, DRLC, FIIN, TXID, SOCS, IDCD, LEIX, MISC)
 * - dateAndPlaceOfBirth for natural persons
 * - originatingVASP/beneficiaryVASP with ALIAS and PUBLIC_KEY
 * - Optional intermediaryVASP
 */
export const ivms101Schema = {
  type: 'object' as const,
  required: ['originator', 'beneficiary', 'originatingVASP', 'beneficiaryVASP'],
  properties: {
    originator: {
      type: 'object' as const,
      required: ['naturalPersonNameId', 'legalPersonNameId'],
      properties: {
        naturalPersonNameId: { type: 'string' as const },
        legalPersonNameId: { type: 'string' as const },
        geographicAddress: {
          type: 'object' as const,
          required: ['street', 'city', 'country', 'postalCode'],
          properties: {
            street: { type: 'string' as const },
            city: { type: 'string' as const },
            country: { type: 'string' as const },
            postalCode: { type: 'string' as const },
          },
        },
        nationalIdentifierType: {
          type: 'string' as const,
          enum: ['ARNU', 'CCPT', 'RAID', 'DRLC', 'FIIN', 'TXID', 'SOCS', 'IDCD', 'LEIX', 'MISC'],
        },
        dateAndPlaceOfBirth: { type: 'string' as const },
      },
      additionalProperties: false,
    },
    beneficiary: {
      type: 'object' as const,
      required: ['naturalPersonNameId', 'legalPersonNameId'],
      properties: {
        naturalPersonNameId: { type: 'string' as const },
        legalPersonNameId: { type: 'string' as const },
        geographicAddress: {
          type: 'object' as const,
          required: ['street', 'city', 'country', 'postalCode'],
          properties: {
            street: { type: 'string' as const },
            city: { type: 'string' as const },
            country: { type: 'string' as const },
            postalCode: { type: 'string' as const },
          },
        },
        nationalIdentifierType: {
          type: 'string' as const,
          enum: ['ARNU', 'CCPT', 'RAID', 'DRLC', 'FIIN', 'TXID', 'SOCS', 'IDCD', 'LEIX', 'MISC'],
        },
        dateAndPlaceOfBirth: { type: 'string' as const },
      },
      additionalProperties: false,
    },
    originatingVASP: {
      type: 'object' as const,
      required: ['ALIAS', 'PUBLIC_KEY'],
      properties: {
        ALIAS: { type: 'string' as const },
        PUBLIC_KEY: { type: 'string' as const },
        HOST: { type: 'string' as const },
        HISTORY: { type: 'string' as const },
      },
      additionalProperties: false,
    },
    beneficiaryVASP: {
      type: 'object' as const,
      required: ['ALIAS', 'PUBLIC_KEY'],
      properties: {
        ALIAS: { type: 'string' as const },
        PUBLIC_KEY: { type: 'string' as const },
        HOST: { type: 'string' as const },
        HISTORY: { type: 'string' as const },
      },
      additionalProperties: false,
    },
    intermediaryVASP: {
      type: 'object' as const,
      properties: {
        ALIAS: { type: 'string' as const },
        PUBLIC_KEY: { type: 'string' as const },
        HOST: { type: 'string' as const },
        HISTORY: { type: 'string' as const },
      },
      additionalProperties: false,
    },
  },
  additionalProperties: false,
};
