/* eslint-disable @typescript-eslint/no-explicit-any -- Compatibility adapter preserves older call shapes. */
/**
 * Asset trustline flag matrix and state-transition compatibility checker.
 */
import {
  AuthRequiredFlag,
  AuthRevocableFlag,
  AuthImmutableFlag,
  AuthClawbackEnabledFlag,
} from '@stellar/stellar-base';

export const AUTH_REQUIRED = AuthRequiredFlag;
export const AUTH_REVOCABLE = AuthRevocableFlag;
export const AUTH_IMMUTABLE = AuthImmutableFlag;
export const AUTH_CLAWBACK_ENABLED = AuthClawbackEnabledFlag;

export type FlagMask = number;

export interface FlagState {
  mask: number;
  authRequired: boolean;
  authRevocable: boolean;
  authImmutable: boolean;
  authClawbackEnabled: boolean;
}

export interface TransitionResult {
  from: number;
  to: number;
  allowed: boolean;
  valid: boolean;
  ok: boolean;
  reason?: string;
  message?: string;
  code?: string;
}

export interface PolicyValidationResult {
  policy: string;
  mask: number;
  valid: boolean;
  ok: boolean;
  errors: string[];
  messages: string[];
}

export interface TrustlineAuditResult {
  mask: number;
  state: FlagState;
  transitions?: TransitionResult[];
  authorizedFlag: boolean;
  maintainLiabilitiesFlag: boolean;
  consistent: boolean;
  ok: boolean;
  errors: string[];
}

export function maskToState(mask: number): FlagState {
  return {
    mask: mask & 0x0f,
    authRequired: !!(mask & AUTH_REQUIRED),
    authRevocable: !!(mask & AUTH_REVOCABLE),
    authImmutable: !!(mask & AUTH_IMMUTABLE),
    authClawbackEnabled: !!(mask & AUTH_CLAWBACK_ENABLED),
  };
}

export function stateToMask(state: Partial<FlagState>): number {
  let m = 0;
  if (state.authRequired) m |= AUTH_REQUIRED;
  if (state.authRevocable) m |= AUTH_REVOCABLE;
  if (state.authImmutable) m |= AUTH_IMMUTABLE;
  if (state.authClawbackEnabled) m |= AUTH_CLAWBACK_ENABLED;
  return m;
}

export function isLegalFlagCombination(mask: number): { valid: boolean; errors: string[] } {
  const s = maskToState(mask);
  const errors: string[] = [];
  if (s.authClawbackEnabled && !s.authRevocable) {
    errors.push('AUTH_CLAWBACK_ENABLED requires AUTH_REVOCABLE');
  }
  // all 16 states otherwise allowed? immutable can coexist
  return { valid: errors.length === 0, errors };
}

export function canTransition(fromMask: number, toMask: number): TransitionResult {
  const from = maskToState(fromMask);
  const to = maskToState(toMask);
  const errors: string[] = [];
  // immutable blocks any change
  if (from.authImmutable && fromMask !== toMask) {
    errors.push('Cannot modify flags after AUTH_IMMUTABLE is set');
  }
  // clawback requires revocable in target
  if (to.authClawbackEnabled && !to.authRevocable) {
    errors.push('AUTH_CLAWBACK_ENABLED requires AUTH_REVOCABLE');
  }
  // cannot revoke immutable? already handled
  const allowed = errors.length === 0;
  return {
    from: fromMask & 0x0f,
    to: toMask & 0x0f,
    allowed,
    valid: allowed,
    ok: allowed,
    reason: errors[0],
    message: errors[0],
    code: allowed ? undefined : 'invalid_transition',
  };
}

export function isValidTransition(fromMask: number, toMask: number): boolean {
  return canTransition(fromMask, toMask).allowed;
}

export function validatePolicy(policy: string, mask: number): PolicyValidationResult {
  const errors: string[] = [];
  const p = policy.toLowerCase();
  const s = maskToState(mask);
  const combo = isLegalFlagCombination(mask);
  if (!combo.valid) errors.push(...combo.errors);

  if (p.includes('regulated') || p.includes('sep-8') || p.includes('sep8')) {
    if (!s.authRequired) errors.push('regulated asset requires AUTH_REQUIRED');
    if (!s.authRevocable) errors.push('regulated asset requires AUTH_REVOCABLE');
  }
  if (p.includes('immutable') || p.includes('fixed')) {
    if (!s.authImmutable) errors.push('fixed-supply immutable asset requires AUTH_IMMUTABLE');
  }
  if (p.includes('clawback')) {
    if (!s.authClawbackEnabled)
      errors.push('clawback-capable asset requires AUTH_CLAWBACK_ENABLED');
    if (!s.authRevocable) errors.push('clawback-capable asset requires AUTH_REVOCABLE');
  }
  return {
    policy,
    mask: mask & 0x0f,
    valid: errors.length === 0,
    ok: errors.length === 0,
    errors,
    messages: errors,
  };
}

export function auditTrustlines(mask: number, trustlineFlag?: number): TrustlineAuditResult {
  const s = maskToState(mask);
  // trustline flag: 0 deauthorized, 1 authorized, 2 authorized to maintain liabilities
  const tf = trustlineFlag ?? 0;
  const authorizedFlag = tf === 1;
  const maintainLiabilitiesFlag = tf === 2;
  // consistency: maintain liabilities implies not fully authorized but okay; full auth and maintain can coexist?
  const consistent = !(maintainLiabilitiesFlag && authorizedFlag); // cannot be both? Actually flags are mutually exclusive values
  const errors: string[] = [];
  if (!consistent)
    errors.push('AUTHORIZED and AUTHORIZED_TO_MAINTAIN_LIABILITIES are mutually exclusive');
  return {
    mask: mask & 0x0f,
    state: s,
    authorizedFlag,
    maintainLiabilitiesFlag,
    consistent,
    ok: errors.length === 0,
    errors,
  };
}

export function auditIssuerFlags(input: {
  issuer?: string;
  mask?: number;
  currentMask?: number;
  targetMask?: number;
  policy?: string;
  trustlineFlag?: number;
}): any {
  const mask = input.mask ?? input.currentMask ?? 0;
  const errors: string[] = [];
  const combo = isLegalFlagCombination(mask);
  if (!combo.valid) errors.push(...combo.errors);
  let policyResult: PolicyValidationResult | undefined;
  if (input.policy) {
    policyResult = validatePolicy(input.policy, mask);
    if (!policyResult.valid) errors.push(...policyResult.errors);
  }
  let transition: TransitionResult | undefined;
  if (input.targetMask !== undefined) {
    transition = canTransition(mask, input.targetMask);
    if (!transition.allowed) errors.push(transition.message ?? 'invalid transition');
  }
  const trustline = auditTrustlines(mask, input.trustlineFlag);
  if (!trustline.ok) errors.push(...trustline.errors);
  return {
    issuer: input.issuer,
    mask: mask & 0x0f,
    currentMask: mask & 0x0f,
    targetMask: input.targetMask !== undefined ? input.targetMask & 0x0f : undefined,
    state: maskToState(mask),
    legal: combo.valid,
    valid: errors.length === 0,
    ok: errors.length === 0,
    errors,
    messages: errors,
    transition,
    policy: policyResult,
    trustline,
  };
}

export class TrustlineFlagMatrixChecker {
  constructor(private defaults: { mask?: number } = {}) {}
  validate(input: any = {}): any {
    const mask = input.mask ?? input.flags ?? this.defaults.mask ?? 0;
    return auditIssuerFlags({ ...input, mask });
  }
  verify(input: any = {}): any {
    return this.validate(input);
  }
  audit(input: any = {}): any {
    return this.validate(input);
  }
  checkTransition(from: number, to: number): TransitionResult {
    return canTransition(from, to);
  }
  isLegalTransition(from: number, to: number): boolean {
    return isValidTransition(from, to);
  }
  validatePolicy(policy: string, mask: number): PolicyValidationResult {
    return validatePolicy(policy, mask);
  }
  auditTrustlines(mask: number, trustlineFlag?: number): TrustlineAuditResult {
    return auditTrustlines(mask, trustlineFlag);
  }
  render(result: any): string {
    return JSON.stringify(result, null, 2);
  }
}

export const TrustlineFlagChecker = TrustlineFlagMatrixChecker;
export function checkTrustlineFlags(...args: any[]): any {
  const v = new TrustlineFlagMatrixChecker();
  if (typeof args[0] === 'number') return v.validate({ mask: args[0], targetMask: args[1] });
  return v.validate(args[0] ?? {});
}
export function auditTrustlineFlagMatrix(input: any): any {
  return new TrustlineFlagMatrixChecker().validate(input ?? {});
}
export function validateTrustlineFlags(input: any): any {
  return new TrustlineFlagMatrixChecker().validate(input ?? {});
}
