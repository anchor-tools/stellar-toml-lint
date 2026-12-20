/**
 * Replaces control characters with `?`.
 *
 * These audits print text an attacker may control, such as a commit author or a
 * package's license field. An escape sequence in it could otherwise rewrite the
 * verdict on a reviewer's terminal.
 */
export function printable(text: string): string {
  return text.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, '?');
}
