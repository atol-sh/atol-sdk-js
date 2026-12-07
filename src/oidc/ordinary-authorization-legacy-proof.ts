import { legacyTerminalProofDeadline as legacyOrdinaryAuthorizationProofDeadline } from './terminal-proof-format'
export { legacyOrdinaryAuthorizationProofDeadline }
import type { OrdinaryAuthorizationRecord } from './ordinary-authorization-model'

export function isLegacyOrdinaryAuthorizationRecord(record: OrdinaryAuthorizationRecord): boolean {
  const attempt = new URLSearchParams(record.form).get('atol_attempt_capability')
  return legacyOrdinaryAuthorizationProofDeadline(attempt, 2) !== null
}
