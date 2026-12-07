import { assertCredentialGenerationSnapshot, credentialGenerationSnapshot } from './credential-generation'
import {
  RESPONSE_VAULT_RECORD_STORE as STORE,
  RESPONSE_VAULT_SLOT_STORE as SLOTS,
  RESPONSE_VAULT_RECORD_VERSION,
  ResponseVaultAuthorizationBusyError,
  ResponseVaultExecutionBusyError,
  type ResponseVaultBinding,
  type ResponseVaultCancellation,
} from './response-vault-model'
import { openDB, requestResult, transactionDone } from './response-vault-storage-db'
import { acquireExecutionLock, releaseOwnedExecutionLockIfHeld } from './response-vault-storage-lock'
import { randomOpaque, slotKey, validLegacyTerminalCustody, validSlotRecord } from './response-vault-storage-validation'

type LegacyTerminalAuthority = Pick<ResponseVaultCancellation,
  'binding' | 'transactionId' | 'tabSecret' | 'cancellationSecret' | 'terminalProof'>

/** Retire only a stored v1 transaction the issuer proves terminal. */
export async function retireLegacyTransaction(
  binding: ResponseVaultBinding,
  record: unknown,
  probe: (authority: LegacyTerminalAuthority) => Promise<'terminal' | 'nonterminal'>,
): Promise<boolean> {
  if (!validLegacyTerminalCustody(record, Date.now())) return false
  if (
    record.issuer !== binding.issuer || record.clientId !== binding.clientId ||
    record.redirectUri !== binding.redirectUri || record.audience !== binding.audience ||
    record.scope !== binding.scope || record.expiresAt > Date.now()
  ) throw new ResponseVaultAuthorizationBusyError()
  const generation = credentialGenerationSnapshot(binding)
  const reference = { version: RESPONSE_VAULT_RECORD_VERSION, id: record.id } as const
  const owner = randomOpaque()
  await acquireExecutionLock(reference, owner, false)
  try {
    const db = await openDB()
    try {
      const verify = async (tx: IDBTransaction) => {
        const current = await requestResult(tx.objectStore(STORE).get(record.id), 'legacy terminal record read')
        const key = slotKey(binding)
        const slot = await requestResult(tx.objectStore(SLOTS).get(key), 'legacy terminal slot read')
        assertCredentialGenerationSnapshot(binding, generation)
        if (!validLegacyTerminalCustody(current, Date.now()) ||
          current.id !== record.id || current.revision !== record.revision ||
          current.bootstrapAttemptCapability !== record.bootstrapAttemptCapability ||
          current.transactionId !== record.transactionId || current.terminalProof !== record.terminalProof ||
          current.tabSecret !== record.tabSecret || current.cancellationSecret !== record.cancellationSecret ||
          current.issuer !== record.issuer || current.clientId !== record.clientId ||
          current.redirectUri !== record.redirectUri || current.audience !== record.audience ||
          current.scope !== record.scope || current.status !== record.status ||
          current.expiresAt !== record.expiresAt || current.expiresAt > Date.now() ||
          current.credentialGeneration.logout !== record.credentialGeneration.logout ||
          current.credentialGeneration.tabOwner !== record.credentialGeneration.tabOwner ||
          (slot !== undefined && !validSlotRecord(slot, key)) ||
          (slot?.referenceId === record.id && slot.expiresAt !== record.expiresAt)) {
          throw new ResponseVaultExecutionBusyError()
        }
        return slot?.referenceId === record.id
      }
      const read = db.transaction([STORE, SLOTS], 'readonly')
      const ownedSlot = await verify(read)
      await transactionDone(read, 'legacy terminal lookup')
      if (await probe({ binding, transactionId: record.transactionId, tabSecret: record.tabSecret,
        cancellationSecret: record.cancellationSecret, terminalProof: record.terminalProof }) !== 'terminal') {
        throw new ResponseVaultAuthorizationBusyError()
      }
      const write = db.transaction([STORE, SLOTS], 'readwrite')
      if (await verify(write) !== ownedSlot) throw new ResponseVaultExecutionBusyError()
      if (ownedSlot) write.objectStore(SLOTS).delete(slotKey(binding))
      write.objectStore(STORE).delete(record.id)
      await transactionDone(write, 'legacy terminal discard')
      return true
    } finally {
      db.close()
    }
  } finally {
    await releaseOwnedExecutionLockIfHeld(reference, owner)
  }
}
