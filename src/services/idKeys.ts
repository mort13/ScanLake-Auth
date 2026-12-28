import { nowS, sha256Hex } from './session'

/** Devices that may upload under one linked ID; registering another drops the oldest. */
export const MAX_ID_KEYS = 20

/** 32 random bytes, base64url without padding: made by each install, sent only to Store and Auth. */
const ID_KEY_RE = /^[A-Za-z0-9_-]{43}$/

export type UploadDecision = 'ok' | 'login_required'

/** The hash of a device key; null for anything that is not one. */
export async function idKeyHash(value: unknown): Promise<string | null> {
  return typeof value === 'string' && ID_KEY_RE.test(value) ? sha256Hex(value) : null
}

/**
 * May this device upload under the userId? A linked ID takes registered devices only, any
 * other ID takes everyone. The first key an unlinked ID is used with is kept (see `mayLink`).
 */
export async function authorizeUpload(
  db: D1Database,
  userId: string,
  keyHash: string | null,
): Promise<UploadDecision> {
  const id = userId.toLowerCase()
  const row = await db
    .prepare(
      `SELECT EXISTS (SELECT 1 FROM user_ids WHERE user_id = ?1) AS linked,
              EXISTS (SELECT 1 FROM id_keys WHERE user_id = ?1) AS has_keys,
              EXISTS (SELECT 1 FROM id_keys WHERE user_id = ?1 AND key_hash = ?2) AS known`,
    )
    .bind(id, keyHash)
    .first<{ linked: number; has_keys: number; known: number }>()

  if (row?.linked) return row.known ? 'ok' : 'login_required'
  if (keyHash && !row?.has_keys) {
    await db
      .prepare(
        `INSERT INTO id_keys (user_id, key_hash, created_at)
         SELECT ?1, ?2, ?3 WHERE NOT EXISTS (SELECT 1 FROM id_keys WHERE user_id = ?1)`,
      )
      .bind(id, keyHash, nowS())
      .run()
  }
  return 'ok'
}

/**
 * userIds are public in the scan data, so an ID that was used with a device key can only be
 * linked from that device. An ID without any key (older app versions) goes to the first account.
 */
export async function mayLink(db: D1Database, userId: string, keyHash: string | null): Promise<boolean> {
  const { results } = await db
    .prepare('SELECT key_hash FROM id_keys WHERE user_id = ?')
    .bind(userId)
    .all<{ key_hash: string }>()
  return results.length === 0 || results.some((r) => r.key_hash === keyHash)
}

/** Lets a device upload under a linked ID. The caller has checked that the account owns it. */
export async function addIdKey(db: D1Database, userId: string, keyHash: string): Promise<void> {
  await db.batch([
    db
      .prepare('INSERT INTO id_keys (user_id, key_hash, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING')
      .bind(userId, keyHash, nowS()),
    db
      .prepare(
        `DELETE FROM id_keys WHERE user_id = ?1 AND key_hash <> ?2 AND key_hash NOT IN (
           SELECT key_hash FROM id_keys WHERE user_id = ?1 AND key_hash <> ?2
           ORDER BY created_at DESC, rowid DESC LIMIT ?3)`,
      )
      .bind(userId, keyHash, MAX_ID_KEYS - 1),
  ])
}
