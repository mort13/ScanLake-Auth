import type { Env, Me } from '../types'
import { isTier, type Tier } from '../apikeys/tiers'
import { canAnalyse, roleOf, type Role } from '../roles'
import { deleteAccountKeys } from './apiKeys'
import { avatarUrl, type DiscordUser } from './discord'
import { addIdKey, mayLink } from './idKeys'
import { nowS } from './session'

export const MAX_USER_IDS = 20

interface AccountRow {
  discord_id: string
  username: string
  global_name: string | null
  avatar: string | null
  primary_user_id: string | null
  user_name: string
  org: string
  api_tier: string
  role: string
}

/** Creates the account on first login, or refreshes the Discord name and avatar. */
export async function upsertAccount(db: D1Database, user: DiscordUser): Promise<void> {
  await db
    .prepare(
      `INSERT INTO accounts (discord_id, username, global_name, avatar, created_at, updated_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?5)
       ON CONFLICT (discord_id) DO UPDATE SET
         username = excluded.username,
         global_name = excluded.global_name,
         avatar = excluded.avatar,
         updated_at = excluded.updated_at`,
    )
    .bind(user.id, user.username, user.global_name, user.avatar, nowS())
    .run()
}

export async function loadMe(db: D1Database, discordId: string, isAdmin: boolean): Promise<Me | null> {
  const [account, ids] = await db.batch([
    db
      .prepare(
        `SELECT discord_id, username, global_name, avatar, primary_user_id, user_name, org, api_tier, role
         FROM accounts WHERE discord_id = ?`,
      )
      .bind(discordId),
    db.prepare('SELECT user_id FROM user_ids WHERE discord_id = ? ORDER BY linked_at').bind(discordId),
  ])
  const row = account.results[0] as AccountRow | undefined
  if (!row) return null

  return {
    discord: {
      id: row.discord_id,
      username: row.username,
      globalName: row.global_name,
      avatarUrl: avatarUrl(row.discord_id, row.avatar),
    },
    primaryUserId: row.primary_user_id,
    userIds: (ids.results as { user_id: string }[]).map((r) => r.user_id),
    profile: { userName: row.user_name, org: row.org },
    apiTier: isTier(row.api_tier) ? row.api_tier : 'verified',
    isAdmin,
    role: roleOf(row.role),
    isAnalyst: canAnalyse(roleOf(row.role), isAdmin),
  }
}

/** One row of the admin's account list. */
export interface AccountSummary {
  discordId: string
  username: string
  globalName: string | null
  avatarUrl: string | null
  primaryUserId: string | null
  userIds: number
  profile: { userName: string; org: string }
  tier: Tier
  role: Role
  isAdmin: boolean
  isAnalyst: boolean
  activeKeys: number
  /** Unix seconds: first login, last login (newest session), last seen (newest session use) */
  createdAt: number
  lastLoginAt: number | null
  lastSeenAt: number | null
  /** Sessions that have not expired, by kind */
  activeSessions: { cookie: number; desktop: number }
}

/** Every account that has logged in with Discord, most recently seen first. */
export async function listAccounts(env: Env, isAdmin: (discordId: string) => boolean): Promise<AccountSummary[]> {
  const now = nowS()
  const { results } = await env.AUTH_DB.prepare(
    `SELECT a.discord_id, a.username, a.global_name, a.avatar, a.primary_user_id, a.user_name, a.org,
       a.api_tier, a.role, a.created_at,
       (SELECT COUNT(*) FROM user_ids u WHERE u.discord_id = a.discord_id) AS user_ids,
       (SELECT COUNT(*) FROM api_keys k WHERE k.discord_id = a.discord_id AND k.revoked_at IS NULL) AS active_keys,
       (SELECT MAX(s.created_at) FROM sessions s WHERE s.discord_id = a.discord_id) AS last_login_at,
       (SELECT MAX(COALESCE(s.last_used_at, s.created_at)) FROM sessions s WHERE s.discord_id = a.discord_id) AS last_seen_at,
       (SELECT COUNT(*) FROM sessions s WHERE s.discord_id = a.discord_id AND s.expires_at > ?1 AND s.kind = 'cookie') AS cookie_sessions,
       (SELECT COUNT(*) FROM sessions s WHERE s.discord_id = a.discord_id AND s.expires_at > ?1 AND s.kind = 'desktop') AS desktop_sessions
     FROM accounts a
     ORDER BY COALESCE(last_seen_at, a.updated_at) DESC, a.created_at DESC`,
  )
    .bind(now)
    .all<AccountRow & {
      created_at: number
      user_ids: number
      active_keys: number
      last_login_at: number | null
      last_seen_at: number | null
      cookie_sessions: number
      desktop_sessions: number
    }>()

  return results.map((row) => {
    const role = roleOf(row.role)
    const admin = isAdmin(row.discord_id)
    return {
      discordId: row.discord_id,
      username: row.username,
      globalName: row.global_name,
      avatarUrl: avatarUrl(row.discord_id, row.avatar),
      primaryUserId: row.primary_user_id,
      userIds: row.user_ids,
      profile: { userName: row.user_name, org: row.org },
      tier: isTier(row.api_tier) ? row.api_tier : 'verified',
      role,
      isAdmin: admin,
      isAnalyst: canAnalyse(role, admin),
      activeKeys: row.active_keys,
      createdAt: row.created_at,
      lastLoginAt: row.last_login_at,
      lastSeenAt: row.last_seen_at,
      activeSessions: { cookie: row.cookie_sessions, desktop: row.desktop_sessions },
    }
  })
}

/** Sets the account's role; false when there is no such account. */
export async function setRole(db: D1Database, discordId: string, role: Role): Promise<boolean> {
  const result = await db
    .prepare('UPDATE accounts SET role = ?, updated_at = ? WHERE discord_id = ?')
    .bind(role, nowS(), discordId)
    .run()
  return result.meta.changes > 0
}

/**
 * Links a ScanLake userId to the account; the first linked ID becomes the primary.
 * 'taken' means another account already owns the ID, 'other_device' that it was used with a
 * device key that is not this one. `keyHash` (null from older apps) is the calling device's
 * key: once the ID is the account's, that device may upload under it. Linking an ID again
 * is how each further device registers itself.
 */
export async function linkUserId(
  db: D1Database,
  discordId: string,
  userId: string,
  keyHash: string | null = null,
): Promise<'linked' | 'taken' | 'other_device' | 'limit'> {
  const owner = await db
    .prepare('SELECT discord_id FROM user_ids WHERE user_id = ?')
    .bind(userId)
    .first<{ discord_id: string }>()
  if (owner) {
    if (owner.discord_id !== discordId) return 'taken'
    if (keyHash) await addIdKey(db, userId, keyHash)
    return 'linked'
  }
  if (!(await mayLink(db, userId, keyHash))) return 'other_device'

  const count = await db
    .prepare('SELECT COUNT(*) AS n FROM user_ids WHERE discord_id = ?')
    .bind(discordId)
    .first<{ n: number }>()
  if ((count?.n ?? 0) >= MAX_USER_IDS) return 'limit'

  const now = nowS()
  const [insert] = await db.batch([
    db
      .prepare('INSERT INTO user_ids (user_id, discord_id, linked_at) VALUES (?, ?, ?) ON CONFLICT (user_id) DO NOTHING')
      .bind(userId, discordId, now),
    db
      .prepare(
        `UPDATE accounts SET primary_user_id = ?2, updated_at = ?3
         WHERE discord_id = ?1 AND primary_user_id IS NULL
           AND EXISTS (SELECT 1 FROM user_ids WHERE user_id = ?2 AND discord_id = ?1)`,
      )
      .bind(discordId, userId, now),
  ])
  // Someone linked the ID between the check and the insert: report who owns it now
  if (!insert.meta.changes) return linkUserId(db, discordId, userId, keyHash)
  if (keyHash) await addIdKey(db, userId, keyHash)
  return 'linked'
}

export async function saveProfile(
  db: D1Database,
  discordId: string,
  userName: string,
  org: string,
): Promise<void> {
  await db
    .prepare('UPDATE accounts SET user_name = ?, org = ?, updated_at = ? WHERE discord_id = ?')
    .bind(userName, org, nowS(), discordId)
    .run()
}

/**
 * Removes everything stored about the Discord user: account, linked IDs, sessions
 * (web and desktop), unused desktop login codes, and Gateway API keys (their KV
 * entries first, so the keys stop working even if the D1 batch fails).
 * Device keys (`id_keys`) stay: they say nothing about the user, and without them a stranger
 * could link the freed IDs.
 */
export async function deleteAccount(env: Env, discordId: string): Promise<void> {
  const db = env.AUTH_DB
  await deleteAccountKeys(env, discordId)
  await db.batch([
    db.prepare('DELETE FROM api_keys WHERE discord_id = ?').bind(discordId),
    db.prepare('DELETE FROM sessions WHERE discord_id = ?').bind(discordId),
    db.prepare('DELETE FROM desktop_codes WHERE discord_id = ?').bind(discordId),
    db.prepare('DELETE FROM user_ids WHERE discord_id = ?').bind(discordId),
    db.prepare('DELETE FROM accounts WHERE discord_id = ?').bind(discordId),
  ])
}
