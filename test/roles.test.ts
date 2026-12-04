import { env } from 'cloudflare:workers'
import { beforeEach, describe, expect, it } from 'vitest'
import { APP_ORIGIN, DISCORD_ID, call, cookieHeader, resetDb, seedAccount, seedSession } from './helpers'

const ADMIN_ID = '100000000000000009' // ADMIN_DISCORD_IDS in vitest.config.ts
const OTHER_ID = '100000000000000002'

let userCookie: string
let adminCookie: string

beforeEach(async () => {
  await resetDb()
  await seedAccount(DISCORD_ID, { username: 'miner', globalName: 'Rock Miner' })
  await seedAccount(ADMIN_ID, { username: 'boss', globalName: null })
  await seedAccount(OTHER_ID, { username: 'lurker', globalName: null })
  userCookie = await seedSession(DISCORD_ID)
  adminCookie = await seedSession(ADMIN_ID)
})

function headers(token: string): Record<string, string> {
  return { Cookie: cookieHeader(token), Origin: APP_ORIGIN, 'Content-Type': 'application/json' }
}

const me = async (token: string) =>
  (await call('/api/me', { headers: headers(token) })).json<{ role: string; isAnalyst: boolean; isAdmin: boolean }>()

const setRole = (discordId: string, role: unknown, token = adminCookie) =>
  call(`/api/admin/accounts/${discordId}/role`, { method: 'PUT', headers: headers(token), body: JSON.stringify({ role }) })

interface AccountList {
  roles: string[]
  accounts: {
    discordId: string
    username: string
    role: string
    isAdmin: boolean
    isAnalyst: boolean
    tier: string
    lastLoginAt: number | null
    activeSessions: { cookie: number; desktop: number }
  }[]
}

describe('GET /api/me', () => {
  it('reports the role; a new login is a member, admins count as analysts', async () => {
    expect(await me(userCookie)).toMatchObject({ role: 'member', isAnalyst: false, isAdmin: false })
    expect(await me(adminCookie)).toMatchObject({ role: 'member', isAnalyst: true, isAdmin: true })
  })

  it('works with a desktop bearer token too', async () => {
    await setRole(DISCORD_ID, 'analyst')
    const token = await seedSession(DISCORD_ID, 'desktop')
    const res = await call('/api/me', { headers: { Authorization: `Bearer ${token}` } })
    expect(await res.json()).toMatchObject({ role: 'analyst', isAnalyst: true })
  })
})

describe('GET /api/admin/accounts', () => {
  it('is admins only', async () => {
    expect((await call('/api/admin/accounts')).status).toBe(401)
    expect((await call('/api/admin/accounts', { headers: headers(userCookie) })).status).toBe(403)
  })

  it('lists every Discord login with role, tier and sessions', async () => {
    const res = await call('/api/admin/accounts', { headers: headers(adminCookie) })
    expect(res.status).toBe(200)
    const body = await res.json<AccountList>()
    expect(body.roles).toEqual(['member', 'analyst'])
    expect(body.accounts.map((a) => a.discordId).sort()).toEqual([DISCORD_ID, OTHER_ID, ADMIN_ID].sort())

    const miner = body.accounts.find((a) => a.discordId === DISCORD_ID)!
    expect(miner).toMatchObject({ username: 'miner', role: 'member', isAdmin: false, isAnalyst: false, tier: 'verified' })
    expect(miner.lastLoginAt).toBeTypeOf('number')
    expect(miner.activeSessions).toEqual({ cookie: 1, desktop: 0 })

    const lurker = body.accounts.find((a) => a.discordId === OTHER_ID)!
    expect(lurker.lastLoginAt).toBeNull()
    expect(lurker.activeSessions).toEqual({ cookie: 0, desktop: 0 })

    expect(body.accounts.find((a) => a.discordId === ADMIN_ID)).toMatchObject({ isAdmin: true, isAnalyst: true })
  })
})

describe('PUT /api/admin/accounts/:discordId/role', () => {
  it('makes an account an analyst and back', async () => {
    const res = await setRole(DISCORD_ID, 'analyst')
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ discordId: DISCORD_ID, role: 'analyst', isAnalyst: true })
    expect(await me(userCookie)).toMatchObject({ role: 'analyst', isAnalyst: true })

    expect((await setRole(DISCORD_ID, 'member')).status).toBe(200)
    expect(await me(userCookie)).toMatchObject({ role: 'member', isAnalyst: false })
  })

  it('refuses non-admins, unknown roles and unknown accounts', async () => {
    expect((await setRole(DISCORD_ID, 'analyst', userCookie)).status).toBe(403)
    expect((await setRole(DISCORD_ID, 'admin')).status).toBe(400)
    expect((await setRole(DISCORD_ID, undefined)).status).toBe(400)
    expect((await setRole('100000000000000077', 'analyst')).status).toBe(404)
    expect((await setRole('not-an-id', 'analyst')).status).toBe(404)
    const row = await env.AUTH_DB.prepare('SELECT role FROM accounts WHERE discord_id = ?').bind(DISCORD_ID).first<{ role: string }>()
    expect(row?.role).toBe('member')
  })

  it('the database refuses a role outside the list', async () => {
    await expect(
      env.AUTH_DB.prepare("UPDATE accounts SET role = 'admin' WHERE discord_id = ?").bind(DISCORD_ID).run(),
    ).rejects.toThrow()
  })
})
