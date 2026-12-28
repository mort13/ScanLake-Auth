import { env, exports } from 'cloudflare:workers'
import { beforeEach, describe, expect, it } from 'vitest'
import { MAX_ID_KEYS } from '../src/services/idKeys'
import { randomToken, sha256Hex } from '../src/services/session'
import { DISCORD_ID, bearer, call, resetDb, seedAccount, seedSession } from './helpers'

const OTHER_ID = '100000000000000002'
const USER_ID = '0b5e3f9a-3c1d-4e2f-9a8b-7c6d5e4f3a2b'

let token: string
let otherToken: string

beforeEach(async () => {
  await resetDb()
  await seedAccount()
  await seedAccount(OTHER_ID, { username: 'other', globalName: 'Other' })
  token = await seedSession(DISCORD_ID, 'desktop')
  otherToken = await seedSession(OTHER_ID, 'desktop')
})

async function authorize(key: string | null, userId = USER_ID) {
  return exports.UploadIds.authorize(userId, key && (await sha256Hex(key)))
}

function link(session: string, idKey?: unknown, userId = USER_ID) {
  return call('/api/me/user-ids', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...bearer(session) },
    body: JSON.stringify({ userId, idKey }),
  })
}

async function keyCount(): Promise<number> {
  return (await env.AUTH_DB.prepare('SELECT COUNT(*) AS n FROM id_keys').first<{ n: number }>())!.n
}

describe('an ID that is not linked', () => {
  it('is open to everyone, with or without a key', async () => {
    expect(await authorize(null)).toBe('ok')
    expect(await authorize(randomToken())).toBe('ok')
    expect(await authorize(randomToken())).toBe('ok')
    expect(await authorize(null)).toBe('ok')
  })

  it('remembers only the first key, also when two arrive at once', async () => {
    await Promise.all([authorize(randomToken()), authorize(randomToken())])
    await authorize(randomToken())
    expect(await keyCount()).toBe(1)
  })
})

describe('a linked ID', () => {
  it('takes only the device that linked it', async () => {
    const mine = randomToken()
    await authorize(mine)
    expect((await link(token, mine)).status).toBe(200)

    expect(await authorize(mine)).toBe('ok')
    expect(await authorize(randomToken())).toBe('login_required')
    expect(await authorize(null)).toBe('login_required')
    expect(await authorize(null, USER_ID.toUpperCase())).toBe('login_required')
  })

  it('takes a second device once it logs in to the same account', async () => {
    const [browser, pc] = [randomToken(), randomToken()]
    await link(token, browser)
    expect(await authorize(pc)).toBe('login_required')

    expect((await link(token, pc)).status).toBe(200)
    expect(await authorize(pc)).toBe('ok')
    expect(await authorize(browser)).toBe('ok')
  })

  it('does not take a device logged in to another account', async () => {
    await link(token, randomToken())
    const stranger = randomToken()
    expect((await link(otherToken, stranger)).status).toBe(409)
    expect(await authorize(stranger)).toBe('login_required')
  })

  it('needs a login on every device when it was linked without a key', async () => {
    expect((await link(token)).status).toBe(200)
    const mine = randomToken()
    expect(await authorize(mine)).toBe('login_required')
    await link(token, mine)
    expect(await authorize(mine)).toBe('ok')
  })

  it('keeps the newest devices, always the one registering', async () => {
    const keys = Array.from({ length: MAX_ID_KEYS + 1 }, () => randomToken())
    for (const key of keys) await link(token, key)
    expect(await keyCount()).toBe(MAX_ID_KEYS)
    expect(await authorize(keys[0])).toBe('login_required')
    expect(await authorize(keys[1])).toBe('ok')
    expect(await authorize(keys.at(-1)!)).toBe('ok')
  })
})

describe('linking', () => {
  it('refuses an ID that was first used on another device', async () => {
    const owner = randomToken()
    await authorize(owner)
    expect((await link(otherToken, randomToken())).status).toBe(409)
    expect((await link(otherToken)).status).toBe(409)
    expect((await link(token, owner)).status).toBe(200)
  })

  it.each([['short'], ['a'.repeat(44)], [`${'a'.repeat(42)}+`], [7], [null]])('400 for the key %s', async (key) => {
    expect((await link(token, key)).status).toBe(400)
  })
})

it('deleting the account opens the ID again but no stranger can link it', async () => {
  const mine = randomToken()
  await link(token, mine)
  expect((await call('/api/me', { method: 'DELETE', headers: bearer(token) })).status).toBe(204)

  expect(await authorize(null)).toBe('ok')
  expect((await link(otherToken, randomToken())).status).toBe(409)
})
