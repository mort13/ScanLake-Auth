/**
 * ScanLake roles. Every Discord login is a 'member'; an admin can make an account an 'analyst',
 * which unlocks the Dashboard map with every player's uploaded ship positions. Admins
 * (ADMIN_DISCORD_IDS) can always do what analysts can.
 */
export const ROLES = ['member', 'analyst'] as const
export type Role = (typeof ROLES)[number]

export function isRole(value: unknown): value is Role {
  return typeof value === 'string' && (ROLES as readonly string[]).includes(value)
}

/** The account's role as stored, with anything unexpected read as 'member'. */
export const roleOf = (value: unknown): Role => (isRole(value) ? value : 'member')

/** True when the account may see analyst data (the positions map). */
export const canAnalyse = (role: Role, isAdmin: boolean): boolean => isAdmin || role === 'analyst'
