/** Only http(s) URLs may become links. Blocks javascript:, data:, etc. from upstream data (e.g. Sentry permalinks). */
export function safeHttpUrl(u: string | undefined): string | undefined {
  if (!u) return undefined
  try {
    const p = new URL(u)
    return p.protocol === 'https:' || p.protocol === 'http:' ? p.toString() : undefined
  } catch {
    return undefined
  }
}
