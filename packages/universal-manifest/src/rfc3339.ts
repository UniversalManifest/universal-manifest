/**
 * The RFC 3339 date-time production, as the v0.5 schema's `format: date-time` requires: a real calendar
 * date, lower-case t and z allowed, and second 60 only at 23:59 UTC. The same rule as Rust's `time.rs`.
 */
export function isRfc3339DateTimeV05(text: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/.exec(text)
  if (!m) return false
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number)
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0)
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
  if (month < 1 || month > 12 || day < 1 || day > days[month - 1] || hour > 23 || minute > 59 || second > 60) return false
  const sign = m[7] === '-' ? -1 : 1
  const offsetHour = m[8] === undefined ? 0 : Number(m[8])
  const offsetMinute = m[9] === undefined ? 0 : Number(m[9])
  if (offsetHour > 23 || offsetMinute > 59) return false
  if (second < 60) return true
  const utcMinutes = (hour * 60 + minute - sign * (offsetHour * 60 + offsetMinute) + 1440) % 1440
  return utcMinutes === 1439
}
