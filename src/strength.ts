/** Rough strength hint for a new master password (not a security guarantee). */
export function strength(pw: string): { label: string; level: 0 | 1 | 2 | 3 } {
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length;
  const score = pw.length + classes * 3;
  if (pw.length < 8) return { label: "Too short", level: 0 };
  if (score < 16) return { label: "Weak", level: 1 };
  if (score < 24) return { label: "Good", level: 2 };
  return { label: "Strong", level: 3 };
}
