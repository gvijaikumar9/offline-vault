// Colored letter avatar. The color is derived from the title, so an entry
// keeps the same color across sessions and machines.

const PALETTE = [
  ["#2f6fed", "#1d4fc4"], // blue
  ["#7c4dff", "#5a32d6"], // violet
  ["#d6457a", "#ad2f5c"], // pink
  ["#e8662e", "#c24a17"], // orange
  ["#c9952b", "#a1741a"], // amber
  ["#2e9e5b", "#1f7a43"], // green
  ["#16a3a3", "#0e7f80"], // teal
  ["#3b8fd9", "#2a6fb0"], // sky
  ["#8e5bd6", "#6c3fb0"], // purple
  ["#5c6f8f", "#45556f"], // slate
] as const;

function hash(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export default function Avatar({ title, size = 36 }: { title: string; size?: number }) {
  const [from, to] = PALETTE[hash(title.trim().toLowerCase()) % PALETTE.length];
  const letter = (title.trim()[0] ?? "?").toUpperCase();
  return (
    <div
      className="avatar"
      aria-hidden
      style={{
        width: size,
        height: size,
        fontSize: Math.round(size * 0.44),
        borderRadius: Math.round(size * 0.28),
        background: `linear-gradient(135deg, ${from}, ${to})`,
      }}
    >
      {letter}
    </div>
  );
}
