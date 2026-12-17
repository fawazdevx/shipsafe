// Embeddable "ShipSafe" badge (ISC-42). Shows a grade only for a report the ShipSafe agent signed.

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

const COLORS: Record<string, string> = { A: "#1a7f4b", B: "#3d8b2f", C: "#a26a00", D: "#b8541f", F: "#b42318" };

export function badgeSvg(host: string, grade: string | null, score: number | null): string {
  const signed = !!grade && grade !== "Incomplete";
  const right = signed ? `${grade} · ${score}/100 · signed` : "not assessed";
  const color = signed ? (COLORS[grade!] ?? "#6b7280") : "#6b7280";
  const lw = 64;
  const rw = Math.max(70, Math.round(right.length * 6.6) + 14);
  const w = lw + rw;
  const title = signed ? `ShipSafe signed assessment of ${host}: grade ${grade}, ${score}/100` : `ShipSafe has no signed assessment of ${host}`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${esc(title)}">
<title>${esc(title)}</title>
<rect width="${w}" height="20" rx="4" fill="#0e2a23"/>
<rect x="${lw}" width="${rw}" height="20" rx="4" fill="${color}"/>
<rect x="${lw}" width="6" height="20" fill="${color}"/>
<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">
<text x="8" y="14">ShipSafe</text>
<text x="${lw + 7}" y="14">${esc(right)}</text>
</g>
</svg>`;
}
