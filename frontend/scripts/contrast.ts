// WCAG contrast check for every text/background pair the theme uses (values mirror src/app/globals.css). Run: bun scripts/contrast.ts
const hex = (h: string) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
const lum = (h: string) => { const c = hex(h).map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
const mix = (fg: string, bg: string, a: number) => "#" + hex(fg).map((v, i) => Math.round(v * a + hex(bg)[i] * (1 - a)).toString(16).padStart(2, "0")).join("");
const ratio = (a: string, b: string) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
const P = { paper: "#fbf7ef", panel: "#ffffff", panel2: "#f4efe4", ink: "#0e2a23", muted: "#3c5850", dim: "#5b6f68", coral: "#ad3922", coralBright: "#ff7a5c", coralSoft: "#ffe4dc", mint: "#d3f0e2", mintInk: "#1d6f4d", sky: "#d7ebf6", skyInk: "#1d5f80", amber800: "#92400e", amber900: "#78350f", amber100: "#fef3c7", rose700: "#be123c", rose800: "#9f1239", rose100: "#ffe4e6", rose50: "#fff1f2" };
const pairs: [string, string, string, number][] = [
  ["ink on paper", P.ink, P.paper, 4.5], ["muted on paper", P.muted, P.paper, 4.5], ["muted on white", P.muted, P.panel, 4.5],
  ["dim on paper", P.dim, P.paper, 4.5], ["dim on white", P.dim, P.panel, 4.5], ["dim on panel-2", P.dim, P.panel2, 4.5],
  ["coral on paper", P.coral, P.paper, 4.5], ["coral on white", P.coral, P.panel, 4.5], ["coral on coral-soft (badge)", P.coral, P.coralSoft, 4.5],
  ["mint-ink on mint", P.mintInk, P.mint, 4.5], ["mint-ink on white", P.mintInk, P.panel, 4.5], ["sky-ink on sky", P.skyInk, P.sky, 4.5],
  ["amber-900 on amber-100", P.amber900, P.amber100, 4.5], ["amber-800 on white", P.amber800, P.panel, 4.5], ["rose-800 on rose-100", P.rose800, P.rose100, 4.5],
  ["rose-700 on rose-50", P.rose700, P.rose50, 4.5], ["paper on ink (button)", P.paper, P.ink, 4.5], ["ink on coral-bright (bubble)", P.ink, P.coralBright, 4.5],
  ["coral-bright on ink (label)", P.coralBright, P.ink, 4.5], ["mint on ink (accent, large)", P.mint, P.ink, 3], ["paper/80 on ink", mix(P.paper, P.ink, 0.8), P.ink, 4.5],
  ["paper/60 on ink (small)", mix(P.paper, P.ink, 0.6), P.ink, 4.5], ["mint on ink (code)", P.mint, P.ink, 4.5], ["mint-ink on paper (bubble label)", P.mintInk, P.paper, 4.5],
  ["muted on mint (user bubble ink)", P.ink, P.mint, 4.5], ["muted on panel-2", P.muted, P.panel2, 4.5],
];
let bad = 0;
for (const [n, f, b, min] of pairs) { const r = ratio(f, b); if (r < min) bad++; console.log(`${r >= min ? "PASS" : "FAIL"} ${r.toFixed(2).padStart(5)} ≥ ${min}  ${n}`); }
console.log(bad ? `${bad} failing` : "all pass"); process.exit(bad ? 1 : 0);
