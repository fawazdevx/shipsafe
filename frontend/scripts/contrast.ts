// WCAG contrast for every text/background pair the UI uses, in both themes, read straight from src/app/globals.css.
// Run: bun scripts/contrast.ts   (exits 1 if any pair is below its minimum)
import { readFileSync } from "node:fs";
import { join } from "node:path";

const css = readFileSync(join(import.meta.dir, "../src/app/globals.css"), "utf8");
const block = (sel: string) => {
  const i = css.indexOf(sel);
  if (i < 0) throw new Error(`no ${sel} block`);
  const body = css.slice(css.indexOf("{", i) + 1, css.indexOf("}", i));
  return Object.fromEntries([...body.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6})/gi)].map((m) => [m[1], m[2].toLowerCase()]));
};
const FIXED = { "coral-bright": "#ff7a5c", "on-accent": "#0e2a23", bubble: "#fbf7ef", "bubble-fg": "#0e2a23", "bubble-label": "#1d6f4d" };
const THEMES = { dark: block('[data-theme="dark"]'), light: block('[data-theme="light"]') };

const rgb = (h: string) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
const lum = (h: string) => {
  const c = rgb(h).map((v) => ((v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
};
const mix = (fg: string, bg: string, a: number) =>
  "#" + rgb(fg).map((v, i) => Math.round(v * a + rgb(bg)[i] * (1 - a)).toString(16).padStart(2, "0")).join("");
const ratio = (a: string, b: string) => {
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};

// [label, text, background, minimum]; names are variables without the c- prefix, or a FIXED name; "x@0.8" is x at 80% over the background.
const PAIRS: [string, string, string, number][] = [
  ["body text", "ink", "paper", 4.5], ["muted on page", "muted", "paper", 4.5], ["muted on card", "muted", "panel", 4.5],
  ["dim on page", "dim", "paper", 4.5], ["dim on card", "dim", "panel", 4.5], ["dim on panel-2", "dim", "panel-2", 4.5],
  ["coral accent on page", "coral", "paper", 4.5], ["coral on card", "coral", "panel", 4.5], ["high badge", "coral", "coral-soft", 4.5],
  ["mint tile", "mint-ink", "mint", 4.5], ["pass label on card", "mint-ink", "panel", 4.5], ["verified label on page", "mint-ink", "paper", 4.5], ["sky tile / low badge", "sky-ink", "sky", 4.5],
  ["critical badge", "danger", "danger-bg", 4.5], ["danger text on card", "danger", "panel", 4.5], ["danger text on page", "danger", "paper", 4.5],
  ["medium badge", "warn", "warn-bg", 4.5], ["warn text on card", "warn", "panel", 4.5],
  ["button text", "paper", "ink", 4.5], ["code text", "code-fg", "code", 4.5], ["code evidence", "code-accent", "code", 4.5],
  ["agent band text", "band-fg", "band", 4.5], ["agent band 80%", "band-fg@0.8", "band", 4.5], ["agent band 60% (small)", "band-fg@0.6", "band", 4.5],
  ["agent band accent (large)", "band-accent", "band", 3], ["coral label on band", "coral-bright", "band", 4.5],
  ["user bubble", "on-accent", "coral-bright", 4.5], ["agent bubble", "bubble-fg", "bubble", 4.5], ["agent bubble label", "bubble-label", "bubble", 4.5],
  ["user chat bubble", "ink", "mint", 4.5], ["grade A ring", "grade-a", "panel", 4.5], ["grade C ring", "grade-c", "panel", 4.5],
  ["grade D ring", "grade-d", "panel", 4.5], ["grade F ring", "grade-f", "panel", 4.5], ["grade none", "grade-none", "panel", 4.5],
];

let bad = 0;
for (const [theme, vars] of Object.entries(THEMES)) {
  const get = (n: string): string => (FIXED as Record<string, string>)[n] ?? vars[`c-${n}`] ?? vars[n] ?? (() => { throw new Error(`${theme}: no ${n}`); })();
  for (const [label, fg, bg, min] of PAIRS) {
    const b = get(bg);
    const [name, alpha] = fg.split("@");
    const f = alpha ? mix(get(name), b, Number(alpha)) : get(name);
    const r = ratio(f, b);
    if (r < min) bad++;
    console.log(`${r >= min ? "PASS" : "FAIL"} ${theme.padEnd(5)} ${r.toFixed(2).padStart(5)} ≥ ${min}  ${label}`);
  }
}
console.log(bad ? `${bad} failing` : "all pass");
process.exit(bad ? 1 : 0);
