/**
 * Who may frame the site (CSP frame-ancestors). Empty means nobody ('none'), the default.
 * FRAME_ANCESTORS is a space- or comma-separated list of https origins, e.g. the hackathon's tester:
 *   FRAME_ANCESTORS="https://example-hackathon.com https://*.example-hackathon.com"
 * Anything that would open framing to every site ("*", "https:", http origins, paths) is dropped, so the
 * site's own clickjacking check keeps passing.
 */
const ORIGIN = /^https:\/\/(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+(:\d{1,5})?$/;

export function frameAncestors(raw: string | undefined = process.env.FRAME_ANCESTORS): string[] {
  return (raw ?? "")
    .split(/[\s,]+/)
    .map((s) => s.trim().toLowerCase().replace(/\/+$/, ""))
    .filter((s) => ORIGIN.test(s));
}

export function frameAncestorsDirective(list: string[] = frameAncestors()): string {
  return list.length ? `frame-ancestors 'self' ${list.join(" ")}` : "frame-ancestors 'none'";
}
