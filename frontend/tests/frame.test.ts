import { describe, expect, test } from "bun:test";
import { frameAncestors, frameAncestorsDirective } from "../src/lib/frame";

describe("frame-ancestors allowlist", () => {
  test("empty means nobody may frame the site", () => {
    expect(frameAncestorsDirective(frameAncestors(""))).toBe("frame-ancestors 'none'");
    expect(frameAncestorsDirective(frameAncestors(undefined))).toBe("frame-ancestors 'none'");
  });
  test("https origins are kept, with 'self'", () => {
    expect(frameAncestorsDirective(frameAncestors("https://tester.example.com, https://*.example.org/"))).toBe(
      "frame-ancestors 'self' https://tester.example.com https://*.example.org",
    );
  });
  test("anything that opens framing to every site is dropped", () => {
    expect(frameAncestors("* https: http://a.example.com https://a.example.com/path 'unsafe-inline' https://*")).toEqual([]);
  });
});
