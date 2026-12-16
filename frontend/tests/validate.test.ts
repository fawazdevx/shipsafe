import { describe, expect, test } from "bun:test";
import { checkUrl, STACKS, CATEGORY_LABELS } from "../src/lib/api";

describe("client URL validation", () => {
  test.each(["example.com", "https://example.com/path", "http://sub.example.co.uk", "example.com:443"])("accepts %s", (u) =>
    expect(checkUrl(u)).toBeNull(),
  );
  test.each([
    ["", /Enter/],
    ["ftp://example.com", /http and https/],
    ["example.com:8080", /standard ports/],
    ["localhost", /public domain/],
    ["10.0.0.1", /public domain/],
    ["http://[::1]/", /public domain/],
    ["not a url", /doesn't look/],
  ])("rejects %p", (u, msg) => expect(checkUrl(u)).toMatch(msg));
});

test("every supported stack and category has a label", () => {
  expect(STACKS.map((s) => s.id)).toEqual(["nextjs", "react", "node", "express", "nestjs", "fastapi", "nginx", "vercel"]);
  expect(Object.keys(CATEGORY_LABELS)).toHaveLength(7);
});

import { apiBase } from "../src/lib/api";

describe("apiBase", () => {
  // 2026-12-16: Netlify was built with NEXT_PUBLIC_API_URL set to a bare Railway domain; scans 404'd on the Netlify site.
  test("adds https to a bare domain", () =>
    expect(apiBase("shipsafe-production-8121909a.up.railway.app")).toBe("https://shipsafe-production-8121909a.up.railway.app"));
  test("keeps an explicit scheme and drops trailing slashes", () => expect(apiBase("https://api.example.com//")).toBe("https://api.example.com"));
  test("localhost gets http", () => expect(apiBase("localhost:8787")).toBe("http://localhost:8787"));
  test("empty falls back to the local API", () => {
    expect(apiBase(undefined)).toBe("http://localhost:8787");
    expect(apiBase("  ")).toBe("http://localhost:8787");
  });
});
