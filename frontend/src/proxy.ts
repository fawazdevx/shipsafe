import { NextResponse, type NextRequest } from "next/server";
import { apiBase } from "@/lib/api";
import { frameAncestorsDirective } from "@/lib/frame";

/**
 * A strict, per-request Content-Security-Policy (Next.js 16 guide: app/guides/content-security-policy.md).
 * A fresh nonce on every request lets Next.js and our theme script run without 'unsafe-inline' for scripts.
 * Styles keep 'unsafe-inline' because components set inline style attributes, which nonces cannot cover.
 */
const API_ORIGIN = new URL(apiBase(process.env.NEXT_PUBLIC_API_URL)).origin;

export function csp(nonce: string, dev: boolean): string {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    `img-src 'self' blob: data: ${API_ORIGIN}`,
    "font-src 'self'",
    `connect-src 'self' ${API_ORIGIN}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    frameAncestorsDirective(),
    "upgrade-insecure-requests",
  ].join("; ");
}

export function proxy(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  const policy = csp(nonce, process.env.NODE_ENV === "development");

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", policy);

  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", policy);
  return response;
}

export const config = {
  matcher: [
    {
      source: "/((?!api|_next/static|_next/image|favicon.ico|.well-known).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
