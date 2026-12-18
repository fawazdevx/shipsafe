import type { NextConfig } from "next";
import { frameAncestors } from "./src/lib/frame";

// Security headers on every response, static files included. The Content-Security-Policy is set per request
// in src/proxy.ts, because it carries a fresh nonce. X-Frame-Options can't name an allowed framer, so it is
// sent only when FRAME_ANCESTORS is empty; otherwise CSP frame-ancestors (which browsers prefer) does the job.
const SECURITY_HEADERS = [
  { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  ...(frameAncestors().length ? [] : [{ key: "X-Frame-Options", value: "DENY" }]),
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  { key: "Cross-Origin-Resource-Policy", value: "same-origin" },
];

const nextConfig: NextConfig = {
  // Don't advertise the framework (X-Powered-By: Next.js).
  poweredByHeader: false,
  // Nonce-based CSP needs every page rendered per request, so prerendered shells (Cache Components / PPR) are off.
  async headers() {
    return [{ source: "/:path*", headers: SECURITY_HEADERS }];
  },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
