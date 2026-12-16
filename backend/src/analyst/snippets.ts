// Deterministic, stack-specific configuration built from the scanner's findings.
// Used as the AI fallback and as the ground truth the AI is asked to adapt.

import type { Finding } from "../scanner/types";

export const STACKS = ["nextjs", "react", "node", "express", "nestjs", "fastapi", "nginx", "vercel"] as const;
export type Stack = (typeof STACKS)[number];

export const STACK_LABELS: Record<Stack, string> = {
  nextjs: "Next.js",
  react: "React (static, served by your host)",
  node: "Node.js",
  express: "Express.js",
  nestjs: "NestJS",
  fastapi: "FastAPI",
  nginx: "Nginx",
  vercel: "Vercel",
};

const ALIASES: [RegExp, Stack][] = [
  [/next\.?js|\bnext\b/i, "nextjs"],
  [/nest\.?js|\bnest\b/i, "nestjs"],
  [/express/i, "express"],
  [/fast\s?api/i, "fastapi"],
  [/nginx/i, "nginx"],
  [/vercel/i, "vercel"],
  [/node(\.?js)?/i, "node"],
  [/\breact\b|vite|create-react-app|\bcra\b/i, "react"],
];

export function detectStack(text: string): Stack | undefined {
  for (const [re, s] of ALIASES) if (re.test(text)) return s;
  return undefined;
}

/** Recommended header for each header/policy finding id. */
const RECOMMENDED: Record<string, [string, string]> = {
  "HDR-HSTS": ["Strict-Transport-Security", "max-age=31536000; includeSubDomains"],
  "HDR-CSP": ["Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"],
  "HDR-XCTO": ["X-Content-Type-Options", "nosniff"],
  "HDR-XFO": ["X-Frame-Options", "DENY"],
  "POL-REFERRER": ["Referrer-Policy", "strict-origin-when-cross-origin"],
  "POL-PERMISSIONS": ["Permissions-Policy", "camera=(), microphone=(), geolocation=(), browsing-topics=()"],
  "POL-COOP": ["Cross-Origin-Opener-Policy", "same-origin"],
  "POL-CORP": ["Cross-Origin-Resource-Policy", "same-origin"],
};

export function headerFixes(issues: Finding[]): [string, string][] {
  return issues.map((f) => RECOMMENDED[f.id]).filter((x): x is [string, string] => !!x);
}

export function stackSnippet(stack: Stack, issues: Finding[]): string {
  const headers = headerFixes(issues);
  const hidePowered = issues.some((f) => f.id === "DISC-POWEREDBY");
  const hideServer = issues.some((f) => f.id === "DISC-SERVER");
  const httpRedirect = issues.some((f) => f.id === "HTTPS-002" && f.status !== "pass");
  const lines: string[] = [];
  const csp = headers.some(([n]) => n === "Content-Security-Policy")
    ? "\n// Test the CSP in report-only mode first: it can block your own scripts."
    : "";

  switch (stack) {
    case "nextjs": {
      lines.push(
        "// next.config.js",
        "const securityHeaders = [",
        ...headers.map(([n, v]) => `  { key: ${JSON.stringify(n)}, value: ${JSON.stringify(v)} },`),
        "];",
        "module.exports = {",
        hidePowered ? "  poweredByHeader: false," : "",
        "  async headers() {",
        "    return [{ source: '/(.*)', headers: securityHeaders }];",
        "  },",
        "};" + csp,
      );
      break;
    }
    case "express":
    case "node": {
      lines.push(
        "// npm i helmet   (or set the headers by hand as below)",
        "const app = require('express')();",
        hidePowered ? "app.disable('x-powered-by');" : "",
        "app.use((req, res, next) => {",
        ...headers.map(([n, v]) => `  res.setHeader(${JSON.stringify(n)}, ${JSON.stringify(v)});`),
        "  next();",
        "});" + csp,
      );
      break;
    }
    case "nestjs": {
      lines.push(
        "// main.ts — npm i helmet",
        "import helmet from 'helmet';",
        "const app = await NestFactory.create(AppModule);",
        "app.use(helmet());   // sets HSTS, X-Content-Type-Options, X-Frame-Options, CSP and more",
        hidePowered ? "app.getHttpAdapter().getInstance().disable('x-powered-by');" : "",
        headers.length ? "// Headers helmet() does not set by default:" : "",
        ...headers
          .filter(([n]) => n === "Permissions-Policy")
          .map(([n, v]) => `app.use((_req, res, next) => { res.setHeader(${JSON.stringify(n)}, ${JSON.stringify(v)}); next(); });`),
      );
      break;
    }
    case "fastapi": {
      lines.push(
        "# main.py",
        "SECURITY_HEADERS = {",
        ...headers.map(([n, v]) => `    ${JSON.stringify(n)}: ${JSON.stringify(v)},`),
        "}",
        "",
        "@app.middleware('http')",
        "async def security_headers(request, call_next):",
        "    response = await call_next(request)",
        "    response.headers.update(SECURITY_HEADERS)",
        "    return response",
      );
      if (hideServer) lines.push("# Run uvicorn with --no-server-header to hide the Server header.");
      break;
    }
    case "nginx": {
      if (httpRedirect) lines.push("server {", "    listen 80;", "    server_name example.com;", "    return 301 https://$host$request_uri;", "}", "");
      lines.push(
        "server {",
        "    listen 443 ssl;",
        hideServer ? "    server_tokens off;" : "",
        ...headers.map(([n, v]) => `    add_header ${n} "${v.replace(/"/g, '\\"')}" always;`),
        hidePowered ? "    proxy_hide_header X-Powered-By;" : "",
        "}",
      );
      break;
    }
    case "vercel":
    case "react": {
      lines.push(
        stack === "react" ? "// React apps get headers from the host. On Vercel, add vercel.json:" : "// vercel.json",
        JSON.stringify({ headers: [{ source: "/(.*)", headers: headers.map(([key, value]) => ({ key, value })) }] }, null, 2),
      );
      if (stack === "react") lines.push("// On Netlify use a _headers file; on Nginx use add_header (ask for the nginx stack).");
      break;
    }
  }
  return lines.filter((l) => l !== "").join("\n");
}
