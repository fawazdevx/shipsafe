// Safe HTTP client: resolve -> validate -> connect to the pinned IP with the
// original hostname as SNI and Host. Redirects are followed by hand, one hop at a
// time, each hop re-validated. No user headers or cookies are ever forwarded.

import http from "node:http";
import https from "node:https";
import { defaultResolver, hostOf, resolveSafe, validateUrl, type Resolver } from "./target";
import { TargetError, type RedirectHop } from "./types";

export const USER_AGENT =
  "ShipSafe/1.0 (+passive security configuration check; authorized by site owner)";

export interface RawResponse {
  status: number;
  /** Header pairs in arrival order, names lower-cased. Repeats kept (Set-Cookie). */
  headers: [string, string][];
  bodyBytes: number;
  truncated: boolean;
  bodyText?: string;
}

export interface TransportRequest {
  url: URL;
  ip: string;
  timeoutMs: number;
  maxBytes: number;
  wantBody: boolean;
}

export type Transport = (req: TransportRequest) => Promise<RawResponse>;

export interface ClientOptions {
  resolver?: Resolver;
  transport?: Transport;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
}

export interface FetchResult {
  url: URL;
  ip: string;
  response: RawResponse;
}

export interface ChainResult {
  hops: RedirectHop[];
  final?: FetchResult;
  /** Responses seen at every hop, so cookies set by redirects are inspected too. */
  responses: FetchResult[];
  error?: string;
  errorCode?: string;
  loop: boolean;
  tooManyRedirects: boolean;
  blockedHop?: string;
}

export function header(res: RawResponse, name: string): string | undefined {
  const n = name.toLowerCase();
  const values = res.headers.filter(([k]) => k === n).map(([, v]) => v);
  return values.length ? values.join(", ") : undefined;
}

export function headerAll(res: RawResponse, name: string): string[] {
  const n = name.toLowerCase();
  return res.headers.filter(([k]) => k === n).map(([, v]) => v);
}

export const nodeTransport: Transport = ({ url, ip, timeoutMs, maxBytes, wantBody }) =>
  new Promise((resolve, reject) => {
    const isHttps = url.protocol === "https:";
    const host = hostOf(url);
    const mod = isHttps ? https : http;
    const req = mod.request(
      {
        host: ip, // pinned: never re-resolved
        port: url.port || (isHttps ? 443 : 80),
        path: `${url.pathname}${url.search}`,
        method: "GET",
        servername: isHttps ? host : undefined,
        rejectUnauthorized: true,
        timeout: timeoutMs,
        agent: false,
        headers: {
          Host: url.host,
          "User-Agent": USER_AGENT,
          Accept: "text/html,application/xhtml+xml,*/*;q=0.8",
          "Accept-Encoding": "identity",
          Connection: "close",
        },
      },
      (res) => {
        const pairs: [string, string][] = [];
        for (let i = 0; i < res.rawHeaders.length; i += 2) {
          pairs.push([res.rawHeaders[i]!.toLowerCase(), res.rawHeaders[i + 1] ?? ""]);
        }
        let bytes = 0;
        let truncated = false;
        const chunks: Buffer[] = [];
        let settled = false;
        const done = () => {
          if (settled) return;
          settled = true;
          clearTimeout(overall);
          resolve({
            status: res.statusCode ?? 0,
            headers: pairs,
            bodyBytes: bytes,
            truncated,
            bodyText: wantBody ? Buffer.concat(chunks).toString("utf8") : undefined,
          });
        };
        res.on("data", (c: Buffer) => {
          bytes += c.length;
          if (wantBody && bytes <= maxBytes) chunks.push(c);
          if (bytes > maxBytes) {
            truncated = true;
            res.destroy();
            done();
          }
        });
        res.on("end", done);
        res.on("error", () => done());
      },
    );
    const overall = setTimeout(() => req.destroy(new Error(`timed out after ${timeoutMs} ms`)), timeoutMs);
    req.on("timeout", () => req.destroy(new Error(`timed out after ${timeoutMs} ms`)));
    req.on("error", (e) => {
      clearTimeout(overall);
      reject(e);
    });
    req.end();
  });

export class SafeClient {
  readonly resolver: Resolver;
  readonly transport: Transport;
  readonly timeoutMs: number;
  readonly maxBytes: number;
  readonly maxRedirects: number;

  constructor(opts: ClientOptions = {}) {
    this.resolver = opts.resolver ?? defaultResolver;
    this.transport = opts.transport ?? nodeTransport;
    this.timeoutMs = opts.timeoutMs ?? 8000;
    this.maxBytes = opts.maxBytes ?? 512 * 1024;
    this.maxRedirects = opts.maxRedirects ?? 5;
  }

  /** One request, no redirects. Throws TargetError for unsafe targets. */
  async get(url: URL, wantBody = false): Promise<FetchResult> {
    validateUrl(url);
    const ip = await resolveSafe(hostOf(url), this.resolver);
    const response = await this.transport({
      url,
      ip,
      timeoutMs: this.timeoutMs,
      maxBytes: this.maxBytes,
      wantBody,
    });
    return { url, ip, response };
  }

  /** Follow redirects by hand, re-validating every destination. */
  /** `wantBody` keeps response bodies (size-capped) so the final page's HTML can be read without another request. */
  async chain(start: URL, wantBody = false): Promise<ChainResult> {
    const hops: RedirectHop[] = [];
    const responses: FetchResult[] = [];
    const seen = new Set<string>();
    let current = start;
    for (let i = 0; i <= this.maxRedirects; i++) {
      if (seen.has(current.href)) {
        return { hops, responses, loop: true, tooManyRedirects: false, error: `Redirect loop at ${current.href}` };
      }
      seen.add(current.href);
      let res: FetchResult;
      try {
        res = await this.get(current, wantBody);
      } catch (e) {
        const err = e as Error & { code?: string };
        const blocked = e instanceof TargetError && i > 0;
        hops.push({ url: current.href, error: err.message });
        return {
          hops,
          responses,
          loop: false,
          tooManyRedirects: false,
          error: err.message,
          errorCode: e instanceof TargetError ? e.code : err.code,
          blockedHop: blocked ? current.href : undefined,
        };
      }
      responses.push(res);
      const status = res.response.status;
      const location = header(res.response, "location");
      hops.push({ url: current.href, status, location, ip: res.ip });
      if (status >= 300 && status < 400 && location) {
        try {
          current = new URL(location, current);
        } catch {
          return { hops, responses, loop: false, tooManyRedirects: false, error: `Invalid redirect Location: ${location}`, final: res };
        }
        continue;
      }
      return { hops, responses, final: res, loop: false, tooManyRedirects: false };
    }
    return {
      hops,
      responses,
      loop: false,
      tooManyRedirects: true,
      error: `More than ${this.maxRedirects} redirects; stopped following.`,
    };
  }
}
