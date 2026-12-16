// TLS certificate inspection against the pinned IP.

import tls from "node:tls";
import { finding, type Finding } from "./types";

export interface TlsInfo {
  connected: boolean;
  error?: string;
  errorCode?: string;
  /** Chain validated against the system trust store. */
  authorized: boolean;
  authError?: string;
  protocol?: string;
  hostnameError?: string;
  subjectCN?: string;
  issuer?: string;
  validFrom?: string;
  validTo?: string;
  san?: string;
}

export type TlsProbe = (hostname: string, ip: string, timeoutMs: number) => Promise<TlsInfo>;

export const nodeTlsProbe: TlsProbe = (hostname, ip, timeoutMs) =>
  new Promise((resolve) => {
    let finished = false;
    const finish = (info: TlsInfo) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      sock.destroy();
      resolve(info);
    };
    // rejectUnauthorized:false so we can still read and report an invalid certificate;
    // `authorized` tells us whether the chain validated.
    const sock = tls.connect(
      { host: ip, port: 443, servername: hostname, rejectUnauthorized: false, timeout: timeoutMs },
      () => {
        const cert = sock.getPeerCertificate(false) as tls.PeerCertificate;
        const idErr = cert && Object.keys(cert).length ? tls.checkServerIdentity(hostname, cert) : undefined;
        const issuer = cert?.issuer
          ? [cert.issuer.O, cert.issuer.CN].filter(Boolean).join(" — ")
          : undefined;
        finish({
          connected: true,
          authorized: sock.authorized,
          authError: sock.authorizationError ? String(sock.authorizationError) : undefined,
          protocol: sock.getProtocol() ?? undefined,
          hostnameError: idErr?.message,
          subjectCN: typeof cert?.subject?.CN === "string" ? cert.subject.CN : undefined,
          issuer,
          validFrom: cert?.valid_from,
          validTo: cert?.valid_to,
          san: cert?.subjectaltname,
        });
      },
    );
    const timer = setTimeout(
      () => finish({ connected: false, authorized: false, error: `TLS handshake timed out after ${timeoutMs} ms`, errorCode: "ETIMEDOUT" }),
      timeoutMs,
    );
    sock.on("error", (e: Error & { code?: string }) =>
      finish({ connected: false, authorized: false, error: e.message, errorCode: e.code }),
    );
  });

const DAY = 86_400_000;

export function tlsFindings(info: TlsInfo | undefined, hostname: string, now = new Date()): Finding[] {
  if (!info) {
    return ["TLS-001", "TLS-002", "TLS-003", "TLS-004"].map((id) =>
      finding({
        id,
        category: "tls",
        title: "TLS not assessed",
        severity: "high",
        status: "not_assessed",
        description: "The TLS inspection did not run because the target could not be resolved safely.",
        evidence: "No TLS connection attempted.",
      }),
    );
  }
  if (!info.connected) {
    const ev = `TLS connection to ${hostname}:443 failed: ${info.error}`;
    return [
      finding({
        id: "TLS-001",
        category: "tls",
        title: "No working TLS service on port 443",
        severity: "critical",
        status: "fail",
        description: "ShipSafe could not complete a TLS handshake with the site.",
        evidence: ev,
        impact: "Visitors cannot reach the site securely; traffic may fall back to plain HTTP.",
        recommendation: "Serve the site over HTTPS with a certificate from a trusted CA (e.g. Let's Encrypt).",
        remediation: "Enable HTTPS at your host or load balancer, then confirm `curl -vI https://" + hostname + "` completes the handshake.",
      }),
      ...["TLS-002", "TLS-003", "TLS-004"].map((id) =>
        finding({
          id,
          category: "tls",
          title: "Certificate details unavailable",
          severity: "high",
          status: "not_assessed",
          description: "No certificate was received, so this property could not be checked.",
          evidence: ev,
        }),
      ),
    ];
  }

  const out: Finding[] = [];
  // TLS-001 trust chain
  out.push(
    info.authorized
      ? finding({
          id: "TLS-001",
          category: "tls",
          title: "Certificate chain is trusted",
          severity: "critical",
          status: "pass",
          description: "The certificate chains to a publicly trusted certificate authority.",
          evidence: `Issuer: ${info.issuer ?? "unknown"}; subject CN: ${info.subjectCN ?? "n/a"}`,
        })
      : finding({
          id: "TLS-001",
          category: "tls",
          title: "Certificate is not trusted",
          severity: "critical",
          status: "fail",
          description: "Browsers will show a security warning because the certificate chain did not validate.",
          evidence: `Validation error: ${info.authError ?? "unknown"}; issuer: ${info.issuer ?? "unknown"}`,
          impact: "Visitors see a full-page browser warning; attackers can impersonate the site more easily.",
          recommendation: "Install a certificate from a trusted CA and serve the full intermediate chain.",
          remediation: "Use your host's managed certificates or certbot; include the intermediate chain (fullchain.pem in Nginx).",
        }),
  );

  // TLS-002 expiry
  const validTo = info.validTo ? new Date(info.validTo) : undefined;
  if (!validTo || Number.isNaN(validTo.getTime())) {
    out.push(finding({ id: "TLS-002", category: "tls", title: "Certificate expiry unknown", severity: "high", status: "not_assessed", description: "The certificate's expiry date could not be read.", evidence: `valid_to=${info.validTo ?? "missing"}` }));
  } else {
    const days = Math.floor((validTo.getTime() - now.getTime()) / DAY);
    const ev = `Expires ${validTo.toISOString().slice(0, 10)} (${days} days from now)`;
    if (days < 0) {
      out.push(finding({ id: "TLS-002", category: "tls", title: "Certificate has expired", severity: "critical", status: "fail", description: "The certificate is past its expiry date.", evidence: ev, impact: "Browsers block the site with a security warning.", recommendation: "Renew the certificate now and enable automatic renewal.", remediation: "certbot renew (or your host's dashboard), then reload the web server." }));
    } else if (days < 14) {
      out.push(finding({ id: "TLS-002", category: "tls", title: "Certificate expires within 14 days", severity: "high", status: "fail", description: "The certificate expires very soon.", evidence: ev, impact: "If renewal fails, the site goes down behind a browser warning.", recommendation: "Renew now and verify automatic renewal works.", remediation: "Run `certbot renew --dry-run` or check your host's auto-renew status." }));
    } else if (days < 30) {
      out.push(finding({ id: "TLS-002", category: "tls", title: "Certificate expires within 30 days", severity: "medium", status: "warning", description: "The certificate is approaching expiry.", evidence: ev, impact: "Expiry outages are common when auto-renewal silently fails.", recommendation: "Confirm automatic renewal is working.", remediation: "Run `certbot renew --dry-run` or check your host's certificate panel." }));
    } else {
      out.push(finding({ id: "TLS-002", category: "tls", title: "Certificate is within its validity period", severity: "critical", status: "pass", description: "The certificate is valid and not close to expiry.", evidence: ev }));
    }
  }

  // TLS-003 hostname
  out.push(
    info.hostnameError
      ? finding({ id: "TLS-003", category: "tls", title: "Certificate does not match the hostname", severity: "critical", status: "fail", description: `The certificate is not valid for ${hostname}.`, evidence: `${info.hostnameError} (SAN: ${info.san ?? "none"})`, impact: "Browsers reject the connection with a name-mismatch warning.", recommendation: `Issue a certificate whose SAN list includes ${hostname}.`, remediation: `Add ${hostname} to the certificate (e.g. certbot -d ${hostname}).` })
      : finding({ id: "TLS-003", category: "tls", title: "Certificate matches the hostname", severity: "critical", status: "pass", description: `The certificate is valid for ${hostname}.`, evidence: `SAN: ${(info.san ?? "").slice(0, 200)}` }),
  );

  // TLS-004 protocol version (negotiated by our modern client)
  const proto = info.protocol ?? "unknown";
  const modern = proto === "TLSv1.3" || proto === "TLSv1.2";
  out.push(
    finding({
      id: "TLS-004",
      category: "tls",
      title: modern ? `Modern TLS negotiated (${proto})` : `Outdated TLS negotiated (${proto})`,
      severity: "high",
      status: modern ? "pass" : proto === "unknown" ? "not_assessed" : "fail",
      description: modern
        ? "The server negotiated a modern TLS version with our client."
        : "The server negotiated an outdated or unknown TLS version.",
      evidence: `Negotiated protocol: ${proto}. ShipSafe reports the negotiated version only; it does not enumerate every enabled version or cipher.`,
      impact: modern ? "" : "TLS 1.0/1.1 have known weaknesses and are rejected by modern browsers.",
      recommendation: modern ? "" : "Disable TLS 1.0 and 1.1; enable TLS 1.2 and 1.3.",
      remediation: modern ? "" : "Nginx: `ssl_protocols TLSv1.2 TLSv1.3;`",
      confidence: "medium",
    }),
  );

  out.push(
    finding({
      id: "TLS-005",
      category: "tls",
      title: "Certificate issuer",
      severity: "info",
      status: "pass",
      description: "Informational: who issued the certificate.",
      evidence: `Issuer: ${info.issuer ?? "unknown"}; valid from ${info.validFrom ?? "?"} to ${info.validTo ?? "?"}`,
    }),
  );
  return out;
}
