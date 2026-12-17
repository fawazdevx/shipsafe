// Scan jobs: rate limits, concurrency cap, duplicate reuse, persistence.
// Shared by the HTTP API and anything else that needs to run an assessment.

import { Database } from "bun:sqlite";
import { runAssessment, type AssessOptions } from "./scanner/orchestrator";
import { parseTarget } from "./scanner/target";
import { TargetError, type Report } from "./scanner/types";
import type { Analysis } from "./analyst/analyst";

export interface Attestation {
  digest: string;
  signer: string;
  signature: string;
  signedAt: string;
}

export type JobStatus = "queued" | "running" | "done" | "error";

export interface Job {
  id: string;
  target: string;
  key: string;
  status: JobStatus;
  createdAt: number;
  finishedAt?: number;
  error?: string;
  errorCode?: string;
}

export class ServiceError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

export interface ServiceOptions {
  dbPath?: string;
  maxConcurrent?: number;
  maxQueued?: number;
  perMinute?: number;
  perHour?: number;
  dedupeMs?: number;
  assess?: (target: string, opts: AssessOptions) => Promise<Report>;
  assessOptions?: AssessOptions;
}

export class ScanService {
  private jobs = new Map<string, Job>();
  private queue: (() => void)[] = [];
  private running = 0;
  private hits = new Map<string, number[]>();
  private db: Database;
  private opts: Required<Omit<ServiceOptions, "assessOptions" | "dbPath">> & { assessOptions: AssessOptions };

  constructor(opts: ServiceOptions = {}) {
    this.db = new Database(opts.dbPath ?? ":memory:", { create: true });
    this.db.run("PRAGMA journal_mode = WAL");
    this.db.run("CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY, hostname TEXT, created INTEGER, json TEXT)");
    this.db.run("CREATE INDEX IF NOT EXISTS reports_host ON reports (hostname, created)");
    this.db.run("CREATE TABLE IF NOT EXISTS attestations (report_id TEXT PRIMARY KEY, digest TEXT, signer TEXT, signature TEXT, created INTEGER)");
    this.db.run("CREATE TABLE IF NOT EXISTS analyses (report_id TEXT, stack TEXT, created INTEGER, json TEXT, PRIMARY KEY (report_id, stack))");
    this.opts = {
      maxConcurrent: opts.maxConcurrent ?? 3,
      maxQueued: opts.maxQueued ?? 20,
      perMinute: opts.perMinute ?? 5,
      perHour: opts.perHour ?? 30,
      dedupeMs: opts.dedupeMs ?? 60_000,
      assess: opts.assess ?? runAssessment,
      assessOptions: opts.assessOptions ?? {},
    };
  }

  /** Token-window rate limit per client key. Throws 429. */
  rateLimit(client: string, bucket = "scan", perMinute = this.opts.perMinute, perHour = this.opts.perHour) {
    const k = `${bucket}:${client}`;
    const now = Date.now();
    const list = (this.hits.get(k) ?? []).filter((t) => now - t < 3_600_000);
    const lastMinute = list.filter((t) => now - t < 60_000).length;
    if (lastMinute >= perMinute || list.length >= perHour) {
      this.hits.set(k, list);
      throw new ServiceError(429, "rate_limited", `Too many requests. Limit: ${perMinute}/minute and ${perHour}/hour. Try again shortly.`);
    }
    list.push(now);
    this.hits.set(k, list);
  }

  /**
   * Start (or reuse) a scan. `authorized` must be the user's explicit confirmation, except for visitor
   * scans (trust checks), which make only the passive requests any browser visiting the page makes.
   * `fresh` skips the 60-second reuse window (rescan after a fix); rate limits still apply.
   */
  start(rawTarget: string, authorized: boolean, client: string, opts: { visitor?: boolean; fresh?: boolean } = {}): { job: Job; deduped: boolean } {
    if (authorized !== true && !opts.visitor) {
      throw new ServiceError(400, "authorization_required", "Confirm that you own this website or are authorized to assess it.");
    }
    let url: URL;
    try {
      url = parseTarget(rawTarget);
    } catch (e) {
      if (e instanceof TargetError) throw new ServiceError(400, e.code, e.message);
      throw e;
    }
    const key = `${url.hostname}${url.pathname}${url.search}`;
    const now = Date.now();
    for (const j of this.jobs.values()) {
      if (j.key !== key) continue;
      if (j.status === "queued" || j.status === "running") return { job: j, deduped: true };
      if (!opts.fresh && j.status === "done" && j.finishedAt && now - j.finishedAt < this.opts.dedupeMs) return { job: j, deduped: true };
    }
    this.rateLimit(client, opts.visitor ? "trust" : "scan");
    if (this.queue.length >= this.opts.maxQueued) {
      throw new ServiceError(503, "busy", "ShipSafe is busy right now. Please try again in a minute.");
    }
    const job: Job = { id: crypto.randomUUID(), target: url.href, key, status: "queued", createdAt: now };
    this.jobs.set(job.id, job);
    this.prune();
    this.enqueue(job);
    return { job, deduped: false };
  }

  private enqueue(job: Job) {
    const run = async () => {
      this.running++;
      job.status = "running";
      try {
        const report = await this.opts.assess(job.target, { ...this.opts.assessOptions, id: job.id });
        this.saveReport(report);
        job.status = "done";
      } catch (e) {
        job.status = "error";
        job.error = (e as Error).message;
        job.errorCode = e instanceof TargetError ? e.code : "scan_failed";
      } finally {
        job.finishedAt = Date.now();
        this.running--;
        this.queue.shift()?.();
      }
    };
    if (this.running < this.opts.maxConcurrent) void run();
    else this.queue.push(() => void run());
  }

  job(id: string): Job | undefined {
    return this.jobs.get(id);
  }

  /** Wait for a job to finish, up to timeoutMs. */
  async wait(id: string, timeoutMs = 90_000): Promise<Job> {
    const start = Date.now();
    for (;;) {
      const j = this.jobs.get(id);
      if (!j) throw new ServiceError(404, "not_found", "Unknown scan id.");
      if (j.status === "done" || j.status === "error") return j;
      if (Date.now() - start > timeoutMs) throw new ServiceError(504, "timeout", "The assessment is taking longer than expected.");
      await Bun.sleep(250);
    }
  }

  saveReport(r: Report) {
    this.db.run("INSERT OR REPLACE INTO reports (id, hostname, created, json) VALUES (?, ?, ?, ?)", [r.id, r.hostname, Date.now(), JSON.stringify(r)]);
  }

  report(id: string): Report | undefined {
    const row = this.db.query<{ json: string }, [string]>("SELECT json FROM reports WHERE id = ?").get(id);
    return row ? (JSON.parse(row.json) as Report) : undefined;
  }

  /** Newest stored report for exactly this target URL, if younger than maxAgeMs. */
  latestFor(target: string, maxAgeMs: number): Report | undefined {
    const host = new URL(target).hostname;
    const rows = this.db
      .query<{ json: string }, [string, number]>("SELECT json FROM reports WHERE hostname = ? AND created > ? ORDER BY created DESC LIMIT 20")
      .all(host, Date.now() - maxAgeMs);
    return rows.map((r) => JSON.parse(r.json) as Report).find((r) => r.target === target);
  }

  /** Newest report for a host that carries a stored attestation. */
  latestAttested(hostname: string): { report: Report; attestation: Attestation } | undefined {
    const row = this.db
      .query<{ json: string; digest: string; signer: string; signature: string; acreated: number }, [string]>(
        "SELECT r.json, a.digest, a.signer, a.signature, a.created AS acreated FROM reports r JOIN attestations a ON a.report_id = r.id WHERE r.hostname = ? ORDER BY r.created DESC LIMIT 1",
      )
      .get(hostname.toLowerCase());
    if (!row) return undefined;
    return { report: JSON.parse(row.json) as Report, attestation: { digest: row.digest, signer: row.signer, signature: row.signature, signedAt: new Date(row.acreated).toISOString() } };
  }

  saveAttestation(reportId: string, a: Omit<Attestation, "signedAt">) {
    this.db.run("INSERT OR REPLACE INTO attestations (report_id, digest, signer, signature, created) VALUES (?, ?, ?, ?, ?)", [reportId, a.digest, a.signer, a.signature, Date.now()]);
  }

  attestation(reportId: string): Attestation | undefined {
    const row = this.db
      .query<{ digest: string; signer: string; signature: string; created: number }, [string]>("SELECT digest, signer, signature, created FROM attestations WHERE report_id = ?")
      .get(reportId);
    return row ? { digest: row.digest, signer: row.signer, signature: row.signature, signedAt: new Date(row.created).toISOString() } : undefined;
  }

  cachedAnalysis(reportId: string, stack: string): Analysis | undefined {
    const row = this.db.query<{ json: string }, [string, string]>("SELECT json FROM analyses WHERE report_id = ? AND stack = ?").get(reportId, stack);
    return row ? (JSON.parse(row.json) as Analysis) : undefined;
  }

  saveAnalysis(reportId: string, stack: string, a: Analysis) {
    // Only cache real model output; a fallback should be retried next time.
    if (a.source !== "nebius") return;
    this.db.run("INSERT OR REPLACE INTO analyses (report_id, stack, created, json) VALUES (?, ?, ?, ?)", [reportId, stack, Date.now(), JSON.stringify(a)]);
  }

  stats() {
    return { running: this.running, queued: this.queue.length };
  }

  private prune() {
    if (this.jobs.size < 2000) return;
    const cutoff = Date.now() - 3_600_000;
    for (const [id, j] of this.jobs) if (j.finishedAt && j.finishedAt < cutoff) this.jobs.delete(id);
  }
}
