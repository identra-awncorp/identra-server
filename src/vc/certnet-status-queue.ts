// The status lists of the hosted DID issuers on CertNet (x/credstatus, ADR-0020 addendum 2026-12-12,
// tmp/certnet-full/DESIGN.md A6–A8), only when CERTNET_STATUS_LISTS is on. A durable queue in Postgres
// (CertNetStatusJob) worked through by ONE in-process worker (ADR-0016: one process), one job at a
// time in id order. A set_status job means "make entry (issuer, list, idx) on CertNet say what the
// ledger row (VcIssuedCredential / ProductEvent) says NOW": its target is read at each attempt, never
// taken from the job, so a job retried after a newer one can never write a stale status; once an entry
// is in sync, every older pending or failed job of it is closed as superseded. Every attempt reads the
// list on CertNet first and stops when it already says that (safe to repeat after a broadcast whose
// answer was lost); otherwise Prepare → sign
// (certnet-signer.ts, the organisation's account key) → POST /v1/tx/broadcast → read back. No answer,
// 5xx, 429 or a timeout: tried again later (backoff up to 60 s). A transaction the signer refuses, a
// list owned by another account, or another 4xx at Prepare: `failed`, never retried, health `down`.
//
// The account keys are read here, at start-up, and kept in memory only (never logged, returned or
// serialised); this is the only API-process module that loads the signer, and only when on.
import { statSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { Inject, Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { CertNetStatusJob, Prisma, VcCredentialStatus } from '@prisma/client';
import { parseCertNetStatusList, CERTNET_STATUS_LIST_MAX_BYTES, type CertNetStatusList, type HttpFetch } from '@identra/sdk-core';

import { PrismaService } from '../infrastructure/prisma/prisma.service';
import type { CertNetAccount } from '../scripts/certnet-signer';
import { createGatewayFetch } from './gateway-fetch';
import { CERTNET_ACCOUNTS, PKI, Pki } from './vc.providers';

export type { CertNetAccount };

type Signer = typeof import('../scripts/certnet-signer');
/** The signer and its libraries, loaded on first use only (CERTNET_STATUS_LISTS on). */
const loadSigner = (): Signer => require('../scripts/certnet-signer') as Signer;

export const ACCOUNT_FILE = 'certnet-account.key';
/** Entries of a list on CertNet: the contract's default `maxIndex`, sent explicitly (DESIGN A2). */
export const CERTNET_LIST_ENTRIES = 1000;
/** A pending job older than this makes health `down`. */
export const PENDING_ALERT_MS = 10 * 60_000;
const MAX_BACKOFF_S = 60;
const REQUEST_TIMEOUT_MS = 10_000;
const WRITE_MAX_BYTES = 65_536;
const READBACK_TRIES = 5;
const READBACK_DELAY_MS = 1000;
const ERROR_MAX = 300;

export const statusListIdOf = (issuer: string, n: number) => `identra-${issuer}-${n}`;

/** The list number of `identra-<issuer>-<n>`, or null when the id is not one of this issuer's. */
export function listNumberOf(issuer: string, id: unknown): number | null {
  const prefix = `identra-${issuer}-`;

  if (typeof id !== 'string' || !id.startsWith(prefix)) return null;

  const n = id.slice(prefix.length);

  return /^[1-9][0-9]{0,8}$/.test(n) ? Number(n) : null;
}

/**
 * The account of every organisation in `orgs` from orgs/<org>/certnet-account.key: a regular file that
 * group and others cannot read. Reasons name the file and the problem only, never its content.
 */
export async function loadCertNetAccounts(dir: string, orgs: readonly string[]) {
  const { readAccount } = loadSigner();
  const accounts = new Map<string, CertNetAccount>();
  const problems = new Map<string, string>();

  for (const org of orgs) {
    const file = `orgs/${org}/${ACCOUNT_FILE}`;
    const st = statSync(join(dir, file), { throwIfNoEntry: false });

    if (!st) problems.set(org, `${file} is missing (npm run certnet:register)`);
    else if (!st.isFile() || (st.mode & 0o077) !== 0) problems.set(org, `${file} must be a regular file that group and others cannot read (mode 600)`);
    else {
      try {
        accounts.set(org, readAccount(readFileSync(join(dir, file), 'utf8')));
      } catch {
        problems.set(org, `${file} holds neither a BIP-39 mnemonic nor a 64-hex-digit secp256k1 key`);
      }
    }
  }

  return { accounts, problems };
}

type Db = PrismaService | Prisma.TransactionClient;

/** Ensures the create_list job of (issuer, n) exists (idempotent: one per list). */
export async function ensureCreateListJob(db: Db, issuer: string, n: number): Promise<void> {
  await db.$executeRaw`
    INSERT INTO "CertNetStatusJob" ("kind", "issuerName", "listNumber", "statusListId")
    VALUES ('create_list', ${issuer}, ${n}, ${statusListIdOf(issuer, n)})
    ON CONFLICT ("issuerName", "listNumber") WHERE "kind" = 'create_list' DO NOTHING`;
}

/**
 * Waits until the list (issuer, n) is confirmed on CertNet (its create_list job); throws when that job
 * failed or `timeoutMs` passed. The queue confirms it; this only watches the table.
 */
export async function waitForListConfirmed(db: Db, issuer: string, n: number, timeoutMs: number): Promise<void> {
  for (const until = Date.now() + timeoutMs; ; ) {
    const job = await db.certNetStatusJob.findFirst({ where: { kind: 'create_list', issuerName: issuer, listNumber: n }, select: { state: true, lastError: true } });

    if (job?.state === 'confirmed') return;
    if (job?.state === 'failed') throw new Error(`${statusListIdOf(issuer, n)} could not be created on CertNet: ${job.lastError ?? 'failed'}`);
    if (Date.now() >= until) throw new Error(`${statusListIdOf(issuer, n)} is not on CertNet yet (${job?.lastError ?? 'pending'})`);
    await sleep(Math.min(250, Math.max(1, until - Date.now())));
  }
}

/** Records that entry (issuer, n, idx) must be synced on CertNet (the job's `status` is informative only); `db` is the status change's transaction. */
export async function enqueueSetStatus(db: Db, issuer: string, n: number, idx: number, status: VcCredentialStatus): Promise<void> {
  await db.certNetStatusJob.create({ data: { kind: 'set_status', issuerName: issuer, listNumber: n, statusListId: statusListIdOf(issuer, n), idx, status } });
}

export type CertNetState = 'pending' | 'confirmed' | 'failed';

/** The state of the latest set_status job of each entry (key `<listNumber>/<idx>`) of `issuer`. */
export async function latestCertNetStates(db: Db, issuer: string, entries: ReadonlyArray<{ listNumber: number; idx: number }>): Promise<Map<string, CertNetState>> {
  if (entries.length === 0) return new Map();

  const rows = await db.certNetStatusJob.findMany({
    where: { kind: 'set_status', issuerName: issuer, OR: entries.map((e) => ({ listNumber: e.listNumber, idx: e.idx })) },
    orderBy: { id: 'asc' },
    select: { listNumber: true, idx: true, state: true }
  });

  // Ascending: the last one written per entry wins.
  return new Map(rows.map((r) => [`${r.listNumber}/${r.idx}`, r.state]));
}

/** A failure worth trying again later (no answer, 5xx, 429, timeout, a chain that did not apply it yet). */
class Transient extends Error {}
/** A failure no retry fixes: the job becomes `failed`. */
class Permanent extends Error {}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const codeOf = (text: string) => {
  try {
    const code = (JSON.parse(text) as { code?: unknown }).code;

    return typeof code === 'string' && /^[A-Z_]{1,40}$/.test(code) ? ` ${code}` : '';
  } catch {
    return '';
  }
};

export const CERTNET_STATUS_QUEUE = Symbol('CERTNET_STATUS_QUEUE');

@Injectable()
export class CertNetStatusQueue implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('CertNetStatus');
  private readonly on: boolean;
  private readonly pollMs: number;
  private readonly chainId: string;
  private readonly fetch: HttpFetch | null;
  private readonly base: string;
  private timer: NodeJS.Timeout | undefined;
  private running: Promise<void> | undefined;
  private stopped = false;
  private signer: Signer | undefined;

  constructor(
    private readonly prisma: PrismaService,
    @Inject(PKI) private readonly pki: Pki,
    @Inject(CERTNET_ACCOUNTS) private readonly accounts: ReadonlyMap<string, CertNetAccount>,
    config: ConfigService
  ) {
    this.on = pki.certnetStatusLists;
    this.pollMs = config.get<number>('CERTNET_STATUS_POLL_MS') ?? 2000;
    this.chainId = config.get<string>('CERTNET_CHAIN_ID') ?? '';
    this.base = pki.dpki?.gatewayUrl ?? '';
    // The only write-enabled gateway fetch of the API process.
    this.fetch = this.on && pki.dpki ? createGatewayFetch({ gatewayUrl: pki.dpki.gatewayUrl, ...(pki.dpki.localUrl ? { localUrl: pki.dpki.localUrl } : {}), write: true }) : null;
  }

  get enabled() {
    return this.on;
  }

  async onModuleInit() {
    if (!this.on) return;

    this.signer = loadSigner();

    // The current list of every DID issuer exists on CertNet before its first credential needs it.
    for (const issuer of this.pki.issuers.filter((i) => i.identification === 'did' && this.accounts.has(i.name))) {
      const last = await this.prisma.vcStatusList.aggregate({ where: { issuerName: issuer.name }, _max: { listNumber: true } });

      await ensureCreateListJob(this.prisma, issuer.name, last._max.listNumber ?? 1);
    }

    this.schedule(0);
  }

  async onModuleDestroy() {
    this.stopped = true;
    clearTimeout(this.timer);
    await this.running;
  }

  private schedule(ms: number) {
    if (this.stopped) return;

    this.timer = setTimeout(() => {
      this.running = this.drain()
        .catch((error: unknown) => this.logger.warn(`Status queue pass stopped: ${error instanceof Error ? error.message.slice(0, ERROR_MAX) : 'error'}`))
        .finally(() => {
          this.running = undefined;
          this.schedule(this.pollMs);
        });
    }, ms);
    this.timer.unref();
  }

  /**
   * One pass: due pending jobs, list creations first, then the longest-waiting (a job retried with backoff moves
   * back, so no set of jobs that keep failing holds the head; order within an entry does not matter, its target
   * is the ledger's), one at a time. A set_status job runs only once its
   * list is confirmed on CertNet; until then the query leaves it out, so no number of such jobs can
   * hold the head of the queue against other jobs.
   */
  async drain(): Promise<void> {
    const due = await this.prisma.$queryRaw<CertNetStatusJob[]>`
      SELECT * FROM "CertNetStatusJob" j
      WHERE j."state" = 'pending' AND j."nextAttemptAt" <= now()
        AND (j."kind" = 'create_list' OR EXISTS (
          SELECT 1 FROM "CertNetStatusJob" c
          WHERE c."kind" = 'create_list' AND c."state" = 'confirmed' AND c."issuerName" = j."issuerName" AND c."listNumber" = j."listNumber"))
      ORDER BY (j."kind" = 'create_list') DESC, j."nextAttemptAt", j."id" LIMIT 100`;

    for (const job of due) {
      if (this.stopped) return;

      await this.attempt(job);
    }
  }

  /** Jobs not confirmed (pending or failed): with the queue off, any of them is a write CertNet will not get. */
  async unfinished(): Promise<number> {
    return this.prisma.certNetStatusJob.count({ where: { state: { in: ['pending', 'failed'] } } });
  }

  /**
   * `down` when a job failed that is still the latest of its entry (set_status) or list (create_list),
   * or one is pending for more than PENDING_ALERT_MS. A failed job a later one replaced does not count.
   */
  async check(): Promise<'up' | 'down'> {
    const [{ failed }] = await this.prisma.$queryRaw<Array<{ failed: bigint }>>`
      SELECT count(*) AS failed FROM "CertNetStatusJob" f
      WHERE f."state" = 'failed' AND NOT EXISTS (
        SELECT 1 FROM "CertNetStatusJob" l
        WHERE l."kind" = f."kind" AND l."issuerName" = f."issuerName" AND l."listNumber" = f."listNumber"
          AND l."idx" IS NOT DISTINCT FROM f."idx" AND l."id" > f."id")`;
    const old = await this.prisma.certNetStatusJob.count({ where: { state: 'pending', createdAt: { lt: new Date(Date.now() - PENDING_ALERT_MS) } } });

    return failed === 0n && old === 0 ? 'up' : 'down';
  }


  private async attempt(job: CertNetStatusJob): Promise<void> {
    try {
      await this.run(job);
      await this.prisma.certNetStatusJob.update({ where: { id: job.id }, data: { state: 'confirmed', confirmedAt: new Date(), lastError: null } });

      // The entry is in sync with the ledger: older FAILED jobs of it are closed (they never run again).
      // Older pending ones are left to run: one may have broadcast a transaction that lands after this
      // read, and its own next attempt compares CertNet with the ledger again and repairs it.
      if (job.kind === 'set_status') {
        await this.prisma.certNetStatusJob.updateMany({
          where: { kind: 'set_status', issuerName: job.issuerName, listNumber: job.listNumber, idx: job.idx, id: { lt: job.id }, state: 'failed' },
          data: { state: 'confirmed', confirmedAt: new Date(), lastError: `superseded by job ${job.id}` }
        });
      }
    } catch (error) {
      const reason = (error instanceof Error ? error.message : 'unknown error').slice(0, ERROR_MAX);
      const permanent = error instanceof Permanent || (this.signer !== undefined && error instanceof this.signer.UnsignedTxRefused);
      const attempts = job.attempts + 1;

      if (permanent) {
        this.logger.error(`${job.kind} ${job.statusListId}${job.idx === null ? '' : ` #${job.idx}`} failed, not retried: ${reason}`);
        await this.prisma.certNetStatusJob.update({ where: { id: job.id }, data: { state: 'failed', attempts, lastError: reason } });

        return;
      }

      this.logger.warn(`${job.kind} ${job.statusListId}${job.idx === null ? '' : ` #${job.idx}`} not done yet (attempt ${attempts}): ${reason}`);
      await this.prisma.certNetStatusJob.update({
        where: { id: job.id },
        data: { attempts, lastError: reason, nextAttemptAt: new Date(Date.now() + Math.min(MAX_BACKOFF_S, 2 ** attempts) * 1000) }
      });
    }
  }

  /** Done (the list says what the job wants), or throws Transient / Permanent / UnsignedTxRefused. */
  private async run(job: CertNetStatusJob): Promise<void> {
    const account = this.accounts.get(job.issuerName);

    if (!account) throw new Permanent(`no CertNet account key is loaded for ${job.issuerName}`);

    const wanted = job.kind === 'set_status' ? await this.ledgerStatus(job) : null;

    if (this.done(job, account, wanted, await this.read(job.statusListId))) return;

    const id = encodeURIComponent(job.statusListId);
    const [method, path, body, message, fields] =
      job.kind === 'create_list'
        ? (['POST', '/v1/credential-statuses', { statusListId: job.statusListId, maxIndex: CERTNET_LIST_ENTRIES }, 'MsgCreateStatusList', { status_list_id: job.statusListId, max_index: String(CERTNET_LIST_ENTRIES) }] as const)
        : ([
            'PUT',
            `/v1/credential-statuses/${id}/entries`,
            { index: job.idx, status: wanted },
            'MsgUpdateStatusEntry',
            { status_list_id: job.statusListId, index: String(job.idx), status: wanted! }
          ] as const);
    const prepared = await this.request(method, path, { signerAddress: account.address, ...body });

    if (prepared.status === 409) {
      // Already there (a create), or the chain's rule refused it: the list on CertNet decides.
      if (this.done(job, account, wanted, await this.read(job.statusListId))) return;
      throw new Transient(`Prepare answered 409${codeOf(prepared.text)}`);
    }

    if (prepared.status === 429 || prepared.status >= 500) throw new Transient(`Prepare answered ${prepared.status}${codeOf(prepared.text)}`);
    if (prepared.status !== 200) throw new Permanent(`Prepare answered ${prepared.status}${codeOf(prepared.text)}`);

    let unsigned: unknown;

    try {
      unsigned = JSON.parse(prepared.text);
    } catch {
      throw new Transient('Prepare answered something else than JSON');
    }

    // Exactly what the fake gateway's Any form must hold (the signer refuses any other Any bytes for these messages).
    const exactJson: Record<string, string | number> =
      job.kind === 'create_list'
        ? { signer: account.address, statusListId: job.statusListId, maxIndex: CERTNET_LIST_ENTRIES }
        : { signer: account.address, statusListId: job.statusListId, index: job.idx!, status: wanted! };
    const txBytes = account.signTx(unsigned, { chainId: this.chainId, message, contains: [account.address, job.statusListId], fields, exactJson });
    const sent = await this.request('POST', '/v1/tx/broadcast', { txBytes, mode: 'sync' });

    if (sent.status === 409 || sent.status === 429 || sent.status >= 500) throw new Transient(`the broadcast answered ${sent.status}${codeOf(sent.text)}`);
    if (sent.status !== 200) throw new Permanent(`the broadcast answered ${sent.status}${codeOf(sent.text)}`);

    const code = (() => {
      try {
        return (JSON.parse(sent.text) as { code?: unknown }).code;
      } catch {
        return undefined;
      }
    })();

    if (code !== 0) throw new Transient(`the chain did not apply the transaction (code ${Number.isSafeInteger(code) ? String(code) : 'missing'})`);

    for (let tries = 1; ; tries += 1) {
      if (this.done(job, account, wanted, await this.read(job.statusListId))) return;
      if (tries === READBACK_TRIES) throw new Transient('broadcast, but not readable back yet');
      await sleep(READBACK_DELAY_MS);
    }
  }

  /** What the ledger says the entry of a set_status job is now (the row on CertNet that holds it); Permanent when no row does. */
  private async ledgerStatus(job: CertNetStatusJob): Promise<VcCredentialStatus> {
    if (job.idx === null) throw new Permanent('the job has no index');

    const where = { issuerName: job.issuerName, statusListNumber: job.listNumber, statusIndex: job.idx, statusSource: 'certnet' as const };
    const row = (await this.prisma.vcIssuedCredential.findFirst({ where, select: { status: true } })) ?? (await this.prisma.productEvent.findFirst({ where, select: { status: true } }));

    if (!row) throw new Permanent(`no credential or event of ${job.issuerName} holds entry ${job.idx} of ${job.statusListId}`);

    return row.status;
  }

  /** Whether `list` (null: none on CertNet) already says `wanted` (create_list: exists); Permanent when it never will. */
  private done(job: CertNetStatusJob, account: CertNetAccount, wanted: VcCredentialStatus | null, list: CertNetStatusList | null): boolean {
    if (list === null) return false;
    if (list.owner !== account.address) throw new Permanent(`${job.statusListId} on CertNet is owned by another account than ${account.address}`);
    if (job.kind === 'create_list') return true;

    const current = list.entries.get(job.idx!) ?? 'valid';

    if (current === wanted) return true;
    if (current === 'revoked') throw new Permanent(`entry ${job.idx} is revoked on CertNet (final); ${wanted} cannot be written`);

    return false;
  }

  /** The whole list (never `?index=`), null when CertNet has none; Transient when it cannot be read now. */
  private async read(statusListId: string): Promise<CertNetStatusList | null> {
    const res = await this.call(`${this.base}/v1/credential-statuses/${encodeURIComponent(statusListId)}`, {
      method: 'GET',
      headers: { accept: 'application/json' },
      maxBytes: CERTNET_STATUS_LIST_MAX_BYTES
    });

    if (res.status === 404) return null;
    if (res.status !== 200) throw new Transient(`reading ${statusListId} answered ${res.status}${codeOf(res.text)}`);

    let list: CertNetStatusList | null = null;

    try {
      list = parseCertNetStatusList(statusListId, JSON.parse(res.text));
    } catch {
      list = null;
    }

    if (!list) throw new Transient(`reading ${statusListId} answered something else than the contract's status list`);

    return list;
  }

  private request(method: string, path: string, body: unknown) {
    return this.call(`${this.base}${path}`, {
      method,
      headers: { accept: 'application/json', 'content-type': 'application/json' },
      body: JSON.stringify(body),
      maxBytes: WRITE_MAX_BYTES
    });
  }

  private async call(url: string, init: { method: string; headers: Record<string, string>; body?: string; maxBytes: number }) {
    try {
      const res = await this.fetch!(url, { ...init, timeoutMs: REQUEST_TIMEOUT_MS });

      return { status: res.status, text: await res.text() };
    } catch {
      throw new Transient(`${init.method} ${url.slice(this.base.length).split('?')[0]}: CertNet did not answer`);
    }
  }
}
