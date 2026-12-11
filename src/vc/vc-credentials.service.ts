import { randomBytes } from 'node:crypto';

import { Inject, Injectable, Optional } from '@nestjs/common';
import { Prisma, VcCredentialStatus } from '@prisma/client';

import { apiError, oauthError, unavailable } from '../common/http-errors';
import { PrismaService } from '../infrastructure/prisma/prisma.service';
import { StatusRevokedError, type StatusListService } from '@identra/sdk-server';
import type { StatusReference } from '@identra/sdk-core';
import { CERTNET_LIST_ENTRIES, ensureCreateListJob, enqueueSetStatus, latestCertNetStates, listNumberOf, statusListIdOf, waitForListConfirmed, type CertNetState } from './certnet-status-queue';
import { createPrismaStatusListStorage } from './status-storage';
import { PKI, Pki, STATUS_LIST_SERVICE } from './vc.providers';

const STATUS_CHANGE_ATTEMPTS = 3;
const LOCK_TIMEOUT_MS = 2000;
const TX_MAX_WAIT_MS = 2000;
const TX_TIMEOUT_MS = 8000;
/** How long a new credential waits for its CertNet status list to be confirmed (a rollover). */
const LIST_WAIT_MS = 5000;
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Test seam: runs inside the status-change transaction, after the locks are taken. */
export const STATUS_CHANGE_HOOKS = Symbol('STATUS_CHANGE_HOOKS');
export interface StatusChangeHooks {
  insideStatusChange?(status: VcCredentialStatus): Promise<void>;
}

/** Lock timeout (55P03), pool or transaction-start timeouts: worth a retry, then 503. */
function isContention(error: unknown): boolean {
  if (!(error instanceof Prisma.PrismaClientKnownRequestError)) return false;
  if (['P2024', 'P2028', 'P2034'].includes(error.code)) return true;

  return error.code === 'P2010' && (error.meta as { code?: unknown } | undefined)?.code === '55P03';
}

interface StatusRecord {
  id: string;
  status: VcCredentialStatus;
  statusListNumber: number;
  statusIndex: number;
  statusChangedAt: Date;
  statusSource: 'identra' | 'certnet';
}

/** `certnet`: for a credential whose status lives on CertNet, where its latest write there stands. */
const view = (row: StatusRecord, certnet?: CertNetState) => ({
  id: row.id,
  status: row.status,
  updatedAt: row.statusChangedAt.toISOString(),
  ...(certnet ? { certnet } : {})
});

/** What the issuer remembers about the credentials it issued (no claims, ADR-0014 §4). */
@Injectable()
export class VcCredentialsService {
  constructor(
    private readonly prisma: PrismaService,
    @Inject(STATUS_LIST_SERVICE) private readonly statusLists: StatusListService,
    @Inject(PKI) private readonly pki: Pki,
    @Optional() @Inject(STATUS_CHANGE_HOOKS) private readonly hooks?: StatusChangeHooks
  ) {}

  /**
   * Reserves a status-list entry and records the credential; the issuance of the next phase puts
   * `status` into the credential it signs. An entry reserved for a row that then fails to insert
   * stays reserved and unused (value 0), which is harmless.
   */
  /** Whether new credentials of `issuerName` get their status on CertNet (a DID issuer, CERTNET_STATUS_LISTS on). */
  onCertNet(issuerName: string): boolean {
    return this.pki.certnetStatusLists && this.pki.issuers.some((i) => i.name === issuerName && i.identification === 'did');
  }

  /**
   * A fresh status entry for a new credential of `issuerName`. On CertNet: an index below
   * CERTNET_LIST_ENTRIES of this server's list n (its ledger), named `identra-<issuer>-<n>`, handed out
   * only once that list is confirmed on CertNet (its creation is queued, idempotently; at a rollover
   * this waits up to `waitMs` for the queue, else 503 and the reserved index stays unused). So no
   * credential ever points at a list that is not, or might never be, this issuer's on CertNet.
   * Otherwise this server's list, as before.
   */
  async allocateStatus(issuerName: string, waitMs = LIST_WAIT_MS): Promise<StatusReference & { n: number }> {
    if (!this.onCertNet(issuerName)) {
      const { uri, n, idx } = await this.statusLists.allocate(issuerName);

      return { uri, n, idx };
    }

    const { n, idx } = await this.statusLists.allocate(issuerName, { entries: CERTNET_LIST_ENTRIES });

    await ensureCreateListJob(this.prisma, issuerName, n);
    // The next list is created ahead, so a rollover finds it confirmed instead of waiting (and burning the token).
    await ensureCreateListJob(this.prisma, issuerName, n + 1);

    try {
      await waitForListConfirmed(this.prisma, issuerName, n, waitMs);
    } catch {
      // An OAuth-shaped 503 on the protocol route (ProtocolErrorFilter), UNAVAILABLE elsewhere.
      throw oauthError(503, 'temporarily_unavailable', `issuance is temporarily unavailable: the status list ${statusListIdOf(issuerName, n)} is not on CertNet yet`);
    }

    return { statusListId: statusListIdOf(issuerName, n), n, idx };
  }

  /** The states of the latest CertNet writes of these rows of `issuerName` (rows on CertNet only), by row id. */
  async certnetStates(issuerName: string, rows: ReadonlyArray<{ id: string; statusSource: string; statusListNumber: number; statusIndex: number }>) {
    const onCertNet = rows.filter((r) => r.statusSource === 'certnet');
    const states = await latestCertNetStates(this.prisma, issuerName, onCertNet.map((r) => ({ listNumber: r.statusListNumber, idx: r.statusIndex })));

    return new Map(onCertNet.map((r) => [r.id, states.get(`${r.statusListNumber}/${r.statusIndex}`) ?? null]));
  }

  async register(input: { issuerName: string; vct: string; subjectRef: string; cnfThumbprint: string }) {
    const { uri, n, idx } = await this.statusLists.allocate(input.issuerName);
    const row = await this.prisma.vcIssuedCredential.create({
      data: { id: randomBytes(16).toString('base64url'), ...input, statusListNumber: n, statusIndex: idx }
    });

    return { id: row.id, status: { uri, idx } };
  }

  /**
   * Records a credential the OpenID4VCI issuer has just built (its onIssued callback), with the
   * status entry the issuer allocated. Idempotent on `offerId`: a repeated call returns the row
   * of the first one instead of creating a second.
   */
  async recordIssued(input: {
    issuerName: string;
    vct: string;
    offerId: string;
    subjectRef: string;
    /** Exactly one: this server's list URL, or the id of the list on CertNet (`identra-<issuer>-<n>`). */
    statusUri?: string;
    statusListId?: string;
    statusIdx: number;
    cnfThumbprint: string;
    issuedAt: Date;
    /** Hash of the portal session that created the offer (portal-sessions.ts), never the token. */
    portalSessionHash?: string | null;
  }): Promise<{ credentialId: string }> {
    const prefix = this.statusLists.uri(input.issuerName, 1).replace(/1$/, '');
    const certnet = input.statusListId !== undefined;
    const listNumber = certnet ? listNumberOf(input.issuerName, input.statusListId) : input.statusUri?.startsWith(prefix) ? Number(input.statusUri.slice(prefix.length)) : null;

    if ((input.statusUri === undefined) === (input.statusListId === undefined)) throw new Error('exactly one of statusUri and statusListId is required');
    if (listNumber === null || !Number.isSafeInteger(listNumber)) throw new Error('the status entry belongs to another issuer');

    const data = {
      id: randomBytes(16).toString('base64url'),
      issuerName: input.issuerName,
      vct: input.vct,
      offerId: input.offerId,
      subjectRef: input.subjectRef,
      statusListNumber: listNumber,
      statusIndex: input.statusIdx,
      statusSource: certnet ? ('certnet' as const) : ('identra' as const),
      cnfThumbprint: input.cnfThumbprint,
      portalSessionHash: input.portalSessionHash ?? null,
      issuedAt: input.issuedAt,
      statusChangedAt: input.issuedAt
    };

    try {
      return { credentialId: (await this.prisma.vcIssuedCredential.create({ data })).id };
    } catch (error) {
      if (!(error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002')) throw error;

      const existing = await this.prisma.vcIssuedCredential.findUniqueOrThrow({ where: { offerId: input.offerId } });

      return { credentialId: existing.id };
    }
  }

  /**
   * Changes a credential's status: the row and the list entry together, in ONE transaction.
   * The credential row is locked first (SELECT … FOR UPDATE), then the list row, so changes of
   * one credential are serialised and writers of one list queue instead of racing. Inside the
   * locks the decision uses the row AND the list: the list entry is always set (a request for
   * the status the row already has still repairs a list that disagrees), revoked stays final on
   * either side. Lock or pool timeouts are retried briefly, then answered 503 (Retry-After: 1).
   */
  async changeStatus(issuerName: string, id: string, status: VcCredentialStatus) {
    // M3: a change this server cannot publish (no usable status key) is refused, never a 200.
    if (this.issuerKind(issuerName) !== null && !(await this.canSignStatus(issuerName))) {
      throw unavailable('The status lists of this issuer cannot be signed at the moment.');
    }

    for (let attempt = 1; ; attempt += 1) {
      try {
        return await this.changeStatusOnce(issuerName, id, status);
      } catch (error) {
        if (!isContention(error)) throw error;
        if (attempt >= STATUS_CHANGE_ATTEMPTS) throw unavailable('The credential is being changed by another request; try again.');

        await sleep(25 * attempt + Math.floor(Math.random() * 50));
      }
    }
  }

  /** The kind of an issuer hosted in this configuration (a DID issuer only with DPKI), else null. */
  private issuerKind(issuerName: string) {
    return this.pki.issuers.find((issuer) => issuer.name === issuerName)?.kind ?? null;
  }

  private async canSignStatus(issuerName: string): Promise<boolean> {
    if (this.pki.unavailable.has(issuerName)) return false;

    // A DID issuer signs its lists with its DID key (ADR-0020 §6).
    const did = this.pki.issuers.some((issuer) => issuer.name === issuerName && issuer.identification === 'did');
    const signer = did ? this.pki.keyStore.didSigner!(issuerName) : this.pki.keyStore.signer(issuerName, 'status');

    return signer.then(
      (s) => s !== null,
      () => false
    );
  }

  private async changeStatusOnce(issuerName: string, id: string, status: VcCredentialStatus) {
    // Diplomas are recorded in VcIssuedCredential, product events in ProductEvent: one code path.
    const kind = this.issuerKind(issuerName);

    if (kind === null) throw apiError(404, 'NOT_FOUND', 'No such credential for this issuer.');

    const table = kind === 'product' ? '"ProductEvent"' : '"VcIssuedCredential"';
    let revokedInList = false;

    const updated = await this.prisma.$transaction(
      async (tx) => {
        await tx.$executeRawUnsafe(`SET LOCAL lock_timeout = '${LOCK_TIMEOUT_MS}ms'`);

        const [row] = await tx.$queryRawUnsafe<StatusRecord[]>(
          `SELECT "id", "status"::text AS "status", "statusListNumber", "statusIndex", "statusChangedAt", "statusSource"::text AS "statusSource"
           FROM ${table} WHERE "id" = $1 AND "issuerName" = $2 FOR UPDATE`,
          id,
          issuerName
        );

        if (!row) throw apiError(404, 'NOT_FOUND', 'No such credential for this issuer.');
        // Its status lives on CertNet, and nothing writes there with CERTNET_STATUS_LISTS off: refuse,
        // never record a change CertNet would not get (verifiers read CertNet).
        if (row.statusSource === 'certnet' && !this.pki.certnetStatusLists) {
          throw unavailable('Status writes to CertNet are off on this server (CERTNET_STATUS_LISTS); this credential\'s status lives on CertNet and cannot be changed now.');
        }

        await tx.$queryRaw`
          SELECT 1 FROM "VcStatusList"
          WHERE "issuerName" = ${issuerName} AND "listNumber" = ${row.statusListNumber} FOR UPDATE`;

        if (row.status === 'revoked' && status !== 'revoked') {
          throw apiError(409, 'CONFLICT', 'The credential is revoked; revocation is final.');
        }

        await this.hooks?.insideStatusChange?.(status);

        const write = async (next: VcCredentialStatus): Promise<StatusRecord> => {
          // On CertNet: the write there is queued in THIS transaction (a rollback leaves no job, a commit
          // always one), also when the row already says it (it may still be missing there).
          if (row.statusSource === 'certnet') await enqueueSetStatus(tx, issuerName, row.statusListNumber, row.statusIndex, next);
          if (row.status === next) return row;

          const changedAt = new Date();

          await tx.$executeRawUnsafe(
            `UPDATE ${table} SET "status" = $1::"VcCredentialStatus", "statusChangedAt" = $2 WHERE "id" = $3`,
            next,
            changedAt,
            id
          );

          return { ...row, status: next, statusChangedAt: changedAt };
        };

        try {
          // The list update joins this transaction through a storage bound to it.
          await this.statusLists.setStatus(issuerName, row.statusListNumber, row.statusIndex, status, {
            storage: createPrismaStatusListStorage(tx)
          });
        } catch (error) {
          if (!(error instanceof StatusRevokedError)) throw error;

          // The list already says revoked (final): the row follows the list, the request fails.
          revokedInList = true;

          return write('revoked');
        }

        return write(status);
      },
      { maxWait: TX_MAX_WAIT_MS, timeout: TX_TIMEOUT_MS }
    );

    if (revokedInList) throw apiError(409, 'CONFLICT', 'The credential is revoked; revocation is final.');
    if (updated.statusSource !== 'certnet') return view(updated);

    const states = await latestCertNetStates(this.prisma, issuerName, [{ listNumber: updated.statusListNumber, idx: updated.statusIndex }]);

    return view(updated, states.get(`${updated.statusListNumber}/${updated.statusIndex}`) ?? 'pending');
  }
}
