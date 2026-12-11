// Status lists of the DID issuers on CertNet (ADR-0020 addendum 2026-12-12, CERTNET_STATUS_LISTS=on)
// and the DID verifier nha-tuyen-dung-certnet, over real HTTP against the stub gateway (certnet-stub.ts):
// the account keys read at start-up (missing or readable by others: unavailable, production refuses),
// lists created on CertNet by the queue, new credentials and product events pointing at them, a
// revocation queued in its own transaction and written to CertNet by the worker (pending → confirmed,
// with backoff while CertNet is down, failed for good on a refused transaction or a foreign list),
// health, and no key text in any log or stored error.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';

import { createCertNetDidResolver, createCertNetStatusLists, createCertNetTrustRegistry, createMappedFetch } from '@identra/sdk-core';
import { appendProductEvent } from '@identra/sdk-server';
import { ConfigService } from '@nestjs/config';
import { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';

import { PrismaService } from '../src/infrastructure/prisma/prisma.service';
import { readAccount } from '../src/scripts/certnet-signer';
import { CertNetStatusQueue, enqueueSetStatus, ensureCreateListJob } from '../src/vc/certnet-status-queue';
import { ProductEventsService } from '../src/vc/products';
import { STATUS_CHANGE_HOOKS, StatusChangeHooks, VcCredentialsService } from '../src/vc/vc-credentials.service';
import { STATUS_LIST_SERVICE } from '../src/vc/vc.providers';
import { CLOCK, PKI, Pki, vcProviders } from '../src/vc/vc.providers';
import { VERIFIER_CLOCK } from '../src/vc/verifiers';
import { CHAIN_ID, GATEWAY, NETWORK, startStubGateway, StubGateway } from './certnet-stub';
import { adjustableClock, call, newOffer, newWallet, nodeFetch, ORIGIN, PORT } from './e2e-world';
import { copiedKeysDir, createTestApp, portalPasswordOf, PROVISION_ENV, randomIp, uniqueIp } from './helpers';

const STUB_PORT = 47452;
const DID_ORGS = ['truong-mau-certnet', 'nha-san-xuat-certnet', 'kiem-dinh-certnet', 'phan-phoi-certnet'];
const VERIFIER = 'nha-tuyen-dung-certnet';
const SCHOOL = 'truong-mau-certnet';
const LIST = 'identra-truong-mau-certnet-1';
const PRODUCT_KEY = randomBytes(32).toString('base64');
const DPKI_ENV = { CERTNET_GATEWAY_URL: GATEWAY, CERTNET_NETWORK: NETWORK, CERTNET_GATEWAY_LOCAL_URL: `http://127.0.0.1:${STUB_PORT}`, CERTNET_CHAIN_ID: CHAIN_ID };
const ON_ENV = {
  ...DPKI_ENV,
  CERTNET_STATUS_LISTS: 'on',
  CERTNET_STATUS_POLL_MS: '100',
  IDENTRA_ORG_API_KEY_HASHES: `nha-san-xuat-certnet:${createHash('sha256').update(PRODUCT_KEY).digest('hex')}`
};
const work = mkdtempSync(join(tmpdir(), 'identra-certnet-status-'));
const keys = copiedKeysDir(join(work, 'keys'));
const accreditorFile = join(work, 'accreditor.key');
const logs: string[] = [];
const capture = (message: unknown) => void logs.push(String(message));
const capturing = { log: capture, warn: capture, error: capture, debug: capture, verbose: capture };
const hooks: StatusChangeHooks = {};
const verifierClock = adjustableClock();
let stub: StubGateway;
let app: NestExpressApplication;
let prisma: PrismaService;
const startedAt = new Date();

const accountText = (org: string) => readFileSync(join(keys, 'orgs', org, 'certnet-account.key'), 'utf8');
const addressOf = (org: string) => readAccount(accountText(org)).address;
const didOf = (org: string) => (JSON.parse(readFileSync(join(keys, 'orgs', org, 'did.json'), 'utf8')) as { did: string }).did;
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const writesSince = (seen: number) => stub.requests.slice(seen).filter((r) => r.method !== 'GET').map((r) => `${r.method} ${r.path}`);

/** Polls `f` until it returns something truthy (at most `ms`). */
async function until<T>(what: string, f: () => Promise<T>, ms = 10_000): Promise<NonNullable<T>> {
  for (const end = Date.now() + ms; ; ) {
    const v = await f();

    if (v) return v as NonNullable<T>;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(50);
  }
}

const jobsOf = (where: object) => prisma.certNetStatusJob.findMany({ where, orderBy: { id: 'asc' } });
/** A ledger row on CertNet holding entry (issuer, n, idx): what a set_status job syncs to. */
const ledgerRow = (issuerName: string, n: number, idx: number, status: 'valid' | 'suspended' | 'revoked') =>
  prisma.vcIssuedCredential.create({
    data: { id: randomBytes(16).toString('base64url'), issuerName, vct: 'test', subjectRef: 'test', statusListNumber: n, statusIndex: idx, cnfThumbprint: 'test', status, statusSource: 'certnet' }
  });

function runScript(script: string, env: Record<string, string>, args: string[] = []): Promise<{ code: number | null; out: string }> {
  const child = spawn(process.execPath, [join(__dirname, '../src/scripts', script), ...args], { env: { ...process.env, ...env } });
  let out = '';

  child.stdout.on('data', (d: Buffer) => (out += d.toString()));
  child.stderr.on('data', (d: Buffer) => (out += d.toString()));

  return new Promise((resolve) => child.on('close', (code) => resolve({ code, out })));
}

/** The PKI provider alone (as in vc-org-keys.test.ts) over `dir`, `env` added. */
async function loadPki(dir: string, env: Record<string, string>): Promise<Pki> {
  const all: Record<string, string> = { IDENTRA_KEYS_DIR: dir, IDENTRA_PUBLIC_BASE_URL: ORIGIN, ...DPKI_ENV, ...env };
  const config = { get: (k: string) => all[k], getOrThrow: (k: string) => all[k] };
  const providers = vcProviders.filter((p) => typeof p === 'object' && 'provide' in p && (p.provide === PKI || p.provide === CLOCK));
  const moduleRef = await Test.createTestingModule({ providers: [{ provide: ConfigService, useValue: config }, ...providers] }).compile();
  const pki = moduleRef.get<Pki>(PKI);

  // A second testing module replaces the process logger: the app's capture again.
  app?.useLogger(capturing);

  return pki;
}

/** The wallet on the DID path, reading status lists on CertNet too. */
const didWallet = () => {
  const fetch = createMappedFetch(nodeFetch, { [GATEWAY]: stub.url });

  return newWallet(undefined, (clock) => ({
    resolver: createCertNetDidResolver({ gatewayUrl: GATEWAY, network: NETWORK, fetch, clock }),
    trustRegistry: createCertNetTrustRegistry({ gatewayUrl: GATEWAY, network: NETWORK, fetch }),
    statusLists: createCertNetStatusLists({ gatewayUrl: GATEWAY, network: NETWORK, fetch })
  }));
};
type Wallet = ReturnType<typeof didWallet>['wallet'];

const schoolLogin = async (username: string) => {
  const res = await call('POST', '/v1/demo/school/login', { body: { issuer: SCHOOL, username, password: portalPasswordOf(username) }, ip: randomIp() });

  assert.equal(res.status, 201, JSON.stringify(res.body));

  return res.body.token as string;
};

/** A diploma of `username` into `wallet`: the wallet's id and the server's row id. */
async function issue(wallet: Wallet, username: string) {
  const token = await schoolLogin(username);
  const offer = await newOffer(token);
  const resolved = await wallet.offers.resolve(offer.offerUri);

  assert.ok(resolved.ok, JSON.stringify(resolved));

  const accepted = await wallet.offers.accept(resolved.offer, { txCode: offer.txCode });

  assert.ok(accepted.ok, JSON.stringify(accepted));

  const listed = await call('GET', '/v1/demo/school/credentials', { token });

  return { token, credentialId: accepted.ok ? accepted.credentialId : '', serverId: listed.body.items[0].id as string, listed: listed.body.items[0] };
}

/** One session of `verifier` answered by `wallet` with `credentialId`: the final session. */
async function present(wallet: Wallet, credentialId: string, verifier = 'nha-tuyen-dung-mau') {
  const created = await call('POST', '/v1/verification/sessions', { body: { verifier, scenario: 'ung-tuyen' }, ip: uniqueIp() });

  assert.equal(created.status, 201, JSON.stringify(created.body));

  const resolved = await wallet.presentations.resolve(created.body.qr);

  assert.ok(resolved.ok, JSON.stringify(resolved));
  await wallet.presentations.submit(resolved.request, { credentialId, claimSetIndex: 1 });

  return { created: created.body, session: (await call('GET', `/v1/verification/sessions/${created.body.id}`)).body };
}

const health = async () => (await call('GET', '/v1/health')).body.services;

before(async () => {
  stub = await startStubGateway(STUB_PORT);
  // The accrediting body's account: a fresh secp256k1 key in hex, mode 600.
  writeFileSync(accreditorFile, `${randomBytes(32).toString('hex')}\n`, { mode: 0o600 });
  stub.accreditors.add(readAccount(readFileSync(accreditorFile, 'utf8')).address);

  // Every DID organisation and the DID verifier, as an operator runs it.
  const registered = await runScript('certnet-register.js', { IDENTRA_KEYS_DIR: keys, ...DPKI_ENV, CERTNET_ACCREDITOR_KEY_FILE: accreditorFile });

  assert.equal(registered.code, 0, registered.out);

  app = await createTestApp(
    { IDENTRA_KEYS_DIR: keys, ...ON_ENV },
    { override: (b) => b.overrideProvider(STATUS_CHANGE_HOOKS).useValue(hooks).overrideProvider(VERIFIER_CLOCK).useValue(verifierClock) }
  );
  app.useLogger(capturing);
  await app.listen(PORT, '127.0.0.1');
  prisma = app.get(PrismaService);
  execFileSync(process.execPath, [join(__dirname, '../src/scripts/demo-provision.js')], { env: { ...process.env, ...PROVISION_ENV }, stdio: 'pipe' });
});

after(async () => {
  // What this file stored is signed by DIDs of its own stub gateway: the next files (one database) must not see it.
  await prisma?.productEvent.deleteMany({ where: { createdAt: { gte: startedAt } } });
  await prisma?.vcIssuedCredential.deleteMany({ where: { issuedAt: { gte: startedAt } } });
  await prisma?.certNetStatusJob.deleteMany({});
  await app?.close();
  await stub?.close();
  rmSync(work, { recursive: true, force: true });
});

describe('CertNet status lists: start-up', () => {
  it('creates the current list of every DID issuer on CertNet (maxIndex 1000), owned by its account; health certnetStatus up', async () => {
    const created = await until('four confirmed create_list jobs', async () => {
      const jobs = await jobsOf({ kind: 'create_list', state: 'confirmed' });

      return jobs.length === DID_ORGS.length ? jobs : null;
    });

    assert.deepEqual(created.map((j) => j.statusListId).sort(), DID_ORGS.map((o) => `identra-${o}-1`).sort());
    for (const org of DID_ORGS) {
      const list = stub.statusLists.get(`identra-${org}-1`);

      assert.deepEqual([list?.owner, list?.maxIndex, list?.entries.size], [addressOf(org), 1000, 0], org);
    }

    // The verifier writes no list: it has no job.
    assert.equal((await jobsOf({ issuerName: VERIFIER })).length, 0);
    assert.deepEqual((await health()).certnetStatus, { status: 'up' });
  });
});

describe('CertNet status lists: the account key files', () => {
  it('missing or readable by group or others: that organisation is unavailable (named, with the file and the reason); production refuses to start', async () => {
    const dir = copiedKeysDir(join(work, 'bad-keys'));

    for (const org of [...DID_ORGS, VERIFIER]) {
      execFileSync('cp', ['-a', join(keys, 'orgs', org), join(dir, 'orgs', org)]);
    }

    unlinkSync(join(dir, 'orgs', 'kiem-dinh-certnet', 'certnet-account.key'));
    chmodSync(join(dir, 'orgs', 'phan-phoi-certnet', 'certnet-account.key'), 0o640);

    const unavailable = (await loadPki(dir, { NODE_ENV: 'development', CERTNET_STATUS_LISTS: 'on' })).unavailable;

    assert.deepEqual([...unavailable.keys()], ['kiem-dinh-certnet', 'phan-phoi-certnet']);
    assert.equal(unavailable.get('kiem-dinh-certnet'), 'certnet-account: orgs/kiem-dinh-certnet/certnet-account.key is missing (npm run certnet:register)');
    assert.equal(unavailable.get('phan-phoi-certnet'), 'certnet-account: orgs/phan-phoi-certnet/certnet-account.key must be a regular file that group and others cannot read (mode 600)');

    await assert.rejects(loadPki(dir, { NODE_ENV: 'production', CERTNET_STATUS_LISTS: 'on' }), (e: Error) =>
      /kiem-dinh-certnet \(certnet-account: orgs\/kiem-dinh-certnet\/certnet-account\.key is missing/.test(e.message) &&
      /phan-phoi-certnet \(certnet-account: .*mode 600/.test(e.message) &&
      !e.message.includes(accountText('phan-phoi-certnet').trim().split(/\s+/)[0]!));

    // Not a key at all: named, its content never.
    writeFileSync(join(dir, 'orgs', 'phan-phoi-certnet', 'certnet-account.key'), 'not a key at all\n', { mode: 0o600 });
    chmodSync(join(dir, 'orgs', 'phan-phoi-certnet', 'certnet-account.key'), 0o600);
    const garbled = (await loadPki(dir, { NODE_ENV: 'development', CERTNET_STATUS_LISTS: 'on' })).unavailable.get('phan-phoi-certnet')!;

    assert.match(garbled, /holds neither a BIP-39 mnemonic nor a 64-hex-digit secp256k1 key/);
    assert.ok(!garbled.includes('not a key at all'));

    // Off: the account files are not read, nothing changes.
    const off = await loadPki(dir, { NODE_ENV: 'development' });

    assert.deepEqual([off.unavailable.size, off.certnetStatusLists], [0, false]);
    rmSync(dir, { recursive: true, force: true });
  });
});

describe('CertNet status lists: a diploma of the DID school', () => {
  let holder: ReturnType<typeof didWallet>;
  let issued: Awaited<ReturnType<typeof issue>>;

  it('is issued with its status on CertNet: identra-truong-mau-certnet-1, an index below 1000; the verifier reads it there', async () => {
    holder = didWallet();
    issued = await issue(holder.wallet, 'cn-sv001');

    const row = await prisma.vcIssuedCredential.findUniqueOrThrow({ where: { id: issued.serverId } });

    assert.deepEqual([row.statusSource, row.statusListNumber, row.issuerName], ['certnet', 1, SCHOOL]);
    assert.ok(row.statusIndex >= 0 && row.statusIndex < 1000, String(row.statusIndex));
    assert.equal((await jobsOf({ kind: 'create_list', issuerName: SCHOOL, listNumber: 1 })).length, 1, 'one create_list per list');
    // The next list is queued ahead, so a rollover finds it on CertNet instead of waiting.
    assert.equal((await jobsOf({ kind: 'create_list', issuerName: SCHOOL, listNumber: 2 })).length, 1, 'list 2 queued ahead');
    // Nothing written about it yet: no set_status, so no CertNet state in the listing.
    assert.equal(issued.listed.certnet, null);

    const seen = stub.requests.length;
    const { session } = await present(holder.wallet, issued.credentialId);

    assert.equal(session.status, 'verified', JSON.stringify(session));
    assert.ok(stub.requests.slice(seen).some((r) => r.method === 'GET' && r.path === `/v1/credential-statuses/${LIST}`), 'the status was read on CertNet');
    assert.ok(!stub.requests.slice(seen).some((r) => r.path.includes('index=')), 'never ?index=');
  });

  it('a revocation whose transaction rolls back leaves no job; a committed one exactly one, pending, and says so', async () => {
    const before = await prisma.vcIssuedCredential.findUniqueOrThrow({ where: { id: issued.serverId } });
    const entry = { issuerName: SCHOOL, listNumber: before.statusListNumber, idx: before.statusIndex, kind: 'set_status' as const };

    hooks.insideStatusChange = async () => {
      throw new Error('rolled back by the test');
    };
    const failed = await call('POST', `/v1/demo/school/credentials/${issued.serverId}/revoke`, { token: issued.token });

    hooks.insideStatusChange = undefined;
    assert.equal(failed.status, 500);
    assert.equal((await jobsOf(entry)).length, 0);
    assert.equal((await prisma.vcIssuedCredential.findUniqueOrThrow({ where: { id: issued.serverId } })).status, 'valid');

    // The other way round: the job's insert fails, so the change itself is rolled back (one transaction).
    await prisma.$executeRawUnsafe(`ALTER TABLE "CertNetStatusJob" ADD CONSTRAINT "test_refuse_job" CHECK ("idx" IS DISTINCT FROM ${Number(before.statusIndex)})`);
    try {
      const refused = await call('POST', `/v1/demo/school/credentials/${issued.serverId}/revoke`, { token: issued.token });

      assert.equal(refused.status, 500);
    } finally {
      await prisma.$executeRawUnsafe('ALTER TABLE "CertNetStatusJob" DROP CONSTRAINT "test_refuse_job"');
    }
    assert.equal((await prisma.vcIssuedCredential.findUniqueOrThrow({ where: { id: issued.serverId } })).status, 'valid');
    assert.equal((await jobsOf(entry)).length, 0);

    // CertNet does not accept writes now: the job stays pending.
    stub.broadcastError = [503, 'CHAIN_UNAVAILABLE'];
    const revoked = await call('POST', `/v1/demo/school/credentials/${issued.serverId}/revoke`, { token: issued.token });

    assert.equal(revoked.status, 200, JSON.stringify(revoked.body));
    assert.deepEqual([revoked.body.status, revoked.body.certnet], ['revoked', 'pending']);

    const jobs = await jobsOf(entry);

    assert.deepEqual(jobs.map((j) => [j.status, j.state, j.statusListId]), [['revoked', 'pending', LIST]]);
    assert.equal((await call('GET', '/v1/demo/school/credentials', { token: issued.token })).body.items[0].certnet, 'pending');
  });

  it('while CertNet has not written it, a verifier still reads "valid" there (DESIGN A7: the portal must say pending, never revoked)', async () => {
    const { session } = await present(holder.wallet, issued.credentialId);

    assert.equal(session.status, 'verified');
    assert.equal(stub.statusLists.get(LIST)!.entries.size, 0);
  });

  it('CertNet down: the job stays pending, attempts counted, the next attempt backed off (2^attempts s, at most 60 s); back up: confirmed', async () => {
    const row = await prisma.vcIssuedCredential.findUniqueOrThrow({ where: { id: issued.serverId } });
    const where = { issuerName: SCHOOL, kind: 'set_status' as const, idx: row.statusIndex };

    stub.broadcastError = undefined;
    stub.mode = 'unavailable';
    // Due now, so the worker tries while CertNet is down.
    await prisma.certNetStatusJob.updateMany({ where, data: { nextAttemptAt: new Date(), attempts: 0 } });

    const tried = await until('a failed attempt', async () => {
      const [job] = await jobsOf(where);

      return job && job.attempts >= 1 && job.lastError?.includes('503') ? job : null;
    });
    const waitS = (tried.nextAttemptAt.getTime() - Date.now()) / 1000;

    assert.equal(tried.state, 'pending');
    assert.ok(waitS > 0 && waitS <= 2 ** tried.attempts, `next attempt in ${waitS} s after ${tried.attempts} attempts`);

    // Many failures: the wait is capped at 60 s.
    await prisma.certNetStatusJob.updateMany({ where, data: { nextAttemptAt: new Date(), attempts: 9 } });
    const capped = await until('the tenth attempt', async () => {
      const [job] = await jobsOf(where);

      return job && job.attempts === 10 ? job : null;
    });
    const cappedS = (capped.nextAttemptAt.getTime() - Date.now()) / 1000;

    assert.ok(cappedS > 50 && cappedS <= 60, String(cappedS));

    // Back up, due again: written and read back.
    stub.mode = 'ok';
    await prisma.certNetStatusJob.updateMany({ where, data: { nextAttemptAt: new Date() } });
    const done = await until('confirmed', async () => {
      const [job] = await jobsOf(where);

      return job?.state === 'confirmed' ? job : null;
    });

    assert.ok(done.confirmedAt);
    assert.equal(stub.statusLists.get(LIST)!.entries.get(row.statusIndex), 'revoked');
    assert.equal((await call('GET', '/v1/demo/school/credentials', { token: issued.token })).body.items[0].certnet, 'confirmed');

    const { session } = await present(holder.wallet, issued.credentialId);

    assert.equal(session.status, 'failed');
    assert.deepEqual(session.result.checks.find((c: { ok: boolean }) => !c.ok), { id: 'status', ok: false, code: 'REVOKED' });
  });
});

describe('CertNet status lists: the worker', () => {
  it('an entry CertNet already shows as wanted is confirmed without any write (a repeat after a lost answer)', async () => {
    stub.statusLists.get(LIST)!.entries.set(901, 'revoked');
    await ledgerRow(SCHOOL, 1, 901, 'revoked');
    const seen = stub.requests.length;

    await enqueueSetStatus(prisma, SCHOOL, 1, 901, 'revoked');
    await until('confirmed', async () => (await jobsOf({ issuerName: SCHOOL, idx: 901 }))[0]?.state === 'confirmed');
    assert.deepEqual(writesSince(seen), []);
  });

  it('a set_status waits for its list: nothing is sent for it until the create_list is confirmed, then both are written in order', async () => {
    const org = 'phan-phoi-certnet';

    // The create_list is not due yet (inserted so, before the worker can see it): the set_status of that list must not run either.
    await prisma.certNetStatusJob.create({ data: { kind: 'create_list', issuerName: org, listNumber: 3, statusListId: `identra-${org}-3`, nextAttemptAt: new Date(Date.now() + 3_600_000) } });
    await ledgerRow(org, 3, 5, 'suspended');
    await enqueueSetStatus(prisma, org, 3, 5, 'suspended');
    await sleep(500);

    const [create, set] = [...(await jobsOf({ issuerName: org, listNumber: 3 }))];

    assert.deepEqual([create!.state, set!.state, set!.attempts], ['pending', 'pending', 0]);
    assert.ok(!stub.requests.some((r) => r.path.includes(`identra-${org}-3`)));

    await prisma.certNetStatusJob.updateMany({ where: { id: create!.id }, data: { nextAttemptAt: new Date() } });
    await until('both confirmed', async () => (await jobsOf({ issuerName: org, listNumber: 3 })).every((j) => j.state === 'confirmed'));
    assert.deepEqual([stub.statusLists.get(`identra-${org}-3`)!.owner, stub.statusLists.get(`identra-${org}-3`)!.entries.get(5)], [addressOf(org), 'suspended']);
  });

  it('a set_status job syncs its entry to the ledger NOW: an older job retried after a newer one never writes a stale status, and repairs an entry its own late transaction changed (H2)', async () => {
    const holder = didWallet();
    const issued = await issue(holder.wallet, 'cn-sv003');
    const registrar = await schoolLogin('cn-phongdaotao');
    const row = await prisma.vcIssuedCredential.findUniqueOrThrow({ where: { id: issued.serverId } });
    const where = { issuerName: SCHOOL, kind: 'set_status' as const, listNumber: row.statusListNumber, idx: row.statusIndex };
    const set = async (status: string) => {
      const r = await call('POST', `/v1/issuers/${SCHOOL}/credentials/${issued.serverId}/status`, { token: registrar, body: { status } });

      assert.equal(r.status, 200, JSON.stringify(r.body));

      return r.body;
    };
    const onCertNet = () => stub.statusLists.get(LIST)!.entries.get(row.statusIndex) ?? 'valid';

    // 1. suspended, written.
    await set('suspended');
    await until('suspended on CertNet', async () => (await jobsOf(where)).at(-1)?.state === 'confirmed');
    assert.equal(onCertNet(), 'suspended');

    // 2. valid again while CertNet refuses writes: pending, backed off.
    stub.broadcastError = [503, 'CHAIN_UNAVAILABLE'];
    await set('valid');
    const unsuspend = await until('a failed attempt of the unsuspension', async () => {
      const job = (await jobsOf(where)).at(-1);

      return job && job.attempts >= 1 ? job : null;
    });

    stub.broadcastError = undefined;
    // Out of the way for now (backoff); 3. suspended again, while the unsuspension still waits.
    await prisma.certNetStatusJob.update({ where: { id: unsuspend.id }, data: { nextAttemptAt: new Date(Date.now() + 3_600_000) } });
    const seen = stub.requests.length;
    const again = await set('suspended');

    assert.equal(again.certnet, 'pending');
    await until('the newest job confirmed', async () => (await jobsOf(where)).at(-1)?.state === 'confirmed');

    // CertNet already said suspended: no write. The older unsuspension is NOT closed: it may have broadcast a
    // transaction still to land, so it stays pending and its own next attempt re-checks CertNet against the ledger.
    assert.deepEqual(writesSince(seen), []);
    assert.equal((await prisma.certNetStatusJob.findUniqueOrThrow({ where: { id: unsuspend.id } })).state, 'pending');

    // Its late transaction lands (CertNet now says valid) before it runs again: its attempt repairs the entry to
    // the ledger's suspended, never leaves valid, and never writes its old target.
    stub.statusLists.get(LIST)!.entries.set(row.statusIndex, 'valid');
    const before = stub.requests.length;
    await prisma.certNetStatusJob.update({ where: { id: unsuspend.id }, data: { nextAttemptAt: new Date() } });
    await until('the older job confirmed', async () => (await prisma.certNetStatusJob.findUniqueOrThrow({ where: { id: unsuspend.id } })).state === 'confirmed');
    assert.equal(onCertNet(), 'suspended');
    assert.ok(writesSince(before).length > 0, 'it wrote the ledger status back');

    // The README's manual retry of that old job again: CertNet and the ledger agree, nothing is written.
    const seen2 = stub.requests.length;
    await prisma.certNetStatusJob.update({ where: { id: unsuspend.id }, data: { state: 'pending', nextAttemptAt: new Date() } });
    await until('the retried job confirmed', async () => (await prisma.certNetStatusJob.findUniqueOrThrow({ where: { id: unsuspend.id } })).state === 'confirmed');
    assert.deepEqual(writesSince(seen2), []);
    assert.equal(onCertNet(), 'suspended');
    assert.equal((await prisma.vcIssuedCredential.findUniqueOrThrow({ where: { id: issued.serverId } })).status, 'suspended');
    assert.equal((await call('GET', '/v1/demo/school/credentials', { token: registrar })).body.items.find((i: { id: string }) => i.id === issued.serverId).certnet, 'confirmed');
  });

  it('with CERTNET_STATUS_LISTS off, a change of a credential whose status lives on CertNet answers 503 and changes nothing (H3)', async () => {
    const pki = app.get<Pki>(PKI);
    const off = new VcCredentialsService(prisma, app.get(STATUS_LIST_SERVICE), { ...pki, certnetStatusLists: false });
    const row = await prisma.vcIssuedCredential.findFirstOrThrow({ where: { issuerName: SCHOOL, statusSource: 'certnet', status: { not: 'revoked' }, subjectRef: { not: 'test' } } });
    const jobs = (await jobsOf({})).length;

    await assert.rejects(off.changeStatus(SCHOOL, row.id, 'revoked'), (e: { getStatus?: () => number; message: string }) =>
      e.getStatus?.() === 503 && /Status writes to CertNet are off on this server \(CERTNET_STATUS_LISTS\)/.test(JSON.stringify((e as unknown as { getResponse(): unknown }).getResponse())));
    assert.equal((await prisma.vcIssuedCredential.findUniqueOrThrow({ where: { id: row.id } })).status, row.status);
    assert.equal((await jobsOf({})).length, jobs);
 
    // Writes queued while it was on and still unfinished are what health reports when it is off.
    const queue = app.get(CertNetStatusQueue);
    const unfinished = await queue.unfinished();
    const job = await prisma.certNetStatusJob.create({ data: { kind: 'set_status', issuerName: SCHOOL, listNumber: 1, statusListId: LIST, idx: 0, status: 'revoked', nextAttemptAt: new Date(Date.now() + 3_600_000) } });

    assert.equal(await queue.unfinished(), unfinished + 1);
    await prisma.certNetStatusJob.delete({ where: { id: job.id } });
  });

  it('a CertNet index is handed out only from a list confirmed on CertNet: a failed (squatted) list answers 503; a list the queue creates in time is used (M1)', async () => {
    const credentials = app.get(VcCredentialsService);
    const org = 'nha-san-xuat-certnet';
    const id = `identra-${org}-1`;
    const create = { kind: 'create_list' as const, issuerName: org, listNumber: 1 };

    await prisma.certNetStatusJob.updateMany({ where: create, data: { state: 'failed', lastError: 'owned by another account (test)' } });
    try {
      await assert.rejects(credentials.allocateStatus(org, 300), (e: { getStatus?: () => number }) => e.getStatus?.() === 503);

      // The list not on CertNet yet, its creation queued: allocation waits for the queue.
      const held = stub.statusLists.get(id)!;

      stub.statusLists.delete(id);
      await prisma.certNetStatusJob.updateMany({ where: create, data: { state: 'pending', nextAttemptAt: new Date(), lastError: null } });
      const got = await credentials.allocateStatus(org);

      assert.ok('statusListId' in got && got.statusListId === id);
      assert.equal((await prisma.certNetStatusJob.findFirstOrThrow({ where: create })).state, 'confirmed');
      // Created again by the queue for the same account; the entries written before are put back.
      assert.equal(stub.statusLists.get(id)!.owner, addressOf(org));
      for (const [k, v] of held.entries) stub.statusLists.get(id)!.entries.set(k, v);
    } finally {
      await prisma.certNetStatusJob.updateMany({ where: { ...create, state: 'failed' }, data: { state: 'confirmed', lastError: null } });
    }
  });

  it('set_status jobs of an unconfirmed list (more than a pass takes) never hold the queue against other jobs (M2)', async () => {
    const blocked = Array.from({ length: 150 }, (_, i) => ({ kind: 'set_status' as const, issuerName: 'kiem-dinh-certnet', listNumber: 77, statusListId: 'identra-kiem-dinh-certnet-77', idx: i, status: 'revoked' }));

    await prisma.certNetStatusJob.createMany({ data: blocked });
    try {
      await ensureCreateListJob(prisma, 'phan-phoi-certnet', 5);
      await until('a later job done', async () => (await jobsOf({ kind: 'create_list', issuerName: 'phan-phoi-certnet', listNumber: 5 }))[0]?.state === 'confirmed', 5000);
      assert.ok((await jobsOf({ listNumber: 77 })).every((j) => j.state === 'pending' && j.attempts === 0));
    } finally {
      await prisma.certNetStatusJob.deleteMany({ where: { listNumber: 77 } });
    }
  });

  it('health counts a failed job only while it is the latest of its entry (M4)', async () => {
    const entry = { kind: 'set_status' as const, issuerName: SCHOOL, listNumber: 1, statusListId: LIST, idx: 903, status: 'revoked', nextAttemptAt: new Date(Date.now() + 3_600_000) };
    await prisma.certNetStatusJob.create({ data: { ...entry, state: 'failed', lastError: 'test' } });

    try {
      assert.deepEqual((await health()).certnetStatus, { status: 'down' });
      await prisma.certNetStatusJob.create({ data: { ...entry, state: 'confirmed' } });
      assert.deepEqual((await health()).certnetStatus, { status: 'up' });
    } finally {
      await prisma.certNetStatusJob.deleteMany({ where: { issuerName: SCHOOL, idx: 903 } });
    }
  });

  it('a transaction the signer refuses (another chain id) fails for good, nothing is broadcast, and health says certnetStatus down', async () => {
    const org = 'nha-san-xuat-certnet';
    const seen = stub.requests.length;

    stub.tamperPrepare = (answer) => ({ ...answer, chainId: 'certnet-mainnet-1' });
    try {
      await ensureCreateListJob(prisma, org, 4);
      const [job] = await until('failed', async () => {
        const jobs = await jobsOf({ issuerName: org, listNumber: 4 });

        return jobs[0]?.state === 'failed' ? jobs : null;
      });

      assert.match(job!.lastError!, /chainId "certnet-mainnet-1" is not the configured CERTNET_CHAIN_ID/);
      assert.equal(job!.attempts, 1);
      assert.ok(!stub.requests.slice(seen).some((r) => r.path === '/v1/tx/broadcast'));
      assert.deepEqual((await health()).certnetStatus, { status: 'down' });

      // Never retried.
      await sleep(400);
      assert.equal((await jobsOf({ issuerName: org, listNumber: 4 }))[0]!.attempts, 1);
    } finally {
      stub.tamperPrepare = undefined;
      await prisma.certNetStatusJob.deleteMany({ where: { issuerName: org, listNumber: 4 } });
    }

    assert.deepEqual((await health()).certnetStatus, { status: 'up' });
  });

  it('a list of that name owned by another account fails for good before anything is prepared', async () => {
    const org = 'kiem-dinh-certnet';
    const seen = stub.requests.length;

    stub.statusLists.set(`identra-${org}-2`, { owner: 'certnet1someoneelse', maxIndex: 1000, entries: new Map() });
    await ensureCreateListJob(prisma, org, 2);
    const [job] = await until('failed', async () => {
      const jobs = await jobsOf({ issuerName: org, listNumber: 2 });

      return jobs[0]?.state === 'failed' ? jobs : null;
    });

    assert.match(job!.lastError!, /identra-kiem-dinh-certnet-2 on CertNet is owned by another account than certnet1/);
    assert.deepEqual(writesSince(seen), []);
    assert.deepEqual((await health()).certnetStatus, { status: 'down' });
    await prisma.certNetStatusJob.deleteMany({ where: { issuerName: org, listNumber: 2 } });
  });

  it('a pending job older than 10 minutes makes health down', async () => {
    const job = await prisma.certNetStatusJob.create({
      data: { kind: 'set_status', issuerName: SCHOOL, listNumber: 1, statusListId: LIST, idx: 902, status: 'valid', createdAt: new Date(Date.now() - 11 * 60_000), nextAttemptAt: new Date(Date.now() + 3_600_000) }
    });

    assert.deepEqual((await health()).certnetStatus, { status: 'down' });
    await prisma.certNetStatusJob.delete({ where: { id: job.id } });
    assert.deepEqual((await health()).certnetStatus, { status: 'up' });
  });
});

describe('CertNet status lists: product events of the DID organisations', () => {
  const GTIN = '09520123456788';
  const ORG = 'nha-san-xuat-certnet';

  it('demo:provision-product makes the DID samples with their status on CertNet (it waits for the list), the revoked one queued', async () => {
    const run = await runScript('demo-provision-product.js', { IDENTRA_KEYS_DIR: keys, ...ON_ENV, DEMO_PRODUCT_PROVISION: 'yes' });

    assert.equal(run.code, 0, run.out);

    const did = await prisma.productEvent.findMany({ where: { serial: { startsWith: 'SN-2026-1000' } } });

    assert.equal(did.length, 3 + 2 + 3 + 3);
    assert.ok(did.every((e) => e.statusSource === 'certnet' && e.statusIndex < 1000), JSON.stringify(did.map((e) => [e.statusSource, e.statusIndex])));
    // The X.509 sample keeps this server's list.
    assert.ok((await prisma.productEvent.findMany({ where: { serial: 'SN-2026-000001' } })).every((e) => e.statusSource === 'identra'));

    const revoked = did.find((e) => e.serial === 'SN-2026-100003' && e.congDoan === 'kiem_dinh')!;

    await until('the revocation confirmed on CertNet', async () => (await jobsOf({ issuerName: 'kiem-dinh-certnet', idx: revoked.statusIndex, kind: 'set_status' }))[0]?.state === 'confirmed');
    assert.equal(stub.statusLists.get(`identra-kiem-dinh-certnet-${revoked.statusListNumber}`)!.entries.get(revoked.statusIndex), 'revoked');
  });

  it('the store takes certnet_status_list only as allocated by this server for that organisation and once; its revocation is listed with its CertNet state', async () => {
    const products = app.get(ProductEventsService);
    const credentials = app.get(VcCredentialsService);
    const pki = app.get<Pki>(PKI);
    const signer = (await pki.keyStore.didSigner!(ORG))!;
    const newSerial = () => `SN-CN-${randomBytes(4).toString('hex')}`;
    const sign = async (serial: string, status: { statusListId: string; idx: number }) =>
      appendProductEvent({
        gtin: GTIN,
        serial,
        existing: [],
        iss: didOf(ORG),
        status: status as unknown as { uri: string; idx: number },
        claims: { congDoan: 'san_xuat', thoiDiem: '2026-11-02T01:30:00Z', diaDiem: 'Kho mẫu (DEMO)', moTa: 'Mẫu (DEMO)' },
        verify: products.verifyOptions(),
        signer,
        hasher: pki.hasher,
        random: pki.random,
        clock: pki.clock
      });
    const post = (serial: string, credential: string) =>
      fetch(`http://127.0.0.1:${PORT}/v1/products/${GTIN}/${serial}/events`, {
        method: 'POST',
        headers: { authorization: `Bearer ${PRODUCT_KEY}`, 'content-type': 'application/json', 'x-forwarded-for': uniqueIp() },
        body: JSON.stringify({ credential })
      }).then(async (r) => ({ status: r.status, body: await r.json() }));
    const reason = (r: { status: number; body: { reason?: string } }) => [r.status, r.body.reason];

    // An index of its own list on CertNet that this server never handed out.
    const reserved = new Set((await prisma.vcStatusIndex.findMany({ where: { issuerName: ORG, listNumber: 1 } })).map((r) => r.idx));
    const free = [...Array(1000).keys()].find((i) => !reserved.has(i))!;
    const serial = newSerial();

    assert.deepEqual(reason(await post(serial, await sign(serial, { statusListId: `identra-${ORG}-1`, idx: free }))), [400, 'STATUS_NOT_ALLOCATED']);
    // Another organisation's list: not its DID controller's, so its status cannot even be read (the SDK's owner rule).
    const other = await credentials.allocateStatus('kiem-dinh-certnet');

    assert.ok('statusListId' in other);
    assert.deepEqual(reason(await post(serial, await sign(serial, { statusListId: other.statusListId, idx: other.idx }))), [400, 'STATUS_UNAVAILABLE']);

    const { n: _n, ...own } = await credentials.allocateStatus(ORG);

    assert.ok('statusListId' in own && own.statusListId === `identra-${ORG}-1` && own.idx < 1000);

    const stored = await post(serial, await sign(serial, own));

    assert.equal(stored.status, 201, JSON.stringify(stored.body));
    assert.equal((await prisma.productEvent.findUniqueOrThrow({ where: { id: stored.body.id } })).statusSource, 'certnet');

    // The same entry for another product: used once only.
    const second = newSerial();

    assert.deepEqual(reason(await post(second, await sign(second, own))), [400, 'STATUS_ALREADY_USED']);

    const revoke = await fetch(`http://127.0.0.1:${PORT}/v1/issuers/${ORG}/credentials/${stored.body.id}/status`, {
      method: 'POST',
      headers: { authorization: `Bearer ${PRODUCT_KEY}`, 'content-type': 'application/json' },
      body: JSON.stringify({ status: 'revoked' })
    }).then(async (r) => ({ status: r.status, body: await r.json() }));

    assert.deepEqual([revoke.status, revoke.body.status, revoke.body.certnet], [200, 'revoked', 'pending']);

    const listed = async () =>
      (await call('GET', `/v1/issuers/${ORG}/credentials?serial=${serial}`, { token: PRODUCT_KEY })).body.items.find((i: { id: string }) => i.id === stored.body.id);

    await until('confirmed in the listing', async () => (await listed())?.certnet === 'confirmed');
    assert.equal((await listed()).status, 'revoked');
    // The listing does not hand out the internal columns it reads.
    assert.ok(!('statusSource' in (await listed())) && !('statusListNumber' in (await listed())));
  });
});

describe('the DID verifier nha-tuyen-dung-certnet', () => {
  it('signs its requests with its DID: client_id decentralized_identifier:<did>, the session names it with its DID; a DPKI wallet presents to it', async () => {
    const holder = didWallet();
    const issued = await issue(holder.wallet, 'cn-sv002');
    const { created, session } = await present(holder.wallet, issued.credentialId, VERIFIER);

    assert.equal(new URL(created.qr).searchParams.get('client_id'), `decentralized_identifier:${didOf(VERIFIER)}`);
    assert.deepEqual(session.verifier, { name: 'Nhà Tuyển Dụng Mẫu CertNet (DEMO)', did: didOf(VERIFIER) });
    assert.equal(session.status, 'verified', JSON.stringify(session));

    // The X.509 verifier says it has no DID.
    const x509 = await call('POST', '/v1/verification/sessions', { body: { verifier: 'nha-tuyen-dung-mau', scenario: 'ung-tuyen' }, ip: uniqueIp() });

    assert.equal((await call('GET', `/v1/verification/sessions/${x509.body.id}`)).body.verifier.did, null);
  });

  it('is available only while the CertNet trust registry recognises it as a verifier (re-checked hourly)', async (t) => {
    const did = didOf(VERIFIER);
    const record = stub.trust.get(did)!;
    const create = () => call('POST', '/v1/verification/sessions', { body: { verifier: VERIFIER, scenario: 'ung-tuyen' }, ip: uniqueIp() });

    stub.trust.delete(did);
    verifierClock.advance(3601);
    try {
      assert.equal((await create()).status, 503);
      assert.equal((await health()).verifier.status, 'down');
    } finally {
      verifierClock.reset();
      stub.trust.set(did, record);
    }

    // Not built again before VERIFIER_RETRY_MS (30 s); with Date moved past it, recognised again.
    assert.equal((await create()).status, 503);
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 31_000 });
    try {
      assert.equal((await create()).status, 201);
    } finally {
      t.mock.timers.reset();
    }

    assert.equal((await health()).verifier.status, 'up');
  });
});

describe('CertNet status lists: no key text anywhere', () => {
  it('never in the logs, the stored errors or the health answer', async () => {
    const stored = (await prisma.certNetStatusJob.findMany({ select: { lastError: true } })).map((j) => j.lastError ?? '').join('\n');
    const healthText = JSON.stringify(await health());
    const text = [...logs, stored, healthText].join('\n');

    assert.ok(logs.length > 0 && logs.some((l) => /not done yet|failed, not retried/.test(l)), 'the worker did log');
    for (const org of [...DID_ORGS, VERIFIER]) {
      const words = accountText(org).trim().split(/\s+/);

      assert.ok(!text.includes(words.slice(0, 3).join(' ')), `${org}: key words in the logs`);
      assert.ok(!text.includes(accountText(org).trim()), org);
    }

    // Diplomas of the X.509 school are untouched by any of this.
    assert.equal(await prisma.vcIssuedCredential.count({ where: { issuerName: 'truong-mau', statusSource: 'certnet' } }), 0);
  });
});
