// statusLists `down` on a long-running server (production 05/12, build db95a22, up 2 weeks):
// lists are signed on demand only, so a list nobody asked for in 22 h holds a token that ends
// within 2 h, while the next request would get a freshly signed one. No database: the real
// status list service on memory storage, the demo PKI's status key, a clock moved by hand.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { createFileKeyStore, createMemoryStatusListStorage, createStatusListService, type StatusListService } from '@identra/sdk-server';
import { webCryptoRandom } from '@identra/sdk-core/webcrypto';
import { Prisma } from '@prisma/client';

import { STATUS_MONITOR, STATUS_PROBLEMS, vcProviders, withBoundedTokens, type Pki, type StatusMonitor } from '../src/vc/vc.providers';
import { testKeysDir } from './helpers';

const ISSUER = 'truong-mau';
const HOUR = 3600_000;

type Factory = (...args: unknown[]) => unknown;
const factory = (token: symbol) =>
  (vcProviders.find((p) => typeof p === 'object' && 'provide' in p && p.provide === token) as { useFactory: Factory }).useFactory;

function world() {
  let nowMs = Date.now();
  const clock = { now: () => new Date(nowMs) };
  const pki = {
    clock,
    issuers: [{ name: ISSUER }],
    unavailable: new Map(),
    issuerUri: (name: string) => `https://example.test/issuers/${name}`,
    keyStore: createFileKeyStore(testKeysDir()),
    random: webCryptoRandom
  } as unknown as Pki;
  const problems = factory(STATUS_PROBLEMS)() as Parameters<typeof withBoundedTokens>[2];
  const storage = createMemoryStatusListStorage();
  const inner = createStatusListService({ issuerUri: pki.issuerUri, keyStore: pki.keyStore, storage, random: webCryptoRandom, clock, onError: (r, i) => problems.report(i, r) });
  // The inner token() can be made to fail like Postgres going away.
  let failWith: Error | undefined;
  const flaky: StatusListService = { ...inner, token: (i, n) => (failWith ? Promise.reject(failWith) : inner.token(i, n)) };
  const statusLists = withBoundedTokens(flaky, pki, problems);
  const prisma = { vcStatusList: { findMany: async () => [{ issuerName: ISSUER, listNumber: 1 }] } };
  const monitor = factory(STATUS_MONITOR)(statusLists, problems, prisma, pki) as StatusMonitor;

  return {
    statusLists,
    monitor,
    advance: (ms: number) => void (nowMs += ms),
    nowS: () => nowMs / 1000,
    failWith: (e: Error | undefined) => void (failWith = e)
  };
}

const expOf = (jwt: string) => JSON.parse(Buffer.from(jwt.split('.')[1]!, 'base64url').toString()).exp as number;

describe('status list health on a long-running server', () => {
  it('a list nobody asked for in 23 h is not down: the monitor has it re-signed, as a verifier would', async () => {
    const w = world();
    await w.statusLists.allocate(ISSUER);
    const first = await w.statusLists.token(ISSUER, 1);
    assert.ok(first);
    assert.equal(await w.monitor.check(), 'up');

    w.advance(23 * HOUR);
    assert.equal(await w.monitor.check(), 'up', 'idle list reported down (the 05/12 alarm)');
    assert.ok(w.statusLists.current(ISSUER, 1)!.exp > w.nowS() + 2 * 3600, 'the held token was re-signed');

    // And what a verifier fetches then is a fresh token, never the old one.
    const served = await w.statusLists.token(ISSUER, 1);
    assert.notEqual(served, first);
    assert.ok(expOf(served!) > w.nowS() + 23 * 3600);
  });

  it('a held token past its exp is never served when signing fails; health is down', async () => {
    const w = world();
    await w.statusLists.allocate(ISSUER);
    const first = await w.statusLists.token(ISSUER, 1);
    assert.ok(first);

    w.advance(25 * HOUR);
    w.failWith(Object.assign(new Error('pool timeout'), { name: 'MaxRetriesPerRequestError' }));
    await assert.rejects(w.statusLists.token(ISSUER, 1), 'an expired status list was served');
    assert.equal(await w.monitor.check(), 'down');

    // Inside its exp the held token is still the fallback (the bounded wait's purpose).
    const w2 = world();
    await w2.statusLists.allocate(ISSUER);
    const held = await w2.statusLists.token(ISSUER, 1);
    w2.advance(2 * HOUR);
    w2.failWith(new Prisma.PrismaClientInitializationError('db down', '5'));
    assert.equal(await w2.statusLists.token(ISSUER, 1), held);
  });
});
