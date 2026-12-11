// The DID trust path (ADR-0020) end to end over real HTTP, against a stub CertNet gateway shaped
// like contract 0.2.0 (certnet-stub.ts): `npm run certnet:register` registers truong-mau-certnet's
// DID and recognition (non-custodial: Prepare, sign, broadcast, read back); that issuer issues a
// diploma through its portal to the SDK wallet; the hosted verifier accepts it on the DID path, with
// the issuer's name from the trust registry, and follows the trust registry, the gateway's outages
// and the status list; portal sessions of the two schools never reach each other's credentials.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it, type TestContext } from 'node:test';

import { base64UrlDecode, createCertNetDidResolver, createCertNetTrustRegistry, createMappedFetch, isCertNetDid, productStageVct, utf8Decode, VCT, VERIFIER_ROLE_TYPE } from '@identra/sdk-core';
import { ConfigService } from '@nestjs/config';
import { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';

import { appendProductEvent, type StatusListService } from '@identra/sdk-server';
import { createProductVerifier } from '@identra/sdk-client/product';

import { PrismaService } from '../src/infrastructure/prisma/prisma.service';
import { readAccount } from '../src/scripts/certnet-signer';
import { ProductEventsService } from '../src/vc/products';
import { ISSUERS, IssuerRegistry } from '../src/vc/issuers';
import { CLOCK, PKI, Pki, STATUS_LIST_SERVICE, vcProviders } from '../src/vc/vc.providers';
import { call, derOf, LOCAL, login, newOffer, newWallet, nodeFetch, ORIGIN, PORT } from './e2e-world';
import { CHAIN_ID, GATEWAY, NETWORK, startStubGateway, StubGateway } from './certnet-stub';
import { copiedKeysDir, createTestApp, portalPasswordOf, PROVISION_ENV, randomIp, TEST_REGISTRAR_PASSWORD, TEST_REGISTRAR_PASSWORD_CERTNET, uniqueIp } from './helpers';

const STUB_PORT = 47450;
const DID_ISSUER = 'truong-mau-certnet';
const DISPLAY_NAME = 'Trường Mẫu CertNet (DEMO)';
/** The DID product organisations (ADR-0020 addendum), each recognised for its own stage only, after the school in the script's order. */
const DID_PRODUCT_ORGS = [
  ['nha-san-xuat-certnet', 'san_xuat', 'Công ty Sản xuất Mẫu CertNet (DEMO)'],
  ['kiem-dinh-certnet', 'kiem_dinh', 'Trung tâm Kiểm định Mẫu CertNet (DEMO)'],
  ['phan-phoi-certnet', 'phan_phoi', 'Công ty Phân phối Mẫu CertNet (DEMO)']
] as const;
/** The DID verifier (addendum 2026-12-12), registered last by the script, recognised for the verifier role only. */
const DID_VERIFIER = 'nha-tuyen-dung-certnet';
const DPKI_ENV = { CERTNET_GATEWAY_URL: GATEWAY, CERTNET_NETWORK: NETWORK, CERTNET_GATEWAY_LOCAL_URL: `http://127.0.0.1:${STUB_PORT}`, CERTNET_CHAIN_ID: CHAIN_ID };
const SCRIPT = join(__dirname, '../src/scripts/certnet-register.js');
// CertNet's PUBLISHED localnet test wallet (2-test-vectors.md section 4): a well-known test mnemonic, not a secret.
const LOCALNET_TEST_MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const DID_CHECK_ORDER = [
  'structure', 'algorithm', 'did_resolution', 'signature', 'validity_time',
  'credential_type', 'issuer_trust', 'status', 'holder_binding', 'query'
];
const work = mkdtempSync(join(tmpdir(), 'identra-dpki-'));
const logs: string[] = [];
const capture = (message: unknown) => void logs.push(String(message));
const capturing = { log: capture, warn: capture, error: capture, debug: capture, verbose: capture };
let stub: StubGateway;
let app: NestExpressApplication;
let keys = '';
let firstRun: { code: number | null; out: string };
let firstRequests: string[] = [];

/** A key file (64 hex digits of a fresh secp256k1 key) with mode 600; its account. */
function accountFile(path: string) {
  const hex = randomBytes(32).toString('hex');

  writeFileSync(path, `${hex}\n`, { mode: 0o600 });

  return { path, hex, address: readAccount(hex).address };
}

/** The accrediting body's account, the one the stub lets write its trust registry. */
const ACCREDITOR = accountFile(join(work, 'accreditor.key'));

/** IDENTRA_KEYS_DIR with room for orgs/truong-mau-certnet, which certnet:register writes. */
const keysCopy = (name: string) => copiedKeysDir(join(work, name));

/**
 * The real command, as an operator runs it (asynchronously: the stub gateway lives in this process).
 * A single step (`did`, `recognise`) is run for DID_ISSUER only (`-- did truong-mau-certnet`), which
 * these tests are about; no step at all is every hosted DID organisation.
 */
function register(env: Record<string, string>, ...args: string[]): Promise<{ code: number | null; out: string }> {
  if (args.length === 1 && ['did', 'recognise'].includes(args[0]!)) args = [args[0]!, DID_ISSUER];
  const child = spawn(process.execPath, [SCRIPT, ...args], { env: { ...process.env, ...DPKI_ENV, CERTNET_ACCREDITOR_KEY_FILE: ACCREDITOR.path, ...env } });
  let out = '';

  child.stdout.on('data', (d: Buffer) => (out += d.toString()));
  child.stderr.on('data', (d: Buffer) => (out += d.toString()));

  return new Promise((resolve) => child.on('close', (code) => resolve({ code, out })));
}

const didFiles = (dir: string) => join(dir, 'orgs', DID_ISSUER);
const readDid = (dir: string) => JSON.parse(readFileSync(join(didFiles(dir), 'did.json'), 'utf8')) as { did: string; kid: string };
const did = () => readDid(keys).did;
const accountOf = (dir: string) => readAccount(readFileSync(join(didFiles(dir), 'certnet-account.key'), 'utf8'));
/** The DID the script chooses for a key: the first 16 bytes of its RFC 7638 thumbprint, hex. */
const didOfKey = (pem: string | Buffer) => {
  const { x, y } = createPublicKey(pem).export({ format: 'jwk' });

  return `did:certnet:${NETWORK}:${createHash('sha256').update(JSON.stringify({ crv: 'P-256', kty: 'EC', x, y })).digest().subarray(0, 16).toString('hex')}`;
};
const requestsSince = (seen: number) => stub.requests.slice(seen).map((q) => `${q.method} ${q.path.split('?')[0]}`);
/** An UnsignedTxResponse whose one message's value (the stub's UTF-8 JSON) is rewritten by `f`. */
const rewriteValue = (a: Record<string, unknown>, f: (v: Record<string, any>) => unknown) => {
  const m = (a.messages as Array<Record<string, string>>)[0]!;

  return { ...a, messages: [{ ...m, value: Buffer.from(JSON.stringify(f(JSON.parse(Buffer.from(m.value!, 'base64').toString())))).toString('base64') }] };
};
const ATTACKER_DID = 'did:certnet:local:00ff00ff00ff00ff00ff00ff00ff00ff';
const sentWrite = (seen: number) => requestsSince(seen).some((r) => r.startsWith('POST'));

before(async () => {
  stub = await startStubGateway(STUB_PORT);
  stub.accreditors.add(ACCREDITOR.address);
  keys = keysCopy('main');
  // Each write is first invisible to one read (a block not yet committed): the read-back retries.
  stub.readDelay = 1;
  firstRun = await register({ IDENTRA_KEYS_DIR: keys });
  stub.readDelay = 0;
  firstRequests = requestsSince(0);
  app = await createTestApp({ IDENTRA_KEYS_DIR: keys, ...DPKI_ENV });
  app.useLogger(capturing);
  await app.listen(PORT, '127.0.0.1');
  execFileSync(process.execPath, [join(__dirname, '../src/scripts/demo-provision.js')], { env: { ...process.env, ...PROVISION_ENV }, stdio: 'pipe' });
});

after(async () => {
  await app?.close();
  await stub?.close();
  rmSync(work, { recursive: true, force: true });
});

describe('npm run certnet:register', () => {
  it('creates the DID key and the account key (mode 600, never printed), the DID (Prepare, sign, broadcast, read back) and the recognition signed by the accreditor', () => {
    assert.equal(firstRun.code, 0, firstRun.out);

    const keyPath = join(didFiles(keys), 'did.key.pem');
    const accountPath = join(didFiles(keys), 'certnet-account.key');
    const { did: registered, kid } = readDid(keys);
    const publicJwk = createPublicKey(readFileSync(keyPath)).export({ format: 'jwk' });
    const account = accountOf(keys);
    const enc = encodeURIComponent(registered);

    assert.equal(statSync(keyPath).mode & 0o777, 0o600);
    assert.equal(statSync(accountPath).mode & 0o777, 0o600);
    assert.equal(readFileSync(accountPath, 'utf8').trim().split(' ').length, 24, 'a new 24-word mnemonic');
    assert.ok(isCertNetDid(registered, 'local'));
    assert.equal(registered, didOfKey(readFileSync(keyPath)));
    assert.equal(kid, `${registered}#key-1`);
    assert.deepEqual((stub.dids.get(registered)!.verificationMethod as Array<{ publicKeyJwk: unknown }>)[0]!.publicKeyJwk, { kty: 'EC', crv: 'P-256', x: publicJwk.x, y: publicJwk.y });
    assert.equal(stub.controllers.get(registered), account.address);
    assert.deepEqual(stub.trust.get(registered), {
      issuerDid: registered, displayName: DISPLAY_NAME, recognition: 'recognized', reason: null, scopes: ['education'], vcTypes: [VCT.diploma], accreditedBy: ACCREDITOR.address
    });
    const sequenceOf = (e: string) => [
      `GET /v1/dids/${e}`, 'POST /v1/dids', 'POST /v1/tx/broadcast', `GET /v1/dids/${e}`, `GET /v1/dids/${e}`,
      `GET /v1/trust-registry/issuers/${e}`, 'POST /v1/trust-registry/issuers', 'POST /v1/tx/broadcast',
      `GET /v1/trust-registry/issuers/${e}`, `GET /v1/trust-registry/issuers/${e}`, `GET /v1/trust-registry/issuers/${e}`
    ];
    const productDids = DID_PRODUCT_ORGS.map(([org]) => (JSON.parse(readFileSync(join(keys, 'orgs', org, 'did.json'), 'utf8')) as { did: string }).did);
    const verifierDid = (JSON.parse(readFileSync(join(keys, 'orgs', DID_VERIFIER, 'did.json'), 'utf8')) as { did: string }).did;

    // The school first, then the three product organisations, then the DID verifier, each the same way.
    assert.deepEqual(firstRequests, [enc, ...productDids.map(encodeURIComponent), encodeURIComponent(verifierDid)].flatMap(sequenceOf));
    // The verifier's key signs requests: in authentication only. The issuers' sign credentials: assertionMethod only.
    const verifierDoc = stub.dids.get(verifierDid)!;

    assert.deepEqual([verifierDoc.authentication, verifierDoc.assertionMethod], [[`${verifierDid}#key-1`], []]);
    assert.deepEqual([stub.dids.get(registered)!.authentication, stub.dids.get(registered)!.assertionMethod], [[], [`${registered}#key-1`]]);
    assert.deepEqual(stub.trust.get(verifierDid), {
      issuerDid: verifierDid, displayName: 'Nhà Tuyển Dụng Mẫu CertNet (DEMO)', recognition: 'recognized', reason: null, scopes: ['verification'], vcTypes: [VERIFIER_ROLE_TYPE], accreditedBy: ACCREDITOR.address
    });
    assert.match(firstRun.out, /nha-tuyen-dung-certnet: .*the trust registry says: recognised for the verifier role, shown as "Nhà Tuyển Dụng Mẫu CertNet \(DEMO\)"/);
    // Each product organisation is recognised for exactly its own stage's type, under the name of hosted-issuers.ts.
    for (const [i, [, congDoan, name]] of DID_PRODUCT_ORGS.entries()) {
      assert.deepEqual(stub.trust.get(productDids[i]!), {
        issuerDid: productDids[i], displayName: name, recognition: 'recognized', reason: null, scopes: ['supply-chain'], vcTypes: [productStageVct(congDoan)], accreditedBy: ACCREDITOR.address
      });
      assert.match(firstRun.out, new RegExp(`the trust registry says: recognised for product events of stage ${congDoan}`));
    }
    assert.equal(new Set([registered, ...productDids, verifierDid]).size, 5, 'five keys, five DIDs');

    // Addresses only: no key, no mnemonic word sequence, no accreditor key.
    const mnemonic = readFileSync(accountPath, 'utf8').trim();

    assert.ok(!/PRIVATE KEY|BEGIN/.test(firstRun.out) && !firstRun.out.includes(mnemonic.split(' ').slice(0, 3).join(' ')) && !firstRun.out.includes(ACCREDITOR.hex), firstRun.out);
    assert.ok(firstRun.out.includes(account.address) && firstRun.out.includes(ACCREDITOR.address), firstRun.out);
    assert.match(firstRun.out, /the trust registry says: recognised for diplomas, shown as "Trường Mẫu CertNet \(DEMO\)" beside the DID/);
  });

  it('a second run changes nothing and sends no write: same keys, same DID, the record is already there', async () => {
    const files = ['did.key.pem', 'certnet-account.key', 'did.json'];
    const before = files.map((f) => readFileSync(join(didFiles(keys), f)));
    const seen = stub.requests.length;
    const again = await register({ IDENTRA_KEYS_DIR: keys });

    assert.equal(again.code, 0, again.out);
    assert.deepEqual(files.map((f) => readFileSync(join(didFiles(keys), f))), before);
    assert.equal(sentWrite(seen), false);
    assert.match(again.out, /already registered/);
    assert.match(again.out, /already in the trust registry; the trust registry says: recognised for diplomas/);
  });

  it('an existing account is used as it is: the localnet test wallet placed in certnet-account.key controls the DID', async () => {
    const dir = keysCopy('existing-account');

    mkdirSync(didFiles(dir), { mode: 0o700 });
    writeFileSync(join(didFiles(dir), 'certnet-account.key'), `${LOCALNET_TEST_MNEMONIC}\n`, { mode: 0o600 });
    const r = await register({ IDENTRA_KEYS_DIR: dir }, 'did');

    assert.equal(r.code, 0, r.out);
    assert.equal(stub.controllers.get(readDid(dir).did), 'certnet19rl4cm2hmr8afy4kldpxz3fka4jguq0a5dwu2p');
    assert.ok(!r.out.includes('abandon'), r.out);
    assert.equal(readFileSync(join(didFiles(dir), 'certnet-account.key'), 'utf8'), `${LOCALNET_TEST_MNEMONIC}\n`);
  });

  it('writes no did.json when the document read back does not hold exactly our key, or another account controls it (exit 3); a rerun with an honest gateway finds the DID and sends nothing', async (t) => {
    t.after(() => (stub.tamperRead = undefined));
    const other = { kty: 'EC', crv: 'P-256', x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU', y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0' };
    type Read = { did: string; document: { id: string; verificationMethod: Array<Record<string, unknown>>; assertionMethod: string[] }; metadata: Record<string, unknown> };
    const doc = (a: Read, change: Partial<Read['document']> & Record<string, unknown>) => ({ ...a, document: { ...a.document, ...change } });
    const tampers: Array<[string, (a: Read) => unknown, RegExp]> = [
      ['another key', (a) => doc(a, { verificationMethod: [{ ...a.document.verificationMethod[0], publicKeyJwk: other }] }), /does not hold exactly this key/],
      ['a second key', (a) => doc(a, { verificationMethod: [...a.document.verificationMethod, { id: `${a.did}#key-2`, type: 'JsonWebKey2020', controller: a.did, publicKeyJwk: other }] }), /does not hold exactly this key/],
      ['not in assertionMethod', (a) => doc(a, { assertionMethod: [] }), /does not hold exactly this key/],
      ['another key in assertionMethod', (a) => doc(a, { assertionMethod: [...a.document.assertionMethod, `${a.did}#key-2`] }), /does not hold exactly this key/],
      ['another fragment', (a) => doc(a, { verificationMethod: [{ ...a.document.verificationMethod[0], id: `${a.did}#key-9` }] }), /does not hold exactly this key/],
      ['another method controller', (a) => doc(a, { verificationMethod: [{ ...a.document.verificationMethod[0], controller: 'did:certnet:local:other' }] }), /does not hold exactly this key/],
      ['another document id', (a) => doc(a, { id: 'did:certnet:local:other' }), /does not hold exactly this key/],
      ['another DID answered', (a) => ({ ...a, did: 'did:certnet:local:other' }), /does not hold exactly this key/],
      ['no document', (a) => ({ did: a.did }), /does not hold exactly this key/],
      ['the private member d', (a) => doc(a, { verificationMethod: [{ ...a.document.verificationMethod[0], publicKeyJwk: { ...(a.document.verificationMethod[0]!.publicKeyJwk as object), d: 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI' } }] }), /does not hold exactly this key/],
      ['a point off the curve', (a) => doc(a, { verificationMethod: [{ ...a.document.verificationMethod[0], publicKeyJwk: { ...(a.document.verificationMethod[0]!.publicKeyJwk as object), y: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' } }] }), /does not hold exactly this key/],
      ['another network throughout', (a) => JSON.parse(JSON.stringify(a).replaceAll(':local:', ':testnet:')), /does not hold exactly this key/],
      ['controlled by another account', (a) => ({ ...a, metadata: { ...a.metadata, controllerAddress: ACCREDITOR.address } }), /is controlled by another account than certnet1/],
      ['deactivated', (a) => ({ ...a, metadata: { ...a.metadata, deactivated: true } }), /is deactivated/],
      ['document deactivated', (a) => doc(a, { deactivated: true }), /is deactivated/]
    ];

    for (const [i, [name, tamper, message]] of tampers.entries()) {
      const dir = keysCopy(`tamper-${i}`);

      stub.tamperRead = tamper as (a: Record<string, unknown>) => unknown;
      const r = await register({ IDENTRA_KEYS_DIR: dir }, 'did');

      assert.equal(r.code, 3, `${name}: ${r.out}`);
      assert.match(r.out, message, name);
      assert.match(r.out, /did\.json was not written/, name);
      assert.deepEqual(readdirSync(didFiles(dir)).sort(), ['certnet-account.key', 'did.key.pem'], name);
    }

    // The same directory again, with an honest gateway: the DID created before is found, it is ours, nothing is sent.
    const dir = join(work, 'tamper-0');
    const key = readFileSync(join(didFiles(dir), 'did.key.pem'));
    const seen = stub.requests.length;

    stub.tamperRead = undefined;
    const rerun = await register({ IDENTRA_KEYS_DIR: dir }, 'did');

    assert.equal(rerun.code, 0, rerun.out);
    assert.equal(sentWrite(seen), false, 'no second DID');
    assert.match(rerun.out, /already on CertNet; checking it is ours/);
    assert.deepEqual(readFileSync(join(didFiles(dir), 'did.key.pem')), key);
    assert.equal(readDid(dir).did, didOfKey(key));
  });

  it('a DID of our key already controlled by another account is refused before any write (exit 3)', async () => {
    const dir = keysCopy('taken');
    const pem = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' });
    const taken = didOfKey(pem);

    mkdirSync(didFiles(dir), { mode: 0o700 });
    writeFileSync(join(didFiles(dir), 'did.key.pem'), pem, { mode: 0o600 });
    stub.dids.set(taken, { id: taken, verificationMethod: [{ id: `${taken}#key-1`, type: 'JsonWebKey2020', controller: taken, publicKeyJwk: createPublicKey(pem).export({ format: 'jwk' }) }], assertionMethod: [`${taken}#key-1`] });
    stub.controllers.set(taken, ACCREDITOR.address);
    const seen = stub.requests.length;
    const r = await register({ IDENTRA_KEYS_DIR: dir }, 'did');

    assert.equal(r.code, 3, r.out);
    assert.match(r.out, /is controlled by another account/);
    assert.equal(sentWrite(seen), false);
    assert.ok(!existsSync(join(didFiles(dir), 'did.json')));
  });

  it('a transaction it cannot sign is never signed or sent (exit 2): a message not in Any form, another signerAddress, another mode, no message, a number for a string', async (t) => {
    t.after(() => (stub.tamperPrepare = undefined));
    const firstMessage = (a: Record<string, unknown>) => (a.messages as Array<Record<string, unknown>>)[0]!;
    const cases: Array<[string, (a: Record<string, unknown>) => unknown, RegExp]> = [
      ['an amino-style message', (a) => ({ ...a, messages: [{ type: 'certnet/MsgCreateDid', value: { signer: a.signerAddress } }] }), /not in protobuf-Any JSON form.*CertNet's protobuf message definitions/],
      ['a JSON value', (a) => ({ ...a, messages: [{ ...firstMessage(a), value: { signer: a.signerAddress } }] }), /not in protobuf-Any JSON form/],
      // The @type JSON form is signed for CertNet's own message types since the testnet signer (certnet-signer.ts); the stub's is not one.
      ['an @type message', (a) => ({ ...a, messages: [{ '@type': firstMessage(a).typeUrl, signer: a.signerAddress }] }), /has @type "\/stub\.certnet\.did\.v1\.MsgCreateDid", which this signer has no field numbers for/],
      ['another signerAddress', (a) => ({ ...a, signerAddress: ACCREDITOR.address }), /signerAddress is not this account/],
      ['mode', (a) => ({ ...a, mode: 'custodial' }), /mode is not non_custodial/],
      ['no message', (a) => ({ ...a, messages: [] }), /no message/],
      ['accountNumber as a number', (a) => ({ ...a, accountNumber: Number(a.accountNumber) }), /accountNumber is not a uint64 decimal string/],
      // Not what the script asked for (a malicious or compromised gateway).
      ['an extra message', (a) => ({ ...a, messages: [firstMessage(a), { ...firstMessage(a), typeUrl: '/cosmos.bank.v1beta1.MsgSend' }] }), /2 messages; exactly one \(MsgCreateDid\)/],
      ['a bank send instead', (a) => ({ ...a, messages: [{ ...firstMessage(a), typeUrl: '/cosmos.bank.v1beta1.MsgSend' }] }), /is not CertNet's MsgCreateDid/],
      ['a look-alike package', (a) => ({ ...a, messages: [{ ...firstMessage(a), typeUrl: '/evilcertnet.x.MsgCreateDid' }] }), /is not CertNet's MsgCreateDid/],
      ['a look-alike name', (a) => ({ ...a, messages: [{ ...firstMessage(a), typeUrl: '/certnet.x.MsgCreateDidX' }] }), /is not CertNet's MsgCreateDid/],
      ['another chain', (a) => ({ ...a, chainId: 'certnet-mainnet-1' }), /chainId "certnet-mainnet-1" is not the configured CERTNET_CHAIN_ID/],
      ['bytes without the DID', (a) => ({ ...a, messages: [{ ...firstMessage(a), value: Buffer.from(Buffer.from(firstMessage(a).value as string, 'base64').toString().replace(/did:certnet:local:[0-9a-f]+/g, 'did:certnet:local:00')).toString('base64') }] }), /MsgCreateDid message does not contain did:certnet:local:/],
      ['gas over the cap', (a) => ({ ...a, fee: { amount: [{ denom: 'ucert', amount: '500' }], gas: '2000001' } }), /fee.gas 2000001 is over the cap 2000000/],
      ['a fee over the cap', (a) => ({ ...a, fee: { amount: [{ denom: 'ucert', amount: '1000001' }], gas: '200000' } }), /the fee is over the cap 1000000/],
      ['an attacker key beside our DID and address', (a) => rewriteValue(a, (v) => ({ ...v, verificationMethods: [{ ...v.verificationMethods[0], publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY', y: 'T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU' } }] })), /MsgCreateDid message does not contain /],
      ['our key plus a method of another DID', (a) => rewriteValue(a, (v) => ({ ...v, verificationMethods: [...v.verificationMethods, { ...v.verificationMethods[0], controller: `${ATTACKER_DID}#key-1` }] })), /MsgCreateDid message names another DID than did:certnet:local:/],
      ['a look-alike longer DID beside ours', (a) => rewriteValue(a, (v) => ({ ...v, controller: `${v.did}0` })), /names another DID/],
      ['two fee coins', (a) => ({ ...a, fee: { amount: [{ denom: 'ucert', amount: '500' }, { denom: 'uatom', amount: '1' }], gas: '200000' } }), /the fee has 2 coins/]
    ];

    for (const [name, tamper, message] of cases) {
      const dir = keysCopy(`unsignable-${cases.findIndex(([n]) => n === name)}`);

      stub.tamperPrepare = tamper as (a: Record<string, unknown>) => unknown;
      const seen = stub.requests.length;
      const r = await register({ IDENTRA_KEYS_DIR: dir }, 'did');

      assert.equal(r.code, 2, `${name}: ${r.out}`);
      assert.match(r.out, message, name);
      assert.match(r.out, /is not signed: .*nothing was sent/, name);
      assert.ok(!requestsSince(seen).includes('POST /v1/tx/broadcast'), `${name}: nothing broadcast`);
      assert.ok(!existsSync(join(didFiles(dir), 'did.json')), name);
    }
  });

  it('without CERTNET_CHAIN_ID nothing is signed (exit 1, nothing written to CertNet); a malformed one is refused before any request', async () => {
    const dir = keysCopy('no-chain-id');
    let seen = stub.requests.length;
    const r = await register({ IDENTRA_KEYS_DIR: dir, CERTNET_CHAIN_ID: '' }, 'did');

    assert.deepEqual([r.code, /set CERTNET_CHAIN_ID .*before anything is signed/.test(r.out)], [1, true], r.out);
    assert.equal(sentWrite(seen), false);
    assert.ok(!existsSync(join(didFiles(dir), 'did.json')));

    seen = stub.requests.length;
    const bad = await register({ IDENTRA_KEYS_DIR: dir, CERTNET_CHAIN_ID: 'certnet local' }, 'did');

    assert.deepEqual([bad.code, /CERTNET_CHAIN_ID is not a chain id/.test(bad.out)], [1, true], bad.out);
    assert.equal(stub.requests.length, seen);
  });

  it('the gateway\'s refusals are named for the operator (exit 2), and a broadcast the chain did not accept (code ≠ 0) writes nothing', async (t) => {
    t.after(() => {
      stub.mode = 'ok';
      stub.prepareError = undefined;
      stub.broadcastError = undefined;
      stub.broadcastCode = undefined;
    });
    const fresh = keysCopy('errors');
    const files = () => readdirSync(didFiles(fresh)).sort();
    const cases: Array<['prepareError' | 'broadcastError', number, string, RegExp]> = [
      ['prepareError', 403, 'UNAUTHORIZED', /POST \/v1\/dids: refused \(403 UNAUTHORIZED\): this account \(certnet1\w+\) is not allowed to create this DID/],
      ['prepareError', 422, 'INVALID_PARAMETER', /POST \/v1\/dids: answered HTTP 422 INVALID_PARAMETER/],
      ['prepareError', 429, 'RATE_LIMITED', /POST \/v1\/dids: the gateway is rate limiting \(429\)/],
      ['prepareError', 503, 'CHAIN_UNAVAILABLE', /POST \/v1\/dids: CertNet is unavailable \(503 CHAIN_UNAVAILABLE\)/],
      ['broadcastError', 403, 'UNAUTHORIZED', /POST \/v1\/tx\/broadcast: refused \(403 UNAUTHORIZED\): this account \(certnet1\w+\) is not allowed to create this DID/],
      ['broadcastError', 409, 'TX_REJECTED', /POST \/v1\/tx\/broadcast: refused \(409 TX_REJECTED\): most likely the account's sequence moved/],
      ['broadcastError', 409, 'DID_ALREADY_EXISTS', /POST \/v1\/tx\/broadcast: refused \(409 DID_ALREADY_EXISTS\): it already exists on CertNet/],
      ['broadcastError', 429, 'RATE_LIMITED', /POST \/v1\/tx\/broadcast: the gateway is rate limiting/],
      ['broadcastError', 503, 'CHAIN_UNAVAILABLE', /POST \/v1\/tx\/broadcast: CertNet is unavailable/]
    ];

    for (const [knob, status, code, message] of cases) {
      stub[knob] = [status, code];
      const r = await register({ IDENTRA_KEYS_DIR: fresh }, 'did');

      stub[knob] = undefined;
      assert.deepEqual([r.code, message.test(r.out)], [2, true], `${knob} ${status} ${code}: ${r.out}`);
    }

    stub.broadcastCode = 5;
    const failed = await register({ IDENTRA_KEYS_DIR: fresh }, 'did');

    assert.deepEqual([failed.code, /the chain did not accept the transaction \(code 5\)/.test(failed.out)], [2, true], failed.out);
    stub.broadcastCode = undefined;

    stub.mode = 'reset';
    assert.match((await register({ IDENTRA_KEYS_DIR: fresh }, 'did')).out, /the gateway did not answer/);
    stub.mode = 'ok';
    assert.deepEqual(files(), ['certnet-account.key', 'did.key.pem']);
  });

  it('a write that never becomes readable stops after the bounded read-back (exit 2, no did.json)', async (t) => {
    t.after(() => (stub.readDelay = 0));
    const dir = keysCopy('never-visible');

    stub.readDelay = 1000;
    const r = await register({ IDENTRA_KEYS_DIR: dir }, 'did');

    assert.deepEqual([r.code, /still not found 8 s after the broadcast/.test(r.out)], [2, true], r.out);
    assert.ok(!existsSync(join(didFiles(dir), 'did.json')));
  });

  it('clear refusals: a did.json without its key, DPKI off, an unknown step (exit 1); help names the Any-form limit', async () => {
    // A DID registered elsewhere without its key here: never a new key for it.
    const orphan = keysCopy('orphan');

    mkdirSync(didFiles(orphan), { mode: 0o700 });
    writeFileSync(join(didFiles(orphan), 'did.json'), JSON.stringify(readDid(keys)));
    const r = await register({ IDENTRA_KEYS_DIR: orphan });

    assert.deepEqual([r.code, /did\.json exists without did\.key\.pem/.test(r.out)], [1, true], r.out);
    assert.ok(!existsSync(join(didFiles(orphan), 'did.key.pem')));

    const off = await register({ IDENTRA_KEYS_DIR: keysCopy('off'), CERTNET_GATEWAY_URL: '', CERTNET_NETWORK: '', CERTNET_GATEWAY_LOCAL_URL: '' });

    assert.deepEqual([off.code, /DPKI is not configured/.test(off.out)], [1, true], off.out);
    assert.equal((await register({ IDENTRA_KEYS_DIR: keys }, 'everything')).code, 1);

    const help = await register({ IDENTRA_KEYS_DIR: keys }, 'help');

    assert.equal(help.code, 0);
    assert.match(help.out, /protobuf-Any JSON form.*CertNet's protobuf message definitions/s);
  });

  it('recognise is a step of its own: it needs only did.json and the accreditor\'s key file, and writes only the registry record', async () => {
    const body = { ...stub.trust.get(did())! };
    const dir = keysCopy('recognise');
    const enc = encodeURIComponent(did());

    mkdirSync(didFiles(dir), { mode: 0o700 });
    writeFileSync(join(didFiles(dir), 'did.json'), JSON.stringify(readDid(keys)));
    stub.trust.delete(did());
    const seen = stub.requests.length;
    const r = await register({ IDENTRA_KEYS_DIR: dir }, 'recognise');

    assert.equal(r.code, 0, r.out);
    assert.deepEqual(requestsSince(seen), [
      `GET /v1/trust-registry/issuers/${enc}`, 'POST /v1/trust-registry/issuers', 'POST /v1/tx/broadcast',
      `GET /v1/trust-registry/issuers/${enc}`, `GET /v1/trust-registry/issuers/${enc}`
    ]);
    assert.deepEqual(readdirSync(didFiles(dir)), ['did.json']);
    assert.deepEqual(stub.trust.get(did()), body);
  });
});

describe('npm run certnet:register: local checks and the answer, before and after anything is sent', () => {
  let n = 0;
  const fresh = () => {
    const dir = keysCopy(`local-${n++}`);

    mkdirSync(didFiles(dir), { mode: 0o700 });

    return dir;
  };
  const pkcs8 = () => generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' });

  it('every local precondition is checked before anything is sent (no orphan DID): exit 1, no request, no did.json', async () => {
    const cases: Array<[string, (org: string, dir: string) => void, RegExp]> = [
      ['organisation directory writable by group', (org) => chmodSync(org, 0o770), /writable by group or others/],
      ['organisation directory writable by others', (org) => chmodSync(org, 0o703), /writable by group or others/],
      ['organisation directory is a link', (org, dir) => {
        rmSync(org, { recursive: true });
        mkdirSync(join(dir, 'elsewhere'), { mode: 0o700 });
        symlinkSync(join(dir, 'elsewhere'), org);
      }, /is a symbolic link/],
      ['did.json is a dangling link', (org) => symlinkSync(join(org, 'nowhere.json'), join(org, 'did.json')), /did\.json must be a regular file/],
      ['did.json is a link to a file', (org, dir) => {
        writeFileSync(join(dir, 'other.json'), JSON.stringify(readDid(keys)));
        symlinkSync(join(dir, 'other.json'), join(org, 'did.json'));
      }, /did\.json must be a regular file/],
      ['an X.509 issuing key (a dangling link)', (org) => symlinkSync(join(org, 'nowhere.pem'), join(org, 'vc.key.pem')), /holds X\.509 issuing files/],
      ['an X.509 issuing chain', (org) => writeFileSync(join(org, 'status.chain.pem'), 'x'), /holds X\.509 issuing files/],
      ['an existing key that is not PKCS#8 (SEC1)', (org) => {
        const sec1 = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'sec1', format: 'pem' });

        writeFileSync(join(org, 'did.key.pem'), sec1, { mode: 0o600 });
      }, /not a single PKCS#8 PEM private key/],
      ['an existing key with mode 644 (did.json present)', (org) => {
        writeFileSync(join(org, 'did.key.pem'), pkcs8(), { mode: 0o644 });
        chmodSync(join(org, 'did.key.pem'), 0o644);
        writeFileSync(join(org, 'did.json'), JSON.stringify(readDid(keys)));
      }, /did\.key\.pem must be a regular file with mode 600/],
      ['an existing key that is a link', (org, dir) => {
        writeFileSync(join(dir, 'key.pem'), pkcs8(), { mode: 0o600 });
        symlinkSync(join(dir, 'key.pem'), join(org, 'did.key.pem'));
      }, /did\.key\.pem must be a regular file with mode 600/],
      ['an account key with mode 644', (org) => {
        accountFile(join(org, 'certnet-account.key'));
        chmodSync(join(org, 'certnet-account.key'), 0o644);
      }, /certnet-account\.key must be a regular file with mode 600/],
      ['an account key with mode 640 (did.json present)', (org) => {
        writeFileSync(join(org, 'did.key.pem'), pkcs8(), { mode: 0o600 });
        writeFileSync(join(org, 'did.json'), JSON.stringify(readDid(keys)));
        accountFile(join(org, 'certnet-account.key'));
        chmodSync(join(org, 'certnet-account.key'), 0o640);
      }, /certnet-account\.key must be a regular file with mode 600/],
      ['an account key that is a link', (org, dir) => {
        accountFile(join(dir, 'account.key'));
        symlinkSync(join(dir, 'account.key'), join(org, 'certnet-account.key'));
      }, /certnet-account\.key must be a regular file with mode 600/],
      ['an account key that holds no key', (org) => writeFileSync(join(org, 'certnet-account.key'), 'correct horse battery staple\n', { mode: 0o600 }), /holds neither a BIP-39 mnemonic nor a 64-hex-digit secp256k1 key/]
    ];

    for (const [name, prepare, message] of cases) {
      const dir = fresh();
      const org = didFiles(dir);

      prepare(org, dir);
      const hadJson = existsSync(join(org, 'did.json'));
      const seen = stub.requests.length;
      const r = await register({ IDENTRA_KEYS_DIR: dir }, 'did');

      assert.equal(r.code, 1, `${name}: ${r.out}`);
      assert.match(r.out, message, name);
      assert.equal(stub.requests.length, seen, `${name}: nothing sent`);
      assert.ok(!r.out.includes('horse battery'), `${name}: the file's content is never printed`);
      if (!hadJson) assert.ok(!existsSync(join(org, 'did.json')), name);
    }
  });

  it('an existing key is never replaced: the key placed before the first run is the one registered, and the file keeps mode 600', async () => {
    const dir = fresh();
    const keyPath = join(didFiles(dir), 'did.key.pem');
    const key = pkcs8();

    writeFileSync(keyPath, key, { mode: 0o600 });
    const r = await register({ IDENTRA_KEYS_DIR: dir }, 'did');

    assert.equal(r.code, 0, r.out);
    assert.ok(!/generated orgs\/truong-mau-certnet\/did\.key\.pem/.test(r.out), r.out);
    assert.equal(readFileSync(keyPath, 'utf8'), key);
    assert.equal(statSync(keyPath).mode & 0o777, 0o600);
    assert.equal(
      (stub.dids.get(readDid(dir).did)!.verificationMethod as Array<{ publicKeyJwk: { x: string } }>)[0]!.publicKeyJwk.x,
      createPublicKey(key).export({ format: 'jwk' }).x
    );
  });

  it('CERTNET_GATEWAY_LOCAL_URL is refused in production, also by IDENTRA_DEPLOYMENT alone, and so is the local network: nothing sent', async () => {
    const seen = stub.requests.length;

    for (const [env, message] of [
      [{ IDENTRA_DEPLOYMENT: 'production' }, /CERTNET_GATEWAY_LOCAL_URL is for development and tests only/],
      [{ NODE_ENV: 'production' }, /CERTNET_GATEWAY_LOCAL_URL is for development and tests only/],
      [{ IDENTRA_DEPLOYMENT: 'production', CERTNET_GATEWAY_LOCAL_URL: '' }, /CERTNET_NETWORK=local is refused in production/]
    ] as const) {
      const r = await register({ IDENTRA_KEYS_DIR: fresh(), ...env });

      assert.deepEqual([r.code, message.test(r.out)], [1, true], `${JSON.stringify(env)}: ${r.out}`);
    }

    assert.equal(stub.requests.length, seen);
  });

  it('production is not matched exactly: an unrecognised NODE_ENV or IDENTRA_DEPLOYMENT is refused, never read as development (nothing sent)', async () => {
    const seen = stub.requests.length;

    for (const env of <Array<Record<string, string>>>[
      { NODE_ENV: 'Production' }, { NODE_ENV: ' production ' }, { NODE_ENV: 'PRODUCTION' }, { NODE_ENV: '' },
      { IDENTRA_DEPLOYMENT: 'Production' }, { IDENTRA_DEPLOYMENT: ' production ' }, { IDENTRA_DEPLOYMENT: 'PRODUCTION' }
    ]) {
      // The local network and the plain-http local URL, which only development may use.
      const r = await register({ IDENTRA_KEYS_DIR: fresh(), ...env });

      assert.deepEqual([r.code, /must be (development, test or production|production or unset)/.test(r.out)], [1, true], `${JSON.stringify(env)}: ${r.out}`);
    }

    assert.equal(stub.requests.length, seen);
  });

  it('a directory that cannot be written is refused before any request (no orphan DID): exit 1, nothing sent', { skip: process.getuid?.() === 0 && 'running as root: file modes do not restrict root, the check could not be exercised' }, async (t) => {
    // The orphan case (key present, did.json still to write) and the first run (no key either).
    for (const [name, withKey] of [['key present', true], ['no key', false]] as const) {
      const dir = fresh();
      const org = didFiles(dir);

      if (withKey) writeFileSync(join(org, 'did.key.pem'), pkcs8(), { mode: 0o600 });
      chmodSync(org, 0o500);
      t.after(() => chmodSync(org, 0o700));
      const seen = stub.requests.length;
      const r = await register({ IDENTRA_KEYS_DIR: dir }, 'did');

      assert.equal(r.code, 1, `${name}: ${r.out}`);
      assert.match(r.out, /is not writable/, name);
      assert.equal(stub.requests.length, seen, `${name}: nothing sent`);
      assert.ok(!existsSync(join(org, 'did.json')), name);
    }

    // Both files present: nothing is written, so a read-only directory (the production mount) is fine.
    const dir = fresh();
    const org = didFiles(dir);

    copyFileSync(join(didFiles(keys), 'did.key.pem'), join(org, 'did.key.pem'));
    copyFileSync(join(didFiles(keys), 'did.json'), join(org, 'did.json'));
    chmodSync(org, 0o500);
    t.after(() => chmodSync(org, 0o700));
    const r = await register({ IDENTRA_KEYS_DIR: dir }, 'did');

    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /already registered/);
  });

  it('a directory that can be written but not searched is refused before any request: nothing sent, nothing created', { skip: process.getuid?.() === 0 && 'running as root: file modes do not restrict root, the check could not be exercised' }, async (t) => {
    const dir = fresh();
    const org = didFiles(dir);

    chmodSync(org, 0o600); // read and write, no search (x): files in it cannot be created or looked up
    t.after(() => chmodSync(org, 0o700));
    const seen = stub.requests.length;
    const r = await register({ IDENTRA_KEYS_DIR: dir }, 'did');

    // Not the W_OK | X_OK check: checkOrgDir (lstat of the files inside) fails first with EACCES, exit 2.
    // Either way the script must stop here, so the test only pins the outcome.
    assert.notEqual(r.code, 0, r.out);
    assert.match(r.out, /EACCES|is not writable/);
    assert.equal(stub.requests.length, seen, 'nothing sent');
    chmodSync(org, 0o700);
    assert.deepEqual(readdirSync(org), [], 'no key, no did.json');
  });
});

describe('npm run certnet:register -- recognise: the accreditor, test deployments only, and the record read back', () => {
  let n = 0;
  const dir = () => {
    const d = keysCopy(`recognise-readback-${n++}`);

    mkdirSync(didFiles(d), { recursive: true, mode: 0o700 });
    writeFileSync(join(didFiles(d), 'did.json'), JSON.stringify(readDid(keys)));

    return d;
  };
  const record = (over: Record<string, unknown>) => ({ issuerDid: did(), displayName: DISPLAY_NAME, recognition: 'recognized', reason: null, scopes: ['education'], vcTypes: [VCT.diploma], ...over });

  it('an existing record that is rejected, unrecognized, or lacks the diploma type exits 4 and says what the registry says; recognised exits 0; nothing is written', async (t) => {
    const original = stub.trust.get(did())!;

    t.after(() => stub.trust.set(did(), original));

    const cases: Array<[string, Record<string, unknown>, number, RegExp]> = [
      ['rejected', record({ recognition: 'rejected' }), 4, /rejected in the CertNet trust registry.*accrediting body must correct the record/s],
      ['unrecognized', record({ recognition: 'unrecognized' }), 4, /not recognised by the CertNet trust registry for this type or time.*accrediting body must correct the record/s],
      ['no diploma type (the gateway answers unrecognized)', record({ vcTypes: ['urn:other:type'] }), 4, /not recognised by the CertNet trust registry for this type or time/],
      ['no types at all', record({ vcTypes: [] }), 4, /not recognised by the CertNet trust registry for this type or time/],
      ['a longer type name is not the diploma type', record({ vcTypes: [`${VCT.diploma}-x`] }), 4, /not recognised by the CertNet trust registry for this type or time/],
      ['expired', record({ validUntil: '2020-01-01T00:00:00Z' }), 4, /the recognition has expired/],
      ['a recognition outside the contract', record({ recognition: 'maybe' }), 2, /could not be read back \(gateway error\)/],
      ['recognised with the type', record({}), 0, /already in the trust registry; the trust registry says: recognised for diplomas/]
    ];

    for (const [name, existing, code, message] of cases) {
      stub.trust.set(did(), existing);
      const seen = stub.requests.length;
      const r = await register({ IDENTRA_KEYS_DIR: dir() }, 'recognise');

      assert.equal(r.code, code, `${name}: ${r.out}`);
      assert.match(r.out, message, name);
      assert.equal(sentWrite(seen), false, `${name}: nothing written`);
      assert.deepEqual(stub.trust.get(did()), existing, `${name}: the record is never repaired`);
    }
  });

  it('a product organisation\'s existing record must hold exactly its own stage type: another type beside it exits 4, nothing is written', async (t) => {
    const [org, congDoan] = DID_PRODUCT_ORGS[0];
    const stage = productStageVct(congDoan)!;
    const orgDid = (JSON.parse(readFileSync(join(keys, 'orgs', org, 'did.json'), 'utf8')) as { did: string }).did;
    const original = stub.trust.get(orgDid)!;

    t.after(() => stub.trust.set(orgDid, original));

    const cases: Array<[string, string[], number, RegExp]> = [
      ['its stage type and the diploma type', [stage, VCT.diploma], 4, /holds vcTypes .*not exactly/],
      ['its stage type and another stage', [stage, productStageVct('kiem_dinh')!], 4, /holds vcTypes .*not exactly/],
      ['its stage type twice', [stage, stage], 4, /holds vcTypes .*not exactly/],
      ['exactly its stage type', [stage], 0, /already in the trust registry; the trust registry says: recognised for product events of stage san_xuat/]
    ];

    for (const [name, vcTypes, code, message] of cases) {
      stub.trust.set(orgDid, { ...original, vcTypes });
      const d = keysCopy(`recognise-product-${n++}`);

      mkdirSync(join(d, 'orgs', org), { recursive: true, mode: 0o700 });
      writeFileSync(join(d, 'orgs', org, 'did.json'), JSON.stringify({ did: orgDid }));
      const seen = stub.requests.length;
      const r = await register({ IDENTRA_KEYS_DIR: d }, 'recognise', org);

      assert.equal(r.code, code, `${name}: ${r.out}`);
      assert.match(r.out, message, name);
      assert.equal(sentWrite(seen), false, `${name}: nothing written`);
    }
  });

  it('an organisation directory writable by group or others, or a symbolic link, is refused locally: exit 1, nothing sent', async () => {
    const prepare: Array<[string, (d: string) => void, RegExp]> = [
      ['writable by group', (d) => chmodSync(didFiles(d), 0o770), /writable by group or others/],
      ['a link', (d) => {
        const real = join(d, 'elsewhere');

        mkdirSync(real, { mode: 0o700 });
        copyFileSync(join(didFiles(d), 'did.json'), join(real, 'did.json'));
        rmSync(didFiles(d), { recursive: true });
        symlinkSync(real, didFiles(d));
      }, /is a symbolic link/]
    ];

    for (const [name, change, message] of prepare) {
      const d = dir();

      change(d);
      const seen = stub.requests.length;
      const r = await register({ IDENTRA_KEYS_DIR: d }, 'recognise');

      assert.equal(r.code, 1, `${name}: ${r.out}`);
      assert.match(r.out, message, name);
      assert.equal(stub.requests.length, seen, `${name}: nothing sent`);
    }
  });

  it('refused outside test deployments (production, mainnet), before anything is sent', async () => {
    const seen = stub.requests.length;

    for (const env of <Array<Record<string, string>>>[
      { IDENTRA_DEPLOYMENT: 'production', CERTNET_NETWORK: 'testnet', CERTNET_GATEWAY_LOCAL_URL: '' },
      { NODE_ENV: 'production', CERTNET_NETWORK: 'testnet', CERTNET_GATEWAY_LOCAL_URL: '' },
      { CERTNET_NETWORK: 'mainnet' }
    ]) {
      const r = await register({ IDENTRA_KEYS_DIR: dir(), ...env }, 'recognise');

      assert.deepEqual([r.code, /recognise is for test deployments only/.test(r.out)], [1, true], `${JSON.stringify(env)}: ${r.out}`);
    }

    assert.equal(stub.requests.length, seen);
  });

  it('recognise signs only MsgRegisterIssuer of this DID on CERTNET_CHAIN_ID: anything else exit 2, nothing broadcast or recorded', async (t) => {
    const original = stub.trust.get(did())!;

    t.after(() => {
      stub.trust.set(did(), original);
      stub.tamperPrepare = undefined;
    });
    stub.trust.delete(did());
    const first = (a: Record<string, unknown>) => (a.messages as Array<Record<string, string>>)[0]!;
    const cases: Array<[string, (a: Record<string, unknown>) => unknown, RegExp]> = [
      ['a DID message instead', (a) => ({ ...a, messages: [{ ...first(a), typeUrl: '/stub.certnet.did.v1.MsgCreateDid' }] }), /is not CertNet's MsgRegisterIssuer/],
      ['another issuer', (a) => ({ ...a, messages: [{ ...first(a), value: Buffer.from(Buffer.from(first(a).value!, 'base64').toString().replaceAll(did(), 'did:certnet:local:00')).toString('base64') }] }), /MsgRegisterIssuer message does not contain did:certnet:local:/],
      ['another chain', (a) => ({ ...a, chainId: 'certnet-mainnet-1' }), /is not the configured CERTNET_CHAIN_ID/],
      ['the attacker\'s DID, ours in the display name', (a) => rewriteValue(a, (v) => ({ ...v, issuerDid: ATTACKER_DID, displayName: `${v.displayName} ${v.issuerDid}` })), /MsgRegisterIssuer message names another DID than did:certnet:local:/],
      ['another display name', (a) => rewriteValue(a, (v) => ({ ...v, displayName: 'Trường Giả' })), /MsgRegisterIssuer message does not contain Trường Mẫu CertNet/],
      ['another credential type', (a) => rewriteValue(a, (v) => ({ ...v, vcTypes: ['urn:other:type'] })), /MsgRegisterIssuer message does not contain /]
    ];

    for (const [name, tamper, message] of cases) {
      stub.tamperPrepare = tamper as (a: Record<string, unknown>) => unknown;
      const seen = stub.requests.length;
      const r = await register({ IDENTRA_KEYS_DIR: dir() }, 'recognise');

      assert.equal(r.code, 2, `${name}: ${r.out}`);
      assert.match(r.out, message, name);
      assert.ok(!requestsSince(seen).includes('POST /v1/tx/broadcast'), `${name}: nothing broadcast`);
      assert.equal(stub.trust.has(did()), false, name);
    }
  });

  it('the accreditor\'s key file: required, mode 600, and an account the registry does not allow is named (exit 2); nothing recorded', async (t) => {
    const original = stub.trust.get(did())!;

    t.after(() => stub.trust.set(did(), original));
    stub.trust.delete(did());

    const loose = accountFile(join(work, 'loose-accreditor.key'));

    chmodSync(loose.path, 0o644);
    const stranger = accountFile(join(work, 'stranger.key'));
    const cases: Array<[Record<string, string>, number, RegExp]> = [
      [{ CERTNET_ACCREDITOR_KEY_FILE: '' }, 1, /set CERTNET_ACCREDITOR_KEY_FILE/],
      [{ CERTNET_ACCREDITOR_KEY_FILE: 'accreditor.key' }, 1, /set CERTNET_ACCREDITOR_KEY_FILE \(an absolute path\)/],
      [{ CERTNET_ACCREDITOR_KEY_FILE: join(work, 'missing.key') }, 1, /CERTNET_ACCREDITOR_KEY_FILE is missing/],
      [{ CERTNET_ACCREDITOR_KEY_FILE: loose.path }, 1, /CERTNET_ACCREDITOR_KEY_FILE must be a regular file with mode 600/],
      [{ CERTNET_ACCREDITOR_KEY_FILE: stranger.path }, 2, /POST \/v1\/tx\/broadcast: refused \(403 UNAUTHORIZED\): this account \(certnet1\w+\) is not allowed to record issuers in the trust registry/]
    ];

    for (const [env, code, message] of cases) {
      const seen = stub.requests.length;
      const r = await register({ IDENTRA_KEYS_DIR: dir(), ...env }, 'recognise');

      assert.deepEqual([r.code, message.test(r.out)], [code, true], `${JSON.stringify(env)}: ${r.out}`);
      if (code === 1) assert.equal(sentWrite(seen), false, 'nothing sent');
      assert.ok(!r.out.includes(loose.hex) && !r.out.includes(stranger.hex));
      assert.equal(stub.trust.has(did()), false);
    }
  });

  it('a fresh registration exits 0; a read-back that fails for a gateway reason exits 2', async (t) => {
    const original = stub.trust.get(did())!;

    t.after(() => {
      stub.mode = 'ok';
      stub.trust.set(did(), original);
    });

    stub.trust.delete(did());
    const fresh = await register({ IDENTRA_KEYS_DIR: dir() }, 'recognise');

    assert.equal(fresh.code, 0, fresh.out);
    assert.match(fresh.out, /: recognised; the trust registry says: recognised for diplomas/);

    stub.mode = 'trust-unavailable';
    const down = await register({ IDENTRA_KEYS_DIR: dir() }, 'recognise');

    assert.deepEqual([down.code, /answered HTTP 503 CHAIN_UNAVAILABLE/.test(down.out)], [2, true], down.out);
  });
});


describe('start-up check of the DID issuer', () => {
  it('a did.json naming a DID of another network than CERTNET_NETWORK makes the issuer unable to sign', async () => {
    const dir = keysCopy('other-network');

    mkdirSync(didFiles(dir), { mode: 0o700 });
    copyFileSync(join(didFiles(keys), 'did.key.pem'), join(didFiles(dir), 'did.key.pem'));
    chmodSync(join(didFiles(dir), 'did.key.pem'), 0o600);
    writeFileSync(join(didFiles(dir), 'did.json'), JSON.stringify({ did: 'did:certnet:testnet:abc', kid: 'did:certnet:testnet:abc#key-1' }));
    // The product organisations' and the DID verifier's files as registered: only the school's names another network.
    for (const org of [...DID_PRODUCT_ORGS.map(([o]) => o), DID_VERIFIER]) {
      mkdirSync(join(dir, 'orgs', org), { mode: 0o700 });
      for (const f of ['did.key.pem', 'did.json']) copyFileSync(join(keys, 'orgs', org, f), join(dir, 'orgs', org, f));
      chmodSync(join(dir, 'orgs', org, 'did.key.pem'), 0o600);
    }

    // The PKI provider alone (as in vc-org-keys.test.ts).
    const env: Record<string, string> = { IDENTRA_KEYS_DIR: dir, IDENTRA_PUBLIC_BASE_URL: ORIGIN, NODE_ENV: 'development', ...DPKI_ENV };
    const config = { get: (k: string) => env[k], getOrThrow: (k: string) => env[k] };
    const providers = vcProviders.filter((p) => typeof p === 'object' && 'provide' in p && (p.provide === PKI || p.provide === CLOCK));
    const moduleRef = await Test.createTestingModule({ providers: [{ provide: ConfigService, useValue: config }, ...providers] }).compile();
    const unavailable = moduleRef.get<Pki>(PKI).unavailable;

    // A second testing module replaces the process logger: the app's capture again.
    app.useLogger(capturing);

    assert.deepEqual([...unavailable.keys()], [DID_ISSUER]);
    assert.match(unavailable.get(DID_ISSUER)!, /another network than CERTNET_NETWORK/);
  });
});

const createSession = async () => call('POST', '/v1/verification/sessions', { body: { verifier: 'nha-tuyen-dung-mau', scenario: 'ung-tuyen' }, ip: uniqueIp() });
const session = async (id: string) => (await call('GET', `/v1/verification/sessions/${id}`)).body;
const codeAt = (checks: Array<{ id: string; code: string | null }>, id: string) => checks.find((c) => c.id === id)?.code;
const firstFailure = (checks: Array<{ id: string; ok: boolean; code: string | null }>) => checks.find((c) => !c.ok);

type Wallet = ReturnType<typeof newWallet>['wallet'];

/** One fresh session answered by `wallet` (claim set 2): the session, the submit outcome, the server's log line. */
async function present(wallet: Wallet, credentialId: string) {
  const created = await createSession();
  assert.equal(created.status, 201, JSON.stringify(created.body));

  const resolved = await wallet.presentations.resolve(created.body.qr);
  assert.ok(resolved.ok, JSON.stringify(resolved));
  const submitted = await wallet.presentations.submit(resolved.request, { credentialId, claimSetIndex: 1 });
  const line = logs.find((l) => l.startsWith(`Presentation ${created.body.id.slice(0, 8)}:`));

  return { body: await session(created.body.id), submitted, line };
}

/** The wallet on the DID path: its own resolver and registry, reaching the stub for the gateway origin. */
const didWallet = () => {
  const fetch = createMappedFetch(nodeFetch, { [GATEWAY]: stub.url });

  return newWallet(undefined, (clock) => ({
    resolver: createCertNetDidResolver({ gatewayUrl: GATEWAY, network: NETWORK, fetch, clock }),
    trustRegistry: createCertNetTrustRegistry({ gatewayUrl: GATEWAY, network: NETWORK, fetch })
  }));
};

const portalLogin = async (username: string, issuer?: string) =>
  call('POST', '/v1/demo/school/login', {
    body: { ...(issuer ? { issuer } : {}), username, password: portalPasswordOf(username) },
    ip: randomIp()
  });
const didLogin = async (username: string) => {
  const res = await portalLogin(username, DID_ISSUER);

  assert.equal(res.status, 201, JSON.stringify(res.body));

  return res.body.token as string;
};

/** Through the portal of `token`'s school into `wallet`: the wallet's credential and the server's record id. */
async function issue(wallet: Wallet, token: string) {
  const offer = await newOffer(token);
  const resolved = await wallet.offers.resolve(offer.offerUri);
  assert.ok(resolved.ok, JSON.stringify(resolved));

  const accepted = await wallet.offers.accept(resolved.offer, { txCode: offer.txCode });
  assert.ok(accepted.ok, JSON.stringify(accepted));

  const listed = await call('GET', '/v1/demo/school/credentials', { token });

  return { accepted, offerId: offer.offerId, serverId: listed.body.items[0].id as string };
}

describe('the DID issuer truong-mau-certnet and the hosted verifier', () => {
  let holder: ReturnType<typeof newWallet>;
  let student = '';
  let credentialId = '';
  let serverId = '';

  it('publishes identra_issuer_did in its metadata; the OpenID4VCI identifier stays its https URL', async () => {
    const metadata = await call('GET', `/.well-known/openid-credential-issuer/issuers/${DID_ISSUER}`);

    assert.equal(metadata.status, 200);
    assert.equal(metadata.body.identra_issuer_did, did());
    assert.equal(metadata.body.credential_issuer, `${ORIGIN}/issuers/${DID_ISSUER}`);
    assert.equal((await call('GET', '/.well-known/openid-credential-issuer/issuers/truong-mau')).body.identra_issuer_did, undefined);
  });

  it('issues a diploma through the portal (login with issuer) to the wallet, which verifies it on the DID path', async () => {
    holder = didWallet();
    student = await didLogin('cn-sv001');
    const issued = await issue(holder.wallet, student);

    credentialId = issued.accepted.ok ? issued.accepted.credentialId : '';
    serverId = issued.serverId;
    assert.ok(issued.accepted.ok);
    if (!issued.accepted.ok) return;
    assert.deepEqual([issued.accepted.issuerDid, issued.accepted.issuerName, issued.accepted.status], [did(), null, 'valid']);

    const [summary] = await holder.wallet.credentials.list();
    const details = await holder.wallet.credentials.get(credentialId);

    assert.deepEqual([summary?.trustPath, summary?.issuerDid, summary?.issuerUri], ['did', did(), `${ORIGIN}/issuers/${DID_ISSUER}`]);
    assert.equal(details.ok && details.credential.claims['ho_ten'], 'Võ Ngọc Khánh Linh');
    assert.equal((await call('GET', `/v1/demo/school/offers/${issued.offerId}`, { token: student })).body.status, 'issued');

    // Its status list is served like every issuer's, signed by the DID key (no x5c).
    const list = await fetch(`${LOCAL}/issuers/${DID_ISSUER}/status/1`);
    const [header, payload] = (await list.text()).split('.').slice(0, 2).map((part) => JSON.parse(utf8Decode(base64UrlDecode(part))));

    assert.equal(list.status, 200);
    assert.deepEqual([header.kid, 'x5c' in header, payload.sub], [`${did()}#key-1`, false, `${ORIGIN}/issuers/${DID_ISSUER}/status/1`]);
  });

  // One session across the next two tests: answered while the gateway is down, then once it is back.
  let outage: { id: string; submit: () => ReturnType<Wallet['presentations']['submit']> };
  // What the response endpoint answered, as seen on the wire.
  const answers: { status: number; retryAfter: string | null; body: unknown }[] = [];
  const recordAnswers = (t: TestContext) => {
    const realFetch = globalThis.fetch;

    t.mock.method(globalThis, 'fetch', async (url: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const res = await realFetch(url, init);

      if (String(url).includes('/oid4vp/response/')) answers.push({ status: res.status, retryAfter: res.headers.get('retry-after'), body: await res.clone().json() });

      return res;
    });
  };

  it('a gateway with no usable answer (503, connection dropped), DID not cached: 503 issuer_registry_unavailable, session open, never accepted; garbage stays 400', async (t) => {
    t.after(() => (stub.mode = 'ok'));
    recordAnswers(t);

    const created = await createSession();
    const requestId = new URLSearchParams(created.body.qr.split('?')[1]).get('request_uri')!.split('/').pop()!;
    const resolved = await holder.wallet.presentations.resolve(created.body.qr);
    assert.ok(resolved.ok, JSON.stringify(resolved));
    const submit = () => holder.wallet.presentations.submit(resolved.request, { credentialId, claimSetIndex: 1 });

    outage = { id: created.body.id, submit };

    for (const mode of ['unavailable', 'reset'] as const) {
      stub.mode = mode;
      assert.deepEqual(await submit(), { ok: false, code: 'DID_RESOLUTION_UNAVAILABLE', delivered: true }, mode);
      assert.deepEqual(answers.pop(), {
        status: 503,
        retryAfter: '5',
        body: { error: 'issuer_registry_unavailable', error_description: 'the verifier could not reach its issuer registry; try again shortly' }
      }, mode);
      assert.equal((await session(created.body.id)).status, 'request_retrieved', mode);
    }

    // Garbage for the same session is the plain 400, outage or not.
    const garbage = await fetch(`${LOCAL}/oid4vp/response/${requestId}`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'response=garbage' });
    assert.deepEqual([garbage.status, await garbage.json()], [400, { error: 'invalid_request', error_description: 'the response is not acceptable' }]);

    const lines = logs.filter((l) => l.startsWith(`Presentation ${created.body.id.slice(0, 8)}:`)).map((l) => l.split(': ')[1]);
    assert.deepEqual(lines, ['refused (DID_RESOLUTION_UNAVAILABLE)', 'refused (DID_RESOLUTION_UNAVAILABLE)', 'refused (MALFORMED)']);
  });

  it('the gateway answers again: the same request of the same session verifies', async (t) => {
    recordAnswers(t);
    assert.deepEqual(await outage.submit(), { ok: true });
    assert.deepEqual(answers.pop(), { status: 200, retryAfter: null, body: {} });
    const done = await session(outage.id);
    assert.equal(done.status, 'verified', JSON.stringify(done));
    assert.equal(done.result.issuerDid, did());
  });

  it('verified on the DID path: trustPath did, the issuer DID and the name the trust registry holds beside it, no trust-list issuer', async () => {
    const { body } = await present(holder.wallet, credentialId);

    assert.equal(body.status, 'verified', JSON.stringify(body));
    assert.deepEqual(body.result.checks.map((c: { id: string }) => c.id), DID_CHECK_ORDER);
    assert.ok(body.result.checks.every((c: { ok: boolean; code: string | null }) => c.ok && c.code === null));
    assert.equal(stub.trust.get(did())!.displayName, DISPLAY_NAME);
    assert.deepEqual([body.result.trustPath, body.result.issuerDid, body.result.issuerDisplayName, 'issuer' in body.result], ['did', did(), DISPLAY_NAME, false]);
    assert.deepEqual(body.result.claims, { ho_ten: 'Võ Ngọc Khánh Linh', nganh: 'Công nghệ thông tin' });
  });

  it('a name the SDK cannot show safely (bidi control, zero-width, control character) or none at all arrives as null; the credential still verifies', async (t) => {
    const record = stub.trust.get(did())!;
    const original = { ...record };

    t.after(() => {
      for (const k of Object.keys(record)) delete record[k];
      Object.assign(record, original);
    });

    for (const [name, change] of [
      ['a right-to-left override', { displayName: 'Trường Mẫu \u202ECertNet' }],
      ['a zero-width space', { displayName: 'Trường\u200BMẫu' }],
      ['a control character', { displayName: 'Trường\u0007Mẫu' }],
      ['an empty name', { displayName: '   ' }],
      ['a number', { displayName: 42 }],
      ['no name', { displayName: undefined }]
    ] as const) {
      Object.assign(record, change);
      if (change.displayName === undefined) delete record.displayName;
      const { body } = await present(holder.wallet, credentialId);

      assert.equal(body.status, 'verified', `${name}: ${JSON.stringify(body)}`);
      assert.deepEqual([body.result.issuerDid, body.result.issuerDisplayName], [did(), null], name);
    }
  });

  it('unrecognized from the trust registry (another type, or the record says so) is "not recognised": ISSUER_NOT_TRUSTED, the session final, never the 503 of an unreachable CertNet', async (t) => {
    const record = stub.trust.get(did())!;
    const original = { ...record };

    t.after(() => Object.assign(record, original));
    recordAnswers(t);

    for (const [name, change] of [
      ['the record lacks the diploma type (the gateway\'s strict match)', { vcTypes: ['urn:other:type'] }],
      ['the record says unrecognized', { recognition: 'unrecognized' }]
    ] as const) {
      Object.assign(record, original, change);
      const { body, submitted, line } = await present(holder.wallet, credentialId);

      assert.deepEqual(submitted, { ok: true }, name);
      assert.equal(answers.pop()?.status, 200, name);
      assert.equal(body.status, 'failed', name);
      assert.deepEqual(firstFailure(body.result.checks), { id: 'issuer_trust', ok: false, code: 'ISSUER_NOT_TRUSTED' }, name);
      assert.deepEqual(['issuerDid' in body.result, 'issuerDisplayName' in body.result], [false, false], name);
      assert.match(line ?? '', /: failed \(ISSUER_NOT_TRUSTED\)$/, name);
    }
  });

  it('the trust registry gives no answer: fails at issuer_trust with TRUST_LIST_UNAVAILABLE, never accepted', async (t) => {
    t.after(() => (stub.mode = 'ok'));
    stub.mode = 'trust-unavailable';
    const { body, submitted } = await present(holder.wallet, credentialId);

    assert.equal(submitted.ok, true);
    assert.equal(body.status, 'failed');
    assert.deepEqual(firstFailure(body.result.checks), { id: 'issuer_trust', ok: false, code: 'TRUST_LIST_UNAVAILABLE' });
    assert.deepEqual(['claims' in body.result, 'trustPath' in body.result, 'issuerDid' in body.result, 'issuerDisplayName' in body.result], [false, false, false, false]);
  });

  it('once the registry says rejected the next session fails exactly at issuer_trust (ISSUER_NOT_TRUSTED); recognised again, it verifies', async () => {
    // What a MsgRejectIssuer by the accreditor leaves in the registry.
    stub.trust.get(did())!.recognition = 'rejected';
    const { body } = await present(holder.wallet, credentialId);

    assert.equal(body.status, 'failed');
    assert.deepEqual(firstFailure(body.result.checks), { id: 'issuer_trust', ok: false, code: 'ISSUER_NOT_TRUSTED' });
    assert.ok(body.result.checks.slice(0, DID_CHECK_ORDER.indexOf('issuer_trust')).every((c: { ok: boolean }) => c.ok));
    assert.deepEqual(['trustPath' in body.result, 'issuerDid' in body.result], [false, false]);

    stub.trust.get(did())!.recognition = 'recognized';
    assert.equal((await present(holder.wallet, credentialId)).body.status, 'verified');
  });

  it('revoked by the student in the portal session that issued it: the next session fails at status', async () => {
    const revoked = await call('POST', `/v1/demo/school/credentials/${serverId}/revoke`, { token: student });

    assert.deepEqual([revoked.status, revoked.body.status], [200, 'revoked']);
    const { body } = await present(holder.wallet, credentialId);

    assert.equal(body.status, 'failed');
    assert.deepEqual(firstFailure(body.result.checks), { id: 'status', ok: false, code: 'REVOKED' });
  });

  it('a portal session of one school cannot list, read or revoke the other school\'s credentials or offers', async () => {
    const x509 = newWallet();
    const tmStudent = await login('sv001');
    const tmRegistrar = await login('phongdaotao');
    const cnStudent = await didLogin('cn-sv002');
    const cnRegistrar = await didLogin('cn-phongdaotao');
    const tm = await issue(x509.wallet, tmStudent);
    const cn = await issue(didWallet().wallet, cnStudent);
    const ids = async (token: string) => (await call('GET', '/v1/demo/school/credentials', { token })).body.items.map((i: { id: string }) => i.id) as string[];

    assert.ok(tm.accepted.ok && tm.accepted.issuerDid === undefined);
    assert.deepEqual(await ids(tmStudent), [tm.serverId]);
    assert.deepEqual(await ids(cnStudent), [cn.serverId]);
    assert.ok((await ids(tmRegistrar)).includes(tm.serverId) && !(await ids(tmRegistrar)).some((id) => [cn.serverId, serverId].includes(id)));
    assert.ok((await ids(cnRegistrar)).includes(cn.serverId) && (await ids(cnRegistrar)).includes(serverId) && !(await ids(cnRegistrar)).includes(tm.serverId));

    const status = (token: string, issuer: string, id: string) => call('POST', `/v1/issuers/${issuer}/credentials/${id}/status`, { token, body: { status: 'suspended' } });

    assert.equal((await call('POST', `/v1/demo/school/credentials/${tm.serverId}/revoke`, { token: cnStudent })).status, 404);
    assert.equal((await call('POST', `/v1/demo/school/credentials/${cn.serverId}/revoke`, { token: tmStudent })).status, 404);
    assert.equal((await call('GET', `/v1/demo/school/offers/${tm.offerId}`, { token: cnStudent })).status, 404);
    assert.equal((await call('DELETE', `/v1/demo/school/offers/${cn.offerId}`, { token: tmStudent })).status, 404);
    assert.equal((await status(cnRegistrar, 'truong-mau', tm.serverId)).status, 403);
    assert.equal((await status(cnRegistrar, DID_ISSUER, tm.serverId)).status, 404);
    assert.equal((await status(tmRegistrar, DID_ISSUER, cn.serverId)).status, 403);
    assert.deepEqual((await call('GET', '/v1/demo/school/credentials', { token: tmStudent })).body.items.map((i: { status: string }) => i.status), ['valid']);
    assert.deepEqual((await call('GET', '/v1/demo/school/credentials', { token: cnStudent })).body.items.map((i: { status: string }) => i.status), ['valid']);

    // The X.509 credential still verifies on its own path, with the trust-list name.
    const presented = await present(x509.wallet, tm.accepted.ok ? tm.accepted.credentialId : '');

    assert.deepEqual([presented.body.status, presented.body.result.trustPath, presented.body.result.issuer?.maToChuc], ['verified', 'x509', 'VATVN-0100000001']);
    // The X.509 result keeps its exact shape: no DID-path member.
    assert.deepEqual(Object.keys(presented.body.result).sort(), ['checks', 'claims', 'issuer', 'ok', 'trustPath', 'verifiedAt']);
  });

  it('the issuer selector of the portal sign-in: an account of another school is unknown there', async () => {
    for (const [username, issuer] of [['cn-sv001', 'truong-mau'], ['sv001', DID_ISSUER], ['cn-phongdaotao', 'truong-mau'], ['sv001', 'khong-co']]) {
      const res = await portalLogin(username!, issuer);

      assert.deepEqual([res.status, res.body.code], [401, 'INVALID_CREDENTIALS'], `${username} at ${issuer}`);
    }

    assert.equal((await portalLogin('sv001', 'truong-mau')).status, 201);
    assert.equal((await portalLogin('cn-sv003')).status, 201);
    assert.deepEqual([(await portalLogin('sv001', 'Truong-Mau')).status, (await portalLogin('sv001', 'Truong-Mau')).body.code], [400, 'VALIDATION_FAILED']);
  });

  it('the second school has its own registrar unit and diploma series; the login says which school the session belongs to', async () => {
    const profile = async (username: string, issuer?: string) => (await portalLogin(username, issuer)).body.profile as Record<string, string>;
    // One at a time: the server hashes at most two passwords at once and answers 503 beyond that.
    const numbers = async (names: string[]) => {
      const out: string[] = [];

      for (const n of names) out.push((await profile(n)).soHieuBang!);

      return out;
    };
    const tm = await numbers(['sv001', 'sv002', 'sv003']);
    const cn = await numbers(['cn-sv001', 'cn-sv002', 'cn-sv003']);

    assert.ok(tm.every((n) => /^TMDEMO-\d{4}-\d{6}$/.test(n)) && cn.every((n) => /^CNDEMO-\d{4}-\d{6}$/.test(n)));
    assert.deepEqual(cn.filter((n) => tm.includes(n)), []);
    assert.equal((await profile('phongdaotao')).donVi, 'Phòng Đào tạo, Trường Mẫu (DEMO)');

    const donVi = (await profile('cn-phongdaotao')).donVi;

    assert.equal(donVi, 'Phòng Đào tạo, Trường Mẫu CertNet (DEMO)');
    assert.ok(!donVi.includes('Trường Mẫu (DEMO)'));

    for (const [username, issuer, expected] of [
      ['cn-sv001', undefined, DID_ISSUER],
      ['cn-phongdaotao', undefined, DID_ISSUER],
      ['sv001', undefined, 'truong-mau'],
      ['phongdaotao', 'truong-mau', 'truong-mau']
    ] as const) {
      const res = await portalLogin(username, issuer);

      assert.equal(res.status, 201);
      assert.equal(res.body.issuer, expected, username);
    }
  });

  it('each school\'s registrar has its own password: neither opens the other school', async () => {
    const attempt = (username: string, password: string) => call('POST', '/v1/demo/school/login', { body: { username, password }, ip: randomIp() });

    assert.deepEqual((await attempt('cn-phongdaotao', TEST_REGISTRAR_PASSWORD)).body.code, 'INVALID_CREDENTIALS');
    assert.deepEqual((await attempt('phongdaotao', TEST_REGISTRAR_PASSWORD_CERTNET)).body.code, 'INVALID_CREDENTIALS');
    assert.equal((await attempt('cn-phongdaotao', TEST_REGISTRAR_PASSWORD_CERTNET)).body.issuer, DID_ISSUER);
  });

  it('an offer of one school never yields a credential from an account of the other school (resolveClaims)', async () => {
    const issuers = app.get<IssuerRegistry>(ISSUERS);
    const accept = async (issuerName: string, subjectRef: string, wallet: Wallet) => {
      const offer = await issuers.get(issuerName)!.issuer.createOffer({ subjectRef, configurationId: 'bang-tot-nghiep-v1' });
      const resolved = await wallet.offers.resolve(offer.offerUri);

      assert.ok(resolved.ok, JSON.stringify(resolved));

      return wallet.offers.accept(resolved.offer, { txCode: offer.txCode });
    };

    for (const [issuerName, subjectRef, wallet] of [
      ['truong-mau', 'cn-sv001', newWallet().wallet],
      [DID_ISSUER, 'sv001', didWallet().wallet]
    ] as const) {
      const accepted = await accept(issuerName, subjectRef, wallet);

      assert.equal(accepted.ok, false, `${issuerName} with ${subjectRef}: ${JSON.stringify(accepted)}`);
      assert.deepEqual(await wallet.credentials.list(), []);
    }

    // The same call with the school's own account does issue (the refusal above is the issuer check).
    assert.equal((await accept(DID_ISSUER, 'cn-sv002', didWallet().wallet)).ok, true);
  });

  it('health says DPKI is configured and the DID issuer can sign, without asking the gateway', async () => {
    const seen = stub.requests.length;
    const health = (await call('GET', '/v1/health')).body;

    assert.deepEqual(health.services.dpki, { status: 'up', network: NETWORK });
    assert.equal(health.services.statusLists.status, 'up');
    // Status lists on CertNet are off here (CERTNET_STATUS_LISTS unset): no such component.
    assert.equal(health.services.certnetStatus, undefined);
    assert.equal(stub.requests.length, seen);
  });
});

describe('DID product organisations (ADR-0020 addendum)', () => {
  const GTIN = '09520123456788';
  const SCRIPT_PRODUCT = join(__dirname, '../src/scripts/demo-provision-product.js');
  // Asynchronously, like register(): the stub gateway the store asks lives in this process.
  const provision = async () => {
    const child = spawn(process.execPath, [SCRIPT_PRODUCT], { env: { ...process.env, IDENTRA_KEYS_DIR: keys, ...DPKI_ENV, DEMO_PRODUCT_PROVISION: 'yes' } });
    let out = '';

    child.stdout.on('data', (d: Buffer) => (out += d.toString()));
    child.stderr.on('data', (d: Buffer) => (out += d.toString()));

    const code = await new Promise((resolve) => child.on('close', resolve));

    assert.equal(code, 0, out);

    return out;
  };
  const didOf = (org: string) => (JSON.parse(readFileSync(join(keys, 'orgs', org, 'did.json'), 'utf8')) as { did: string }).did;
  const rows = (serial: string) => app.get(PrismaService).productEvent.findMany({ where: { gtin: GTIN, serial }, orderBy: { seq: 'asc' } });
  /** The public page's verifier (sdk-client), on the DID path through the stub gateway unless `dpki` is false. */
  const load = (serial: string, dpki = true) => {
    const fetch = createMappedFetch(nodeFetch, { [GATEWAY]: stub.url });
    const clock = { now: () => new Date() };

    return createProductVerifier({
      apiBaseUrl: LOCAL,
      rootCertificates: [derOf(join(keys, 'root.cert.pem'))],
      ...(dpki
        ? { dpki: { resolver: createCertNetDidResolver({ gatewayUrl: GATEWAY, network: NETWORK, fetch, clock }), trustRegistry: createCertNetTrustRegistry({ gatewayUrl: GATEWAY, network: NETWORK, fetch }) } }
        : {})
    }).load(GTIN, serial);
  };
  let firstOut = '';
  let secondOut = '';
  let tamperedAfterFirst = '';

  before(async () => {
    firstOut = await provision();
    tamperedAfterFirst = (await rows('SN-2026-100004'))[1]!.compact;
    secondOut = await provision();
  });

  it('demo:provision-product makes the four DID samples beside the X.509 one, idempotently, each stage signed by its own -certnet organisation', async () => {
    const orgs = DID_PRODUCT_ORGS.map(([org]) => org);

    for (const [serial, n] of [['SN-2026-100001', 3], ['SN-2026-100002', 2], ['SN-2026-100003', 3], ['SN-2026-100004', 3]] as const) {
      const stored = await rows(serial);

      assert.deepEqual(stored.map((r) => [r.issuerName, r.congDoan]), DID_PRODUCT_ORGS.slice(0, n).map(([org, congDoan]) => [org, congDoan]), serial);
      assert.ok(stored.every((r, i) => JSON.parse(Buffer.from(r.compact.split('.')[1]!, 'base64url').toString()).iss === didOf(orgs[i]!)), serial);
    }

    assert.deepEqual((await rows('SN-2026-000001')).map((r) => r.issuerName), ['nha-san-xuat', 'kiem-dinh', 'phan-phoi'], 'the X.509 sample as before');
    assert.deepEqual((await rows('SN-2026-100003')).map((r) => r.status), ['valid', 'revoked', 'valid']);
    assert.match(firstOut, /SN-2026-100004 kiem_dinh record changed after signing \(one character\)/);
    // The second run stores nothing, repeats the revocation harmlessly and leaves the changed record as it is.
    assert.doesNotMatch(secondOut, /stored as seq/);
    assert.match(secondOut, /SN-2026-100004 phan_phoi already stored/);
    assert.match(secondOut, /SN-2026-100004 kiem_dinh already changed after signing/);
    assert.equal((await rows('SN-2026-100004'))[1]!.compact, tamperedAfterFirst);
  });

  it('the public page verifier on the DID path: complete, in progress, revoked and changed-after-signing as the X.509 samples; the X.509 sample unchanged; without the DID path nothing passes', async () => {
    const complete = await load('SN-2026-100001');

    assert.equal(complete.result?.state, 'verified', JSON.stringify(complete.result?.events.map((e) => e.checks.filter((c) => !c.ok))));
    assert.deepEqual(
      complete.result!.events.map((e) => [e.didEvent?.congDoan, e.didEvent?.issuerDid, e.didEvent?.issuerDisplayName]),
      DID_PRODUCT_ORGS.map(([org, congDoan, name]) => [congDoan, didOf(org), name])
    );

    const inProgress = await load('SN-2026-100002');

    assert.deepEqual([inProgress.result?.state, inProgress.result?.missingStages], ['in_progress', ['phan_phoi']]);

    const revoked = await load('SN-2026-100003');

    assert.deepEqual([revoked.result?.state, revoked.result?.code, revoked.result?.events.map((e) => e.ok)], ['failed', 'REVOKED', [true, false, true]]);

    const changed = await load('SN-2026-100004');

    assert.deepEqual([changed.result?.state, changed.result?.code], ['failed', 'SIGNATURE_INVALID']);
    assert.equal(changed.result!.events[1]!.didEvent, undefined, 'the changed record is not shown');

    assert.equal((await load('SN-2026-000001')).result?.state, 'verified');
    assert.equal((await load('SN-2026-100001', false)).result?.code, 'DID_RESOLUTION_FAILED');
  });

  it('CertNet\'s trust registry not answering: the page says failed with TRUST_LIST_UNAVAILABLE (never verified), and the store keeps nothing', async (t) => {
    const products = app.get(ProductEventsService);
    // Signed while CertNet answers (appending verifies the stored chain first).
    const compact = await nextDidEvent('SN-2026-100002', await products.events(GTIN, 'SN-2026-100002'), 'phan-phoi-certnet');

    t.after(() => (stub.mode = 'ok'));
    stub.mode = 'trust-unavailable';

    const view = await load('SN-2026-100001');

    assert.deepEqual([view.result?.state, view.result?.code], ['failed', 'TRUST_LIST_UNAVAILABLE']);

    await assert.rejects(
      products.store({ gtin: GTIN, serial: 'SN-2026-100002', compact, actingOrg: null }),
      (e: { getResponse?: () => { reason?: string } }) => e.getResponse?.()?.reason === 'TRUST_LIST_UNAVAILABLE'
    );
    assert.equal((await rows('SN-2026-100002')).length, 2);
  });

  it('the store refuses a DID organisation signing another stage than its own (the registry recognises it for its stage only)', async () => {
    const products = app.get(ProductEventsService);
    const existing = await products.events(GTIN, 'SN-2026-100002');

    for (const org of ['kiem-dinh-certnet', 'nha-san-xuat-certnet']) {
      await assert.rejects(
        products.store({ gtin: GTIN, serial: 'SN-2026-100002', compact: await nextDidEvent('SN-2026-100002', existing, org), actingOrg: null }),
        (e: { getResponse?: () => { reason?: string; index?: number } }) => e.getResponse?.()?.reason === 'ISSUER_NOT_TRUSTED' && e.getResponse?.()?.index === 2,
        org
      );
    }

    assert.equal((await rows('SN-2026-100002')).length, 2);
    // Its own organisation can.
    await products.store({ gtin: GTIN, serial: 'SN-2026-100002', compact: await nextDidEvent('SN-2026-100002', existing, 'phan-phoi-certnet'), actingOrg: null });
    assert.equal((await load('SN-2026-100002')).result?.state, 'verified');
  });

  /** The next stage of `serial`, signed in-process by DID organisation `org` (whatever its stage). */
  async function nextDidEvent(serial: string, existing: string[], org: string) {
    const pki = app.get<Pki>(PKI);
    const products = app.get(ProductEventsService);
    const congDoan = (['san_xuat', 'kiem_dinh', 'phan_phoi'] as const)[existing.length]!;
    const status = await app.get<StatusListService>(STATUS_LIST_SERVICE).allocate(org);

    return appendProductEvent({
      gtin: GTIN,
      serial,
      existing,
      iss: didOf(org),
      status,
      claims: { congDoan, thoiDiem: '2026-11-10T08:15:00Z', diaDiem: 'Kho (TEST)', moTa: 'Bước thử (TEST)' },
      verify: products.verifyOptions(),
      signer: (await pki.keyStore.didSigner!(org))!,
      hasher: pki.hasher,
      random: pki.random,
      clock: pki.clock
    });
  }
});
