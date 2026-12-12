// npm run certnet:register [-- did | recognise [<org>] | status-list <org> [<n>]] — registers the hosted DID issuers and the DID verifier (ADR-0020
// decisions 7 and 14, docs/vc-api.md §4) on CertNet through its gateway, contract 0.2.0
// (non-custodial: every write is Prepare → sign here → POST /v1/tx/broadcast). Run once per
// environment; idempotent.
//
//   did        the issuer's step: (a) generate orgs/<org>/did.key.pem (P-256) and
//              orgs/<org>/certnet-account.key (the transaction key, a new 24-word mnemonic) unless
//              they exist (never overwritten, never printed; mode 600); (b) unless orgs/<org>/did.json
//              exists: the DID is did:certnet:<network>:<first 16 bytes of the key's RFC 7638
//              thumbprint, hex>, chosen here (the broadcast answer names no DID). GET it first: a DID
//              already there with this key and this account as controller is taken as ours (a rerun
//              after a lost answer), anything else there is refused. Otherwise POST /v1/dids, sign,
//              broadcast, read the document back until visible and write did.json once it holds
//              exactly this key under <did>#key-1 in assertionMethod (an issuer) or authentication (the
//              verifier nha-tuyen-dung-certnet, which signs its OpenID4VP requests with it) and, when the
//              gateway says, this account as controller.
//   recognise  the accrediting body's step, test deployments only (refused in production and on
//              mainnet): GET the trust record of the DID in did.json; when there is none, POST
//              /v1/trust-registry/issuers (displayName, vcTypes, scopes) signed by the accreditor's key
//              file CERTNET_ACCREDITOR_KEY_FILE, broadcast, read back. vcTypes [diploma], scopes
//              [education] for a school; for a product organisation exactly its own stage's type
//              [productStageVct(congDoan)] (ADR-0020 addendum), scopes [supply-chain]; for the verifier
//              exactly [VERIFIER_ROLE_TYPE] (addendum 2026-12-12, TEMPORARY until CertNet has a verifier
//              registry), scopes [verification]. The record read back decides: recognised for that
//              type, or exit 4.
//   (none)     both, in that order.
//   <org>      only this hosted DID organisation (default: every one: truong-mau-certnet,
//              nha-san-xuat-certnet, kiem-dinh-certnet, phan-phoi-certnet, nha-tuyen-dung-certnet).
//   status-list <org> [<n>]
//              a DID issuer's status list identra-<org>-<n> on CertNet (default n 1; the server's
//              status queue also creates it when CERTNET_STATUS_LISTS is on): POST /v1/credential-statuses
//              (maxIndex 1000) signed by orgs/<org>/certnet-account.key unless it exists, then read back
//              until it is there with this account as owner (exit 3 when another account owns it).
//
// Account key files hold a BIP-39 English mnemonic (path m/44'/118'/0'/0/0) or 64 hex digits of a
// secp256k1 key: a regular file, mode 600. An existing account (e.g. a funded one) is used by placing
// its mnemonic there before the first run. Only addresses are printed.
//
// Only messages in protobuf-Any JSON form { typeUrl, value: base64 } are signed (the contract does not
// define `messages`, and CertNet's protobuf definitions are not in its package); any other form stops
// with exit 2, nothing signed. The script cannot decode such a message; the read-back is what checks
// the outcome. It signs only what it asked for, so a malicious or compromised gateway cannot make it
// sign anything else; otherwise exit 2, nothing signed or sent:
//   - chainId equal to CERTNET_CHAIN_ID (required before anything is signed; exit 1 without it);
//   - exactly one message, typeUrl `/` + dot-separated lowercase package segments of which one is
//     exactly `certnet` + `.MsgCreateDid` (did), `.MsgRegisterIssuer` (recognise) or
//     `.MsgCreateStatusList` (status-list; in `@type` form its list id and size are pinned);
//   - its bytes contain, as UTF-8, the DID, the signer address and the key's x and y (did), the
//     issuer DID, the display name and the type recognised (recognise), or the signer address and the
//     list id (status-list), and name no other did:certnet DID than the one meant (did, recognise);
//   - gas at most 2,000,000 and at most one fee coin of at most 1,000,000 (MAX_GAS, MAX_FEE_AMOUNT in
//     certnet-signer.ts: deliberate caps; raise them knowingly if a real network needs more).
//
// Needs IDENTRA_KEYS_DIR, CERTNET_GATEWAY_URL, CERTNET_NETWORK, CERTNET_CHAIN_ID when it signs (the
// chain id of CERTNET_NETWORK's chain, e.g. what the gateway's operator publishes) (CERTNET_GATEWAY_LOCAL_URL outside
// production; production, NODE_ENV or IDENTRA_DEPLOYMENT, refuses it and the `local` network). Every
// local check (the organisation directory is no link and not writable by group or others, no X.509
// issuing files beside the DID files, existing key files are regular files with mode 600 holding a
// usable key, did.json is a regular file, the directory is writable when something is to be written
// there) runs before anything is sent. Exit codes: 0 done; 1 refused (configuration or local files);
// 2 the gateway did not answer, refused, answered something else than the contract's success, gave a
// transaction this script does not sign, or the chain did not accept it (code ≠ 0), or what was written
// is not readable back in time; 3 the DID document on CertNet does not hold our key or is controlled by
// another account; 4 the trust registry's record does not recognise the issuer for its type (the
// accrediting body must correct it; nothing is repaired here). Nothing is written locally by a step
// that does not succeed.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { accessSync, constants, lstatSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

import { createCertNetTrustRegistry, isCertNetDid, normalizeEcPublicJwk, parseCertNetStatusList, productStageVct, VCT, VERIFIER_ROLE_TYPE, type HttpFetch } from '@identra/sdk-core';
import { createFileKeyStore } from '@identra/sdk-server';

import { certnetConfig, CertNetConfig } from '../config/env.validation';
import { createGatewayFetch } from '../vc/gateway-fetch';
import { HOSTED_ISSUERS, HOSTED_VERIFIERS, type HostedIssuerEntry } from '../vc/hosted-issuers';
import { MAX_FEE_AMOUNT, MAX_GAS, newAccountSecret, readAccount, UnsignedTxRefused, type CertNetAccount } from './certnet-signer';

const FRAGMENT = 'key-1';
const ACCOUNT_FILE = 'certnet-account.key';
const WRITE_TIMEOUT_MS = 30_000;
const MAX_BYTES = 65_536;
/** The read-back after a broadcast: the contract does not say whether `sync` waits for the block. */
const READBACK_TRIES = 8;
const READBACK_DELAY_MS = 1000;
/** The X.509 issuing files: an organisation issues on one path only (ADR-0020 decision 1). */
const ISSUING_FILES = ['vc', 'vc-product', 'status'].flatMap((f) => [`${f}.key.pem`, `${f}.chain.pem`]);
/** The entries of a status list created on CertNet (the contract's default, sent explicitly). */
const STATUS_LIST_ENTRIES = 1000;

class Stop extends Error {
  constructor(
    message: string,
    readonly exitCode: 1 | 2 | 3 | 4
  ) {
    super(message);
  }
}

interface Context {
  keysDir: string;
  certnet: CertNetConfig;
  fetch: HttpFetch;
  /** CERTNET_CHAIN_ID: the only chain id signed for; required by writeTx. */
  chainId: string | undefined;
  /** NODE_ENV or IDENTRA_DEPLOYMENT is production (certnetConfig refused any other spelling). */
  production: boolean;
}

type PublicJwk = { kty: 'EC'; crv: 'P-256'; x: string; y: string };

/** What the key store reads (sdk-server key-store.ts): a single PKCS#8 block. */
const PKCS8_PEM = /^-----BEGIN PRIVATE KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END PRIVATE KEY-----\s*$/;

/** A key file must be a regular file (not a link) readable by its owner only. */
function checkKeyFile(path: string, label: string): void {
  const st = lstatSync(path, { throwIfNoEntry: false });

  if (st === undefined) throw new Stop(`${label} is missing`, 1);
  if (!st.isFile() || (st.mode & 0o077) !== 0) throw new Stop(`${label} must be a regular file with mode 600`, 1);
}

/** The public key of did.key.pem, which must hold a PKCS#8 P-256 key: what the server's key store will accept. */
function publicJwkOf(path: string, label: string): PublicJwk {
  checkKeyFile(path, label);

  let jwk: { kty?: string; crv?: string; x?: string; y?: string };

  try {
    const pem = readFileSync(path, 'utf8');

    if (!PKCS8_PEM.test(pem)) throw new Error('not PKCS#8');
    jwk = createPublicKey(createPrivateKey(pem)).export({ format: 'jwk' });
  } catch {
    throw new Stop(`${label} is not a single PKCS#8 PEM private key`, 1);
  }

  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) throw new Stop(`${label} is not an EC P-256 key`, 1);

  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

/** The CertNet account of a key file (mnemonic or hex key); never prints or returns its content. */
function accountOf(path: string, label: string): CertNetAccount {
  checkKeyFile(path, label);

  try {
    return readAccount(readFileSync(path, 'utf8'));
  } catch {
    throw new Stop(`${label} holds neither a BIP-39 mnemonic nor a 64-hex-digit secp256k1 key`, 1);
  }
}

/** The DID chosen for a key: did:certnet:<network>:<first 16 bytes of its RFC 7638 thumbprint, hex>. */
function didFor(network: CertNetConfig['network'], jwk: PublicJwk): string {
  const thumbprint = createHash('sha256').update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest();

  return `did:certnet:${network}:${thumbprint.subarray(0, 16).toString('hex')}`;
}

/** The relation of the DID's key: an issuer signs credentials (assertionMethod), the verifier requests (authentication). */
type Relation = 'assertionMethod' | 'authentication';

/**
 * Why a DidResolutionResult is not `did` holding exactly `jwk` as its only verification method
 * `<did>#key-1` (controller the DID), listed alone in `relation`, not deactivated, with
 * `metadata.controllerAddress` (when given) our account; null when it is.
 */
function didMismatch(body: unknown, did: string, jwk: PublicJwk, account: string, relation: Relation): string | null {
  const { did: answered, document: doc, metadata } = (typeof body === 'object' && body !== null ? body : {}) as { did?: unknown; document?: Record<string, unknown>; metadata?: Record<string, unknown> };
  const notOurKey = `does not hold exactly this key as <did>#${FRAGMENT} in ${relation}`;

  if (answered !== did || typeof doc !== 'object' || doc === null || doc.id !== did) return notOurKey;

  const kid = `${did}#${FRAGMENT}`;
  const vms = doc.verificationMethod;
  const vm = (Array.isArray(vms) && vms.length === 1 ? vms[0] : null) as { id?: unknown; controller?: unknown; publicKeyJwk?: Record<string, unknown> } | null;
  // The SDK's own normaliser: refuses every private member and a point off the curve.
  const key = normalizeEcPublicJwk(vm?.publicKeyJwk);
  const listed = doc[relation];

  if (vm?.id !== kid || vm.controller !== did || key === null || key.x !== jwk.x || key.y !== jwk.y) return notOurKey;
  if (!Array.isArray(listed) || listed.length === 0 || !listed.every((entry) => entry === kid)) return notOurKey;

  const meta = typeof metadata === 'object' && metadata !== null ? metadata : {};

  if (doc.deactivated === true || meta.deactivated === true) return 'is deactivated';
  if (meta.controllerAddress !== undefined && meta.controllerAddress !== account) return `is controlled by another account than ${account}`;

  return null;
}

async function request(ctx: Context, method: 'GET' | 'POST' | 'PUT', path: string, body?: unknown): Promise<{ status: number; json: unknown }> {
  let res: Awaited<ReturnType<HttpFetch>>;

  try {
    res = await ctx.fetch(`${ctx.certnet.gatewayUrl}${path}`, {
      method,
      headers: { accept: 'application/json', ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      timeoutMs: WRITE_TIMEOUT_MS,
      maxBytes: MAX_BYTES
    });
  } catch {
    throw new Stop(`${method} ${path}: the gateway did not answer (unreachable, timeout, or an answer over 64 KB)`, 2);
  }

  const text = await res.text();

  try {
    return { status: res.status, json: JSON.parse(text) };
  } catch {
    return { status: res.status, json: null };
  }
}

/** The contract's error code of an answer, when it has a plausible one (never other content). */
const codeOf = (json: unknown) => {
  const code = (json as { code?: unknown } | null)?.code;

  return typeof code === 'string' && /^[A-Z_]{1,40}$/.test(code) ? code : '';
};

/** An operator's message for a refused Prepare or broadcast (contract 0.2.0 error codes). */
function refusal(step: string, status: number, json: unknown, account: string, what: string): Stop {
  const code = codeOf(json);
  const why =
    status === 403
      ? `refused (403${code ? ` ${code}` : ''}): this account (${account}) is not allowed to ${what}`
      : status === 409 && /ALREADY_EXISTS$/.test(code)
        ? `refused (409 ${code}): it already exists on CertNet; run the command again (it then reads it back)`
        : status === 409
          ? `refused (409${code ? ` ${code}` : ''}): most likely the account's sequence moved (another transaction from ${account} since Prepare); run the command again`
          : status === 429
            ? 'the gateway is rate limiting (429); wait a minute and run the command again'
            : status === 503
              ? `CertNet is unavailable (503${code ? ` ${code}` : ''}); run the command again later`
              : `answered HTTP ${status}${code ? ` ${code}` : ''}`;

  return new Stop(`${step}: ${why}`, 2);
}

/**
 * Prepare (POST `path` with our signerAddress), sign if it is exactly one `message` holding `contains`
 * on CERTNET_CHAIN_ID within the fee caps, broadcast; returns once the chain answered code 0.
 */
async function writeTx(
  ctx: Context,
  account: CertNetAccount,
  path: string,
  body: Record<string, unknown>,
  what: string,
  message: string,
  contains: string[],
  did?: string,
  exactJson?: Record<string, string | number>,
  fields?: Record<string, string>
): Promise<void> {
  if (!ctx.chainId) throw new Stop('set CERTNET_CHAIN_ID (the chain id of the CertNet network) before anything is signed; nothing was sent', 1);

  const prepared = await request(ctx, 'POST', path, { signerAddress: account.address, ...body });

  if (prepared.status !== 200) throw refusal(`POST ${path}`, prepared.status, prepared.json, account.address, what);

  let txBytes: string;

  try {
    txBytes = account.signTx(prepared.json, { chainId: ctx.chainId, message, contains, ...(did === undefined ? {} : { did }), ...(exactJson ? { exactJson } : {}), ...(fields ? { fields } : {}) });
  } catch (error) {
    if (error instanceof UnsignedTxRefused) throw new Stop(`POST ${path}: the gateway's transaction is not signed: ${error.message}; nothing was sent`, 2);
    throw error;
  }

  const sent = await request(ctx, 'POST', '/v1/tx/broadcast', { txBytes, mode: 'sync' });

  if (sent.status !== 200) throw refusal('POST /v1/tx/broadcast', sent.status, sent.json, account.address, what);

  const { code, txHash } = (sent.json ?? {}) as { code?: unknown; txHash?: unknown };

  if (code !== 0) {
    throw new Stop(`POST /v1/tx/broadcast: the chain did not accept the transaction (code ${Number.isSafeInteger(code) ? String(code) : 'missing'}); nothing local was written`, 2);
  }

  console.log(`certnet:register: broadcast by ${account.address}${typeof txHash === 'string' && /^[0-9A-Fa-f]{1,128}$/.test(txHash) ? `, tx ${txHash}` : ''}`);
}

/** GET `path` until it is no longer 404 (READBACK_TRIES); the 200 answer, else Stop. */
async function readBack(ctx: Context, path: string): Promise<unknown> {
  for (let attempt = 1; ; attempt += 1) {
    const { status, json } = await request(ctx, 'GET', path);

    if (status === 200) return json;
    if (status !== 404) throw new Stop(`GET ${path}: answered HTTP ${status}${codeOf(json) ? ` ${codeOf(json)}` : ''} while reading back what was written`, 2);
    if (attempt === READBACK_TRIES) {
      throw new Stop(`GET ${path}: still not found ${READBACK_TRIES} s after the broadcast; the chain accepted it, run the command again in a minute`, 2);
    }

    await sleep(READBACK_DELAY_MS);
  }
}

const present = (path: string) => lstatSync(path, { throwIfNoEntry: false }) !== undefined;

/**
 * The local checks of an organisation directory, before anything is sent: no link and not writable
 * by group or others, no X.509 issuing files (a link counts, even dangling), and did.json, if any
 * entry of that name exists, a regular file. True when did.json exists.
 */
function checkOrgDir(dir: string, org: string): boolean {
  const st = lstatSync(dir, { throwIfNoEntry: false });

  if (st?.isSymbolicLink()) throw new Stop(`orgs/${org} is a symbolic link`, 1);
  if (st === undefined || !st.isDirectory()) throw new Stop(`orgs/${org} is not a directory`, 1);
  if ((st.mode & 0o022) !== 0) throw new Stop(`orgs/${org} is writable by group or others; run chmod 700 on it`, 1);
  if (ISSUING_FILES.some((f) => present(join(dir, f)))) throw new Stop(`orgs/${org} holds X.509 issuing files; an organisation issues on one path only`, 1);

  const json = lstatSync(join(dir, 'did.json'), { throwIfNoEntry: false });

  if (json !== undefined && !json.isFile()) throw new Stop(`orgs/${org}/did.json must be a regular file (not a link)`, 1);

  return json !== undefined;
}

/** Creates a key file with mode 600 unless it exists (`wx`: an existing file is never replaced). */
function createOnce(path: string, content: () => string, label: string): void {
  try {
    writeFileSync(path, content(), { mode: 0o600, flag: 'wx' });
    console.log(`certnet:register: generated ${label} (mode 600)`);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
  }
}

/** Steps (a) and (b) for one organisation. */
async function registerDid(ctx: Context, org: string, relation: Relation): Promise<void> {
  const dir = join(ctx.keysDir, 'orgs', org);
  const keyPath = join(dir, 'did.key.pem');
  const accountPath = join(dir, ACCOUNT_FILE);
  const jsonPath = join(dir, 'did.json');
  const keyLabel = `orgs/${org}/did.key.pem`;
  const accountLabel = `orgs/${org}/${ACCOUNT_FILE}`;

  if (!present(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });

  const registered = checkOrgDir(dir, org);

  // Before any request: a DID created here whose did.json cannot be written would be an orphan
  // (production mounts the keys read-only). Both files present: nothing is written.
  if (!registered) {
    try {
      accessSync(dir, constants.W_OK | constants.X_OK);
    } catch {
      throw new Stop(`orgs/${org} is not writable; did.key.pem, ${ACCOUNT_FILE} and did.json must be written there`, 1);
    }
  }

  if (present(keyPath)) publicJwkOf(keyPath, keyLabel);
  // A new key would never match a DID that is already registered.
  else if (registered) throw new Stop(`orgs/${org}/did.json exists without did.key.pem: restore the key, or remove did.json to register a new DID`, 1);

  if (registered) {
    if (present(accountPath)) accountOf(accountPath, accountLabel);
    console.log(`certnet:register: ${org}: already registered (orgs/${org}/did.json), nothing sent`);
  } else {
    if (present(accountPath)) accountOf(accountPath, accountLabel);
    createOnce(keyPath, () => generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, keyLabel);
    createOnce(accountPath, () => `${newAccountSecret()}\n`, accountLabel);

    const publicKeyJwk = publicJwkOf(keyPath, keyLabel);
    const account = accountOf(accountPath, accountLabel);
    const did = didFor(ctx.certnet.network, publicKeyJwk);
    const didPath = `/v1/dids/${encodeURIComponent(did)}`;

    console.log(`certnet:register: ${org}: account ${account.address} (${accountLabel}), DID ${did}`);

    const existing = await request(ctx, 'GET', didPath);
    let answer: unknown;

    if (existing.status === 200) {
      answer = existing.json;
      console.log(`certnet:register: ${org}: ${did} is already on CertNet; checking it is ours`);
    } else if (existing.status === 404) {
      await writeTx(
        ctx,
        account,
        '/v1/dids',
        { did, network: ctx.certnet.network, verificationMethods: [{ idFragment: FRAGMENT, type: 'JsonWebKey2020', publicKeyJwk, purposes: [relation] }] },
        'create this DID',
        'MsgCreateDid',
        // The key as the message carries it (the fake gateway and the stub: the JWK's base64url x and y).
        [did, account.address, publicKeyJwk.x, publicKeyJwk.y],
        did
      );
      answer = await readBack(ctx, didPath);
    } else if (existing.status === 410) {
      throw new Stop(`GET ${didPath}: this DID is deactivated on CertNet; remove ${keyLabel} to register a new key under a new DID`, 3);
    } else {
      throw new Stop(`GET ${didPath}: answered HTTP ${existing.status}${codeOf(existing.json) ? ` ${codeOf(existing.json)}` : ''}; nothing sent`, 2);
    }

    const mismatch = didMismatch(answer, did, publicKeyJwk, account.address, relation);

    if (mismatch !== null) throw new Stop(`${did} on CertNet ${mismatch}; did.json was not written`, 3);

    writeFileSync(jsonPath, `${JSON.stringify({ did, kid: `${did}#${FRAGMENT}` }, null, 2)}\n`, { mode: 0o644, flag: 'wx' });
    console.log(`certnet:register: ${org}: registered ${did}, controller ${account.address} (orgs/${org}/did.json)`);
  }

  // What the server will load at start-up (the SDK key store's own checks).
  try {
    await createFileKeyStore(ctx.keysDir).didSigner!(org);
  } catch (error) {
    throw new Stop((error as Error).message, 1);
  }
}

type Recognition = { vcType: string; scopes: string[]; what: string; onlyThisType: boolean };

/**
 * What a hosted DID organisation is recognised for: a school for diplomas, a product organisation for
 * its stage only, the verifier for the verifier role only.
 */
function recognitionOf(issuer: Extract<HostedIssuerEntry, { identification: 'did' }> | 'verifier'): Recognition {
  if (issuer === 'verifier') return { vcType: VERIFIER_ROLE_TYPE, scopes: ['verification'], what: 'the verifier role', onlyThisType: true };
  if (issuer.kind === 'product') return { vcType: productStageVct(issuer.congDoan)!, scopes: ['supply-chain'], what: `product events of stage ${issuer.congDoan}`, onlyThisType: true };

  return { vcType: VCT.diploma, scopes: ['education'], what: 'diplomas', onlyThisType: false };
}

/** Step (c) for one organisation. */
async function recognise(ctx: Context, org: string, displayName: string, { vcType, scopes, what, onlyThisType }: Recognition): Promise<void> {
  const label = `orgs/${org}/did.json`;
  const dir = join(ctx.keysDir, 'orgs', org);
  let did: unknown;

  // ADR-0020 decision 14: recording recognition is an accrediting body's act, never the issuer's
  // in a real deployment; here only for test deployments.
  if (ctx.production || ctx.certnet.network === 'mainnet') throw new Stop('recognise is for test deployments only (refused in production and on mainnet)', 1);

  if (present(dir)) checkOrgDir(dir, org);

  try {
    did = (JSON.parse(readFileSync(join(dir, 'did.json'), 'utf8')) as { did?: unknown }).did;
  } catch {
    throw new Stop(`${label} is missing or not JSON; run \`npm run certnet:register -- did\` first`, 1);
  }

  if (!isCertNetDid(did, ctx.certnet.network)) throw new Stop(`${label}: did is not a did:certnet DID of ${ctx.certnet.network}`, 1);

  const recordPath = `/v1/trust-registry/issuers/${encodeURIComponent(did)}?vcType=${encodeURIComponent(vcType)}`;
  const existing = await request(ctx, 'GET', recordPath);
  let outcome: string;

  if (existing.status === 404) {
    const keyFile = process.env.CERTNET_ACCREDITOR_KEY_FILE;

    if (!keyFile || !isAbsolute(keyFile)) throw new Stop('set CERTNET_ACCREDITOR_KEY_FILE (an absolute path) to the accrediting body\'s account key file', 1);

    const accreditor = accountOf(keyFile, 'CERTNET_ACCREDITOR_KEY_FILE');

    console.log(`certnet:register: ${org}: recording the recognition of ${did}, signed by ${accreditor.address}`);
    await writeTx(ctx, accreditor, '/v1/trust-registry/issuers', { issuerDid: did, displayName, vcTypes: [vcType], scopes }, 'record issuers in the trust registry', 'MsgRegisterIssuer', [did, displayName, vcType], did);
    await readBack(ctx, recordPath);
    outcome = 'recognised';
  } else if (existing.status === 200) {
    outcome = 'already in the trust registry';
  } else {
    throw new Stop(`GET ${recordPath}: answered HTTP ${existing.status}${codeOf(existing.json) ? ` ${codeOf(existing.json)}` : ''}; nothing sent`, 2);
  }

  // Read back as a verifier does (recognised, this type held, within its dates): an existing record
  // may reject the issuer or lack the type, and the operator must not think it ready.
  let trust: Awaited<ReturnType<ReturnType<typeof createCertNetTrustRegistry>['lookupIssuer']>>;

  try {
    trust = await createCertNetTrustRegistry({ gatewayUrl: ctx.certnet.gatewayUrl, network: ctx.certnet.network, fetch: ctx.fetch }).lookupIssuer(did, vcType, new Date());
  } catch {
    throw new Stop(`${did}: ${outcome}, but the trust registry could not be read back (gateway error)`, 2);
  }

  if (!trust.trusted) {
    throw new Stop(
      `${did}: ${outcome}, but the trust registry says: NOT recognised for ${what} (${trust.detail}); verifiers will refuse its documents. The accrediting body must correct the record (recognition "recognized", vcTypes holding ${vcType})`,
      4
    );
  }

  // A product organisation is recognised for its own stage's type and nothing else (a record that also
  // holds another type would let it sign other stages), the verifier for its role only (a record also
  // holding a credential type would make it an issuer of those): an existing record must say exactly that.
  const types = (existing.json as { vcTypes?: unknown } | null)?.vcTypes;

  if (onlyThisType && existing.status === 200 && !(Array.isArray(types) && types.length === 1 && types[0] === vcType)) {
    throw new Stop(
      `${did}: ${outcome}, but its record holds vcTypes ${JSON.stringify(types)}, not exactly [${JSON.stringify(vcType)}] (${what} only); the accrediting body must correct the record`,
      4
    );
  }

  const name = trust.displayName ? `, shown as ${JSON.stringify(trust.displayName)} beside the DID` : ', without a usable display name (verifiers show the DID only)';

  console.log(`certnet:register: ${org}: ${did}: ${outcome}; the trust registry says: recognised for ${what}${name}`);
}

/**
 * Step `status-list`: the list identra-<org>-<n> on CertNet, owned by the organisation's account
 * (the same list the server's status queue creates; DESIGN A2). Exit 3 when another account owns it.
 */
async function statusList(ctx: Context, org: string, n: number): Promise<void> {
  const dir = join(ctx.keysDir, 'orgs', org);
  const accountLabel = `orgs/${org}/${ACCOUNT_FILE}`;
  const id = `identra-${org}-${n}`;
  const path = `/v1/credential-statuses/${encodeURIComponent(id)}`;

  checkOrgDir(dir, org);

  const account = accountOf(join(dir, ACCOUNT_FILE), accountLabel);
  const owned = (json: unknown) => {
    const list = parseCertNetStatusList(id, json);

    if (!list) throw new Stop(`GET ${path}: the answer is not the contract's status list`, 2);
    if (list.owner !== account.address) throw new Stop(`${id} on CertNet is owned by ${list.owner}, not ${account.address} (${accountLabel})`, 3);
  };
  const existing = await request(ctx, 'GET', path);

  if (existing.status === 200) {
    owned(existing.json);
    console.log(`certnet:register: ${org}: ${id} is already on CertNet, owned by ${account.address}; nothing sent`);

    return;
  }

  if (existing.status !== 404) throw new Stop(`GET ${path}: answered HTTP ${existing.status}${codeOf(existing.json) ? ` ${codeOf(existing.json)}` : ''}; nothing sent`, 2);

  await writeTx(ctx, account, '/v1/credential-statuses', { statusListId: id, maxIndex: STATUS_LIST_ENTRIES }, 'create status lists', 'MsgCreateStatusList', [account.address, id], undefined, {
    signer: account.address,
    statusListId: id,
    maxIndex: STATUS_LIST_ENTRIES
  }, { status_list_id: id, max_index: String(STATUS_LIST_ENTRIES) });
  owned(await readBack(ctx, path));
  console.log(`certnet:register: ${org}: created ${id} (maxIndex ${STATUS_LIST_ENTRIES}), owned by ${account.address}`);
}

const DID_ISSUERS: readonly string[] = HOSTED_ISSUERS.filter((i) => i.identification === 'did').map((i) => i.name);
const DID_VERIFIERS = HOSTED_VERIFIERS.filter((v) => v.identification === 'did');
const DID_ORGS: readonly string[] = [...DID_ISSUERS, ...DID_VERIFIERS.map((v) => v.name)];
const HELP = `usage: npm run certnet:register [-- did | recognise [<org>] | status-list <org> [<n>] | help]
  did        create the DID of each hosted DID organisation on CertNet (contract 0.2.0: Prepare, sign here, broadcast, read back);
             an issuer's key in assertionMethod, the verifier's in authentication
  recognise  record it in the trust registry (test deployments only), signed by CERTNET_ACCREDITOR_KEY_FILE: a school
             for diplomas, a product organisation for its own stage's type only (<product event vct>/cong-doan/<stage>),
             the verifier for the verifier role only (${VERIFIER_ROLE_TYPE})
  (none)     both
  <org>      only this organisation, one of: ${DID_ORGS.join(', ')} (default: all)
  status-list <org> [<n>]
             create the status list identra-<org>-<n> (default n 1, maxIndex ${STATUS_LIST_ENTRIES}) of a DID issuer on CertNet,
             signed by its account key, and read it back owned by that account; one of: ${DID_ISSUERS.join(', ')}
Environment: IDENTRA_KEYS_DIR, CERTNET_GATEWAY_URL, CERTNET_NETWORK, CERTNET_GATEWAY_LOCAL_URL (not in production),
  CERTNET_CHAIN_ID (required to sign: the only chain id signed for),
  CERTNET_ACCREDITOR_KEY_FILE (recognise, when the record is to be written).
Key files (mode 600, never printed): orgs/<org>/did.key.pem (P-256, the DID's key) and orgs/<org>/${ACCOUNT_FILE}
  (the transaction key: a BIP-39 mnemonic or 64 hex digits; created if absent, or put an existing funded account there).
Only messages in protobuf-Any JSON form { typeUrl, value: base64 } are signed: contract 0.2.0 does not define
  \`messages\` and CertNet's protobuf message definitions are not in its package; any other form stops, nothing signed.
Only what was asked for is signed, anything else stops (exit 2), nothing signed: chainId = CERTNET_CHAIN_ID; exactly one
  message, typeUrl /<lowercase package with a segment exactly "certnet">.MsgCreateDid (did), .MsgRegisterIssuer
  (recognise) or .MsgCreateStatusList (status-list), its bytes holding the DID, signer address and key x/y (did), the
  issuer DID, display name and type recognised (recognise), or the signer address and list id (status-list), and
  naming no other did:certnet DID; gas <= ${MAX_GAS}
  and at most one fee coin of amount <= ${MAX_FEE_AMOUNT} (deliberate caps in certnet-signer.ts).`;

async function main(): Promise<void> {
  const step = process.argv[2] ?? 'all';
  const keysDir = process.env.IDENTRA_KEYS_DIR;

  if (step === 'help' && process.argv.length === 3) return void console.log(HELP);
  const only = process.argv[3];
  const listNumber = step === 'status-list' ? (process.argv[4] ?? '1') : undefined;

  if (step === 'status-list') {
    if (only === undefined || !DID_ISSUERS.includes(only) || process.argv.length > 5 || !/^[1-9][0-9]{0,8}$/.test(listNumber!)) throw new Stop(HELP, 1);
  } else if (!['all', 'did', 'recognise'].includes(step) || process.argv.length > 4 || (only !== undefined && !DID_ORGS.includes(only))) throw new Stop(HELP, 1);
  if (!keysDir || !isAbsolute(keysDir)) throw new Stop('set IDENTRA_KEYS_DIR (an absolute path)', 1);

  let certnet: CertNetConfig | null;

  try {
    certnet = certnetConfig(process.env);
  } catch (error) {
    throw new Stop((error as Error).message, 1);
  }

  if (!certnet) throw new Stop('DPKI is not configured: set CERTNET_GATEWAY_URL and CERTNET_NETWORK', 1);

  const chainId = process.env.CERTNET_CHAIN_ID || undefined;

  if (chainId !== undefined && !/^[\x21-\x7e]{1,64}$/.test(chainId)) throw new Stop('CERTNET_CHAIN_ID is not a chain id (1-64 printable ASCII characters, no space)', 1);

  const ctx: Context = {
    keysDir,
    certnet,
    chainId,
    // The only write-enabled gateway fetch: the server's own is read-only.
    fetch: createGatewayFetch({ gatewayUrl: certnet.gatewayUrl, ...(certnet.localUrl ? { localUrl: certnet.localUrl } : {}), write: true }),
    production: process.env.NODE_ENV === 'production' || process.env.IDENTRA_DEPLOYMENT === 'production'
  };

  if (step === 'status-list') return statusList(ctx, only!, Number(listNumber));

  for (const issuer of HOSTED_ISSUERS) {
    if (issuer.identification !== 'did' || (only !== undefined && issuer.name !== only)) continue;
    if (step !== 'recognise') await registerDid(ctx, issuer.name, 'assertionMethod');
    if (step !== 'did') await recognise(ctx, issuer.name, issuer.display.vi, recognitionOf(issuer));
  }

  for (const verifier of DID_VERIFIERS) {
    if (only !== undefined && verifier.name !== only) continue;
    if (step !== 'recognise') await registerDid(ctx, verifier.name, 'authentication');
    if (step !== 'did') await recognise(ctx, verifier.name, verifier.display!.vi, recognitionOf('verifier'));
  }
}

main().catch((error: unknown) => {
  // Messages name files, steps, HTTP statuses, contract codes and addresses, never key material.
  const code = (error as NodeJS.ErrnoException | null)?.code;

  console.error(`certnet:register refused: ${error instanceof Stop ? error.message : `unexpected error${typeof code === 'string' ? ` (${code})` : ''}`}`);
  process.exitCode = error instanceof Stop ? error.exitCode : 2;
});
