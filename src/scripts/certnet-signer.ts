// The CertNet transaction signer (ADR-0020 decision 14) of `npm run certnet:register` and of the status
// queue (src/vc/certnet-status-queue.ts, ADR-0020 addendum 2026-12-12). Only those two import it
// (test/certnet-signer.test.ts checks the imports): the API process loads this module and the
// libraries below only when CERTNET_STATUS_LISTS is on, to sign the status-list writes of the hosted
// DID issuers with their account keys (orgs/<org>/certnet-account.key).
//
// An account is a secp256k1 key, from a BIP-39 mnemonic (path m/44'/118'/0'/0/0, the Cosmos one) or
// a raw 32-byte key in hex; its address is bech32 `certnet` of RIPEMD160(SHA256(compressed key)).
// signTx() signs an UnsignedTxResponse of contract 0.2.0 (3-openapi-0.2.0.yaml) in SIGN_MODE_DIRECT
// and returns the TxRaw for POST /v1/tx/broadcast. The four Cosmos messages (TxBody, AuthInfo,
// SignDoc, TxRaw, with Any, SignerInfo, ModeInfo, Fee, Coin and secp256k1 PubKey) are encoded here
// by hand, proto3 style: a scalar or string equal to its default is omitted.
//
// Known gap of the contract: it says only that `messages` is "an array of objects", and CertNet's
// protobuf definitions are not in the package. Two forms are signed: protobuf-Any JSON
// `{ "typeUrl": string, "value": "<base64>" }` (`value` taken as opaque bytes), and the JSON form the
// CertNet testnet gateway answers, `{ "@type": "/certnet.<module>.v1.<Msg>", <snake_case fields> }`,
// for the messages in CERTNET_MESSAGES only: their field numbers were read on 11/12/2026 from the
// chain's own CLI (`certnetd tx encode` on certnet-testnet-1, then decoding the bytes), all fields
// strings. Any other type, an unknown or missing field, or a non-string value is refused, never
// guessed. The read-back after the broadcast is what checks the outcome. The two x/credstatus messages
// (MsgCreateStatusList, MsgUpdateStatusEntry; numbers read 12/12/2026) are signed in `@type` form only when
// every field they carry, but the creator and empty strings, is named in `SignIntent.fields`. Their
// protobuf-Any form is NOT signed as opaque bytes (a gateway could put another index, `revoked`, or a
// smaller maxIndex there, and a revocation is final): only when `value` is UTF-8 JSON of an object whose
// keys and values are exactly `SignIntent.exactJson`, written canonically as JSON.stringify writes it
// (the fake gateway's encoding; a real chain would reject such bytes, so signing them changes nothing
// there). Protobuf bytes, extra, missing or different fields, duplicate keys: refused. With `SignIntent.fields` a message in
// `@type` form must also carry each named field with exactly that value (compared before encoding); when
// the status messages' `@type` form is enabled later, the caller must name every field there.
// Known limit: the gateway chooses `sequence`, so a signed (and so approved) message could be held and
// broadcast later (a replay of an approved message); the status queue reads the list before every write
// and syncs entries to the ledger, but cannot stop such a replay.
//
// The caller states what it means to sign (SignIntent) and anything else is refused, so a malicious or
// compromised gateway cannot have this key sign another transaction: the chain id must be the
// configured one; exactly one message, whose typeUrl is `/` + dot-separated lowercase package segments
// of which one is exactly `certnet` + `.` + the intended message name (CertNet's real package path is
// not in the contract); its bytes must contain the intended values (UTF-8) and name no `did:certnet:`
// DID other than the intended one (a run of DID characters after `did:certnet:` must be exactly it,
// so `<did>#key-1` passes); gas at most MAX_GAS and at
// most one fee coin of at most MAX_FEE_AMOUNT. The caps are deliberate: an operator raises them
// knowingly if a real network ever needs more.
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bech32 } from '@scure/base';
import { HDKey } from '@scure/bip32';
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

export const ADDRESS_PREFIX = 'certnet';
const HD_PATH = "m/44'/118'/0'/0/0";
const SECP256K1_PUBKEY = '/cosmos.crypto.secp256k1.PubKey';
const SIGN_MODE_DIRECT = 1n;
const UINT64_MAX = (1n << 64n) - 1n;
/** Highest gas limit signed. */
export const MAX_GAS = 2_000_000n;
/** Highest fee signed, in the fee coin's base unit (whatever its denom). */
export const MAX_FEE_AMOUNT = 1_000_000n;
const MESSAGE_NAME = /^Msg[A-Z][A-Za-z0-9]*$/;
const PACKAGE_SEGMENT = '[a-z][a-z0-9_]*';

/** What the caller means to sign; signTx refuses any other transaction. */
export interface SignIntent {
  /** The configured chain id (CERTNET_CHAIN_ID). */
  chainId: string;
  /** The one message's name, e.g. `MsgCreateDid`. */
  message: string;
  /** Values the message bytes must contain as UTF-8 (e.g. the DID, the signer address). */
  contains: readonly string[];
  /** The only did:certnet DID the message may name (also required in it); unset: not checked. */
  did?: string;
  /**
   * A message in the gateway's `@type` JSON form must hold each of these fields with exactly this
   * value (compared before encoding; the server encodes from them). `contains` applies to both forms.
   */
  fields?: Readonly<Record<string, string>>;
  /** Required for the status-list messages in protobuf-Any form: `value` must be UTF-8 JSON of exactly this object. */
  exactJson?: Readonly<Record<string, string | number>>;
}

/** A field of a message in `@type` form: one string, a repeated string, or a uint64 sent as a decimal string. */
type FieldKind = 'string' | 'strings' | 'uint64';

/** The status-list messages of x/credstatus: a revocation is final, so every field they carry is pinned by the caller. */
const STATUS_MESSAGES = ['MsgCreateStatusList', 'MsgUpdateStatusEntry'];

const DID_IN_BYTES = /did:certnet:[A-Za-z0-9._%:-]*/g;

/** `/` + lowercase package segments, one of them exactly `certnet`, + `.` + name; nothing looser. */
const typeUrlPattern = (name: string) => new RegExp(`^/(?:${PACKAGE_SEGMENT}\\.)*certnet\\.(?:${PACKAGE_SEGMENT}\\.)*${name}$`);

/** An UnsignedTxResponse this module will not sign; the message says why (never key material). */
export class UnsignedTxRefused extends Error {}

export interface CertNetAccount {
  readonly address: string;
  /** base64 TxRaw of `unsigned` signed by this account; UnsignedTxRefused when it is not signable or not `intent`. */
  signTx(unsigned: unknown, intent: SignIntent): string;
}

/** A new 24-word English mnemonic (256 bits), for a new account file. */
export const newAccountSecret = () => generateMnemonic(wordlist, 256);

export const addressOf = (compressedPublicKey: Uint8Array) => bech32.encode(ADDRESS_PREFIX, bech32.toWords(ripemd160(sha256(compressedPublicKey))));

/**
 * The account of a key file's text: a BIP-39 English mnemonic (words separated by any whitespace)
 * or 64 hex digits; surrounding whitespace ignored. Throws an Error without the text otherwise.
 */
export function readAccount(text: string): CertNetAccount {
  const trimmed = text.trim();
  let privateKey: Uint8Array;

  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    privateKey = Uint8Array.from(Buffer.from(trimmed, 'hex'));
  } else {
    const words = trimmed.split(/\s+/).join(' ');

    if (!validateMnemonic(words, wordlist)) throw new Error('neither a BIP-39 mnemonic nor a 64-hex-digit secp256k1 key');

    const derived = HDKey.fromMasterSeed(mnemonicToSeedSync(words)).derive(HD_PATH).privateKey;

    if (!derived) throw new Error('the mnemonic gave no private key');
    privateKey = derived;
  }

  if (!secp256k1.utils.isValidSecretKey(privateKey)) throw new Error('not a valid secp256k1 private key');

  const publicKey = secp256k1.getPublicKey(privateKey, true);
  const address = addressOf(publicKey);

  return {
    address,
    signTx(unsigned, intent) {
      const tx = checkIntent(checkUnsignedTx(unsigned, address, intent?.fields), intent);
      const bodyBytes = message(...tx.messages.map((m) => bytesField(1, message(stringField(1, m.typeUrl), bytesField(2, m.value)))));
      const signerInfo = message(
        bytesField(1, message(stringField(1, SECP256K1_PUBKEY), bytesField(2, message(bytesField(1, publicKey))))),
        bytesField(2, message(bytesField(1, message(uintField(1, SIGN_MODE_DIRECT))))),
        uintField(3, tx.sequence)
      );
      const fee = message(...tx.fee.amount.map((c) => bytesField(1, message(stringField(1, c.denom), stringField(2, c.amount)))), uintField(2, tx.fee.gas));
      const authInfoBytes = message(bytesField(1, signerInfo), bytesField(2, fee));
      const signDoc = message(bytesField(1, bodyBytes), bytesField(2, authInfoBytes), stringField(3, tx.chainId), uintField(4, tx.accountNumber));
      // sha256 of the SignDoc, signed as a digest; low-S (Cosmos refuses the malleable high-S form).
      const signature = secp256k1.sign(sha256(signDoc), privateKey, { prehash: false, lowS: true, format: 'compact' });

      return Buffer.from(message(bytesField(1, bodyBytes), bytesField(2, authInfoBytes), bytesField(3, signature))).toString('base64');
    }
  };
}

interface UnsignedTx {
  chainId: string;
  accountNumber: bigint;
  sequence: bigint;
  fee: { amount: Array<{ denom: string; amount: string }>; gas: bigint };
  /** `encoded`: built here from the `@type` form, every field pinned by `fields`; else a caller-supplied Any. */
  messages: Array<{ typeUrl: string; value: Uint8Array; encoded?: true }>;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const DECIMAL = /^(0|[1-9][0-9]{0,19})$/;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

/** A uint64 sent as a decimal JSON string (the contract's accountNumber, sequence, gas), as a BigInt. */
function uint64(v: unknown, name: string): bigint {
  if (typeof v !== 'string' || !DECIMAL.test(v) || BigInt(v) > UINT64_MAX) throw new UnsignedTxRefused(`${name} is not a uint64 decimal string`);

  return BigInt(v);
}

/** The answer as a transaction of `address` this module can sign, or UnsignedTxRefused. */
function checkUnsignedTx(u: unknown, address: string, fields?: SignIntent['fields']): UnsignedTx {
  if (!isObject(u)) throw new UnsignedTxRefused('the answer is not an UnsignedTxResponse');
  if (u.mode !== 'non_custodial') throw new UnsignedTxRefused('mode is not non_custodial');
  if (u.signerAddress !== address) throw new UnsignedTxRefused(`signerAddress is not this account (${address})`);
  if (typeof u.chainId !== 'string' || !/^[\x21-\x7e]{1,64}$/.test(u.chainId)) throw new UnsignedTxRefused('chainId is not a chain id');

  const fee = u.fee;

  if (!isObject(fee) || !Array.isArray(fee.amount)) throw new UnsignedTxRefused('fee is not a TxFee');

  const amount = fee.amount.map((c: unknown) => {
    if (!isObject(c) || typeof c.denom !== 'string' || c.denom === '' || typeof c.amount !== 'string' || !DECIMAL.test(c.amount)) throw new UnsignedTxRefused('fee.amount is not a list of coins');

    return { denom: c.denom, amount: c.amount };
  });

  if (!Array.isArray(u.messages) || u.messages.length === 0) throw new UnsignedTxRefused('the transaction has no message');

  const messages = u.messages.map((m: unknown, i: number) => {
    if (isObject(m) && '@type' in m) return encodeCertNetMessage(m, i, fields);

    const any = isObject(m) && Object.keys(m).sort().join() === 'typeUrl,value' ? m : null;

    if (!any || typeof any.typeUrl !== 'string' || !/^\/[\x21-\x7e]{1,255}$/.test(any.typeUrl) || typeof any.value !== 'string' || !BASE64.test(any.value) || Buffer.from(any.value, 'base64').toString('base64') !== any.value) {
      throw new UnsignedTxRefused(
        `messages[${i}] is not in protobuf-Any JSON form { typeUrl, value: base64 }; signing another form needs CertNet's protobuf message definitions, which contract 0.2.0 does not include`
      );
    }

    return { typeUrl: any.typeUrl, value: Uint8Array.from(Buffer.from(any.value, 'base64')) };
  });

  return {
    chainId: u.chainId,
    accountNumber: uint64(u.accountNumber, 'accountNumber'),
    sequence: uint64(u.sequence, 'sequence'),
    fee: { amount, gas: uint64(fee.gas, 'fee.gas') },
    messages
  };
}

/**
 * CertNet messages signed from the gateway's `@type` JSON form: field name → [field number, repeated].
 * Every field is a proto3 string (an empty one is omitted, as the chain encodes it). Read from
 * `certnetd tx encode` on certnet-testnet-1 (11/12/2026); test/certnet-signer.test.ts holds the
 * bytes the chain produced and checks this table gives the same.
 */
export const CERTNET_MESSAGES: Readonly<Record<string, Readonly<Record<string, readonly [number, FieldKind]>>>> = {
  '/certnet.did.v1.MsgCreateDid': {
    creator: [1, 'string'], did: [2, 'string'], key_fragment: [3, 'string'], jwk_kty: [4, 'string'], jwk_crv: [5, 'string'], jwk_x: [6, 'string'], jwk_y: [7, 'string']
  },
  '/certnet.trust.v1.MsgRegisterIssuer': {
    creator: [1, 'string'], issuer_did: [2, 'string'], scopes: [3, 'strings'], vc_types: [4, 'strings'], accrediting_body_id: [5, 'string'],
    accrediting_body_name: [6, 'string'], display_name: [7, 'string'], valid_from: [8, 'string'], valid_until: [9, 'string']
  },
  // Read 12/12/2026 the same way (`certnetd tx credstatus … --generate-only`, then `certnetd tx encode`): the numbers are
  // uint64 varints sent as decimal JSON strings; `status` is a string ("valid" | "suspended" | "revoked").
  '/certnet.credstatus.v1.MsgCreateStatusList': { creator: [1, 'string'], status_list_id: [2, 'string'], max_index: [3, 'uint64'] },
  '/certnet.credstatus.v1.MsgUpdateStatusEntry': {
    creator: [1, 'string'], status_list_id: [2, 'string'], index: [3, 'uint64'], status: [4, 'string'], reason: [5, 'string']
  }
};

/** A message in the gateway's `@type` JSON form, encoded as the chain does, or UnsignedTxRefused. */
function encodeCertNetMessage(raw: Record<string, unknown>, i: number, fields?: SignIntent['fields']): { typeUrl: string; value: Uint8Array; encoded: true } {
  const typeUrl = raw['@type'];
  const layout = typeof typeUrl === 'string' && Object.hasOwn(CERTNET_MESSAGES, typeUrl) ? CERTNET_MESSAGES[typeUrl] : undefined;
  // The gateway writes a uint64 as a JSON number (certnetd as a decimal string): an exact one (a non-negative safe
  // integer) is read as its decimal string; any other number stays a number and is refused below.
  const m = Object.fromEntries(
    Object.entries(raw).map(([k, v]) => [k, layout?.[k]?.[1] === 'uint64' && Number.isSafeInteger(v) && (v as number) >= 0 ? String(v) : v])
  );
  const name = typeof typeUrl === 'string' ? typeUrl.slice(typeUrl.lastIndexOf('.') + 1) : '';

  // A status message carries no field the caller did not name, except its creator (the signing account, checked
  // through `contains`) and empty strings (which encode to nothing): no other index, status, list or size slips in.
  if (layout && STATUS_MESSAGES.includes(name)) {
    for (const [field, v] of Object.entries(m)) {
      if (field === '@type' || field === 'creator' || v === '' || Object.hasOwn(fields ?? {}, field)) continue;
      throw new UnsignedTxRefused(`messages[${i}].${field} is not named in the intent's fields (every field of ${name} must be)`);
    }
  }

  // Exactly what the caller means to write, before anything is encoded.
  for (const [field, expected] of Object.entries(fields ?? {})) {
    if (!Object.hasOwn(m, field) || m[field] !== expected) throw new UnsignedTxRefused(`messages[${i}].${field} is not ${JSON.stringify(expected)}`);
  }

  if (!layout) throw new UnsignedTxRefused(`messages[${i}] has @type ${JSON.stringify(typeUrl)}, which this signer has no field numbers for`);

  const parts: Array<[number, Uint8Array]> = [];

  for (const [name, v] of Object.entries(m)) {
    if (name === '@type') continue;

    const field = Object.hasOwn(layout, name) ? layout[name] : undefined;

    if (!field) throw new UnsignedTxRefused(`messages[${i}] (${typeUrl}) has the unknown field ${JSON.stringify(name)}`);

    const [no, kind] = field;

    if (kind === 'uint64') {
      // Zero is omitted (proto3), as the chain writes it.
      parts.push([no, uintField(no, uint64(v, `messages[${i}].${name}`))]);
      continue;
    }

    const repeated = kind === 'strings';
    const values = repeated ? v : [v];

    if (!Array.isArray(values) || values.some((s) => typeof s !== 'string')) throw new UnsignedTxRefused(`messages[${i}].${name} is not ${repeated ? 'a list of strings' : 'a string'}`);
    // A repeated string is written even when empty; a singular one is omitted when empty (proto3).
    for (const s of values as string[]) parts.push([no, repeated ? bytesField(no, new TextEncoder().encode(s)) : stringField(no, s)]);
  }

  for (const name of Object.keys(layout)) if (!(name in m)) throw new UnsignedTxRefused(`messages[${i}] (${typeUrl}) has no ${name}`);

  // Field-number order, entries of a repeated field in their order (stable sort), as the chain writes them.
  parts.sort((a, b) => a[0] - b[0]);

  return { typeUrl: typeUrl as string, value: message(...parts.map(([, bytes]) => bytes)), encoded: true };
}

/** A status message's Any bytes: exactly `intent.exactJson` as canonical UTF-8 JSON, else UnsignedTxRefused. */
function checkExactJson(bytes: Buffer, intent: SignIntent): void {
  const expected = intent.exactJson;

  if (!isObject(expected)) throw new UnsignedTxRefused(`the ${intent.message} message is signed only against SignIntent.exactJson, which is missing`);

  let parsed: unknown;

  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);

    parsed = JSON.parse(text);
    // Canonical only (as JSON.stringify writes it): no duplicate key, no padding to hide one.
    if (JSON.stringify(parsed) !== text) parsed = undefined;
  } catch {
    parsed = undefined;
  }

  const keys = isObject(parsed) ? Object.keys(parsed).sort() : null;
  const exact =
    keys !== null &&
    keys.join('\u0000') === Object.keys(expected).sort().join('\u0000') &&
    keys.every((k) => (parsed as Record<string, unknown>)[k] === expected[k]);

  if (!exact) throw new UnsignedTxRefused(`the ${intent.message} message is not exactly ${JSON.stringify(expected)} (only that JSON form is signed for it)`);
}

/** `tx` when it is exactly what `intent` states, else UnsignedTxRefused. */
function checkIntent(tx: UnsignedTx, intent: SignIntent): UnsignedTx {
  // A JavaScript caller may omit the intent: never sign then.
  if (typeof intent?.message !== 'string' || !MESSAGE_NAME.test(intent.message)) throw new Error('signTx needs a SignIntent whose message is a message name (MsgCreateDid, ...)');
  if (!intent.chainId || tx.chainId !== intent.chainId) throw new UnsignedTxRefused(`chainId ${JSON.stringify(tx.chainId)} is not the configured CERTNET_CHAIN_ID ${JSON.stringify(intent.chainId)}`);
  if (tx.messages.length !== 1) throw new UnsignedTxRefused(`the transaction has ${tx.messages.length} messages; exactly one (${intent.message}) is signed`);

  const [{ typeUrl, value, encoded }] = tx.messages as [UnsignedTx['messages'][number]];

  if (!typeUrlPattern(intent.message).test(typeUrl)) throw new UnsignedTxRefused(`the message type ${JSON.stringify(typeUrl)} is not CertNet's ${intent.message}`);

  const bytes = Buffer.from(value);

  // The `@type` form was pinned field by field while encoding; a caller-supplied Any must be exactly intent.exactJson.
  if (STATUS_MESSAGES.includes(intent.message) && !encoded) checkExactJson(bytes, intent);

  for (const expected of intent.contains) {
    if (!bytes.includes(Buffer.from(expected, 'utf8'))) throw new UnsignedTxRefused(`the ${intent.message} message does not contain ${expected}`);
  }

  if (intent.did !== undefined) {
    // latin1: one character per byte, so arbitrary protobuf bytes never fail to decode.
    const named = bytes.toString('latin1').match(DID_IN_BYTES) ?? ([] as string[]);

    if (!named.includes(intent.did)) throw new UnsignedTxRefused(`the ${intent.message} message does not name ${intent.did}`);
    if (named.some((d) => d !== intent.did)) throw new UnsignedTxRefused(`the ${intent.message} message names another DID than ${intent.did}`);
  }

  if (tx.fee.gas > MAX_GAS) throw new UnsignedTxRefused(`fee.gas ${tx.fee.gas} is over the cap ${MAX_GAS}`);
  if (tx.fee.amount.length > 1) throw new UnsignedTxRefused(`the fee has ${tx.fee.amount.length} coins; at most one is signed`);
  if (tx.fee.amount.some((c) => BigInt(c.amount) > MAX_FEE_AMOUNT)) throw new UnsignedTxRefused(`the fee is over the cap ${MAX_FEE_AMOUNT}`);

  return tx;
}

// ---- protobuf, the four messages' needs only: varint (wire type 0) and length-delimited (2) ----

const EMPTY = new Uint8Array(0);

function varint(n: bigint): Uint8Array {
  const out: number[] = [];

  for (; n > 0x7fn; n >>= 7n) out.push(Number(n & 0x7fn) | 0x80);
  out.push(Number(n));

  return Uint8Array.from(out);
}

const message = (...fields: Uint8Array[]) => Uint8Array.from(Buffer.concat(fields));
/** Length-delimited field, always written (embedded messages, repeated entries, non-empty bytes). */
const bytesField = (no: number, bytes: Uint8Array) => message(varint(BigInt((no << 3) | 2)), varint(BigInt(bytes.length)), bytes);
const stringField = (no: number, s: string) => (s === '' ? EMPTY : bytesField(no, new TextEncoder().encode(s)));
const uintField = (no: number, v: bigint) => (v === 0n ? EMPTY : message(varint(BigInt(no << 3)), varint(v)));
