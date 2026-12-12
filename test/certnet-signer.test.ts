// The CertNet transaction signer of certnet:register and the status queue (src/scripts/certnet-signer.ts,
// ADR-0020 decision 14 and addendum 2026-12-12): address derivation, known-answer transactions, the
// refusals, the status-list intents with `fields`, and that only the script and the status queue
// import it and its libraries (the API process loads them only when CERTNET_STATUS_LISTS is on).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, it } from 'node:test';

import { addressOf, MAX_FEE_AMOUNT, MAX_GAS, readAccount, UnsignedTxRefused, type SignIntent } from '../src/scripts/certnet-signer';

// CertNet's PUBLISHED localnet test wallet (docs/certnet/spec-2026-12-03/2-test-vectors.md section 4):
// a well-known BIP-39 test mnemonic with no value anywhere; not a secret.
const LOCALNET_TEST_MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const LOCALNET_TEST_ADDRESS = 'certnet19rl4cm2hmr8afy4kldpxz3fka4jguq0a5dwu2p';

const VALUE_1 = 'eyJzaWduZXIiOiJjZXJ0bmV0MTlybDRjbTJobXI4YWZ5NGtsZHB4ejNma2E0amd1cTBhNWR3dTJwIiwiZGlkIjoiZGlkOmNlcnRuZXQ6bG9jYWw6MDAxMTIyMzM0NDU1NjY3Nzg4OTlhYWJiY2NkZGVlZmYiLCJ2ZXJpZmljYXRpb25NZXRob2RzIjpbeyJpZEZyYWdtZW50Ijoia2V5LTEiLCJ0eXBlIjoiSnNvbldlYktleTIwMjAiLCJwdWJsaWNLZXlKd2siOnsia3R5IjoiRUMiLCJjcnYiOiJQLTI1NiIsIngiOiJheGZSOHVFc1FrZjR2T2JsWTZSQThuY0RmWUV0NnpPZzlLRTVSZGlZd3BZIiwieSI6IlQtTkM0djRhZjV1TzUtdEtmQS1lRml2T00xZHJNVjdPeTdaQWFEZV9VZlUifSwicHVycG9zZXMiOlsiYXNzZXJ0aW9uTWV0aG9kIl19XX0=';
const VALUE_2 = 'eyJzaWduZXIiOiJjZXJ0bmV0MTlybDRjbTJobXI4YWZ5NGtsZHB4ejNma2E0amd1cTBhNWR3dTJwIiwiZGlkIjoiZGlkOmNlcnRuZXQ6bG9jYWw6Y2MiLCJ2ZXJpZmljYXRpb25NZXRob2RzIjpbeyJpZEZyYWdtZW50Ijoia2V5LTEiLCJ0eXBlIjoiSnNvbldlYktleTIwMjAiLCJwdWJsaWNLZXlKd2siOnsia3R5IjoiRUMiLCJjcnYiOiJQLTI1NiIsIngiOiJheGZSOHVFc1FrZjR2T2JsWTZSQThuY0RmWUV0NnpPZzlLRTVSZGlZd3BZIiwieSI6IlQtTkM0djRhZjV1TzUtdEtmQS1lRml2T00xZHJNVjdPeTdaQWFEZV9VZlUifSwicHVycG9zZXMiOlsiYXNzZXJ0aW9uTWV0aG9kIl19XX0=';
const unsigned = (over: Record<string, unknown> = {}) => ({
  mode: 'non_custodial',
  chainId: 'certnet-fake-local',
  signerAddress: LOCALNET_TEST_ADDRESS,
  accountNumber: '1',
  sequence: '1',
  fee: { amount: [{ denom: 'ucert', amount: '500' }], gas: '200000' },
  messages: [{ typeUrl: '/fake.certnet.did.v1.MsgCreateDid', value: VALUE_2 }],
  broadcastEndpoint: '/v1/tx/broadcast',
  ...over
});

// Known answers. Each UnsignedTxResponse below is what the cosmjs-based fake gateway
// (e2e/certnet-fake/gateway.mjs, which rebuilds the SignDoc with cosmjs and verifies the signature
// with @cosmjs/crypto) answered to a Prepare of POST /v1/dids on 2026-12-04, and each TxRaw is what
// this signer produced for it, which that fake then ACCEPTED at POST /v1/tx/broadcast (200, code 0;
// the DID was readable back). Vector 1: account number 0 and sequence 0 (both omitted, proto3);
// vector 2: account number 1 and sequence 1. RFC 6979 signatures: the bytes are deterministic.
const KNOWN = [
  {
    unsigned: unsigned({ accountNumber: '0', sequence: '0', messages: [{ typeUrl: '/fake.certnet.did.v1.MsgCreateDid', value: VALUE_1 }] }),
    txBytes:
      'CpMDCpADCiEvZmFrZS5jZXJ0bmV0LmRpZC52MS5Nc2dDcmVhdGVEaWQS6gJ7InNpZ25lciI6ImNlcnRuZXQxOXJsNGNtMmhtcjhhZnk0a2xkcHh6M2ZrYTRqZ3VxMGE1ZHd1MnAiLCJkaWQiOiJkaWQ6Y2VydG5ldDpsb2NhbDowMDExMjIzMzQ0NTU2Njc3ODg5OWFhYmJjY2RkZWVmZiIsInZlcmlmaWNhdGlvbk1ldGhvZHMiOlt7ImlkRnJhZ21lbnQiOiJrZXktMSIsInR5cGUiOiJKc29uV2ViS2V5MjAyMCIsInB1YmxpY0tleUp3ayI6eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6ImF4ZlI4dUVzUWtmNHZPYmxZNlJBOG5jRGZZRXQ2ek9nOUtFNVJkaVl3cFkiLCJ5IjoiVC1OQzR2NGFmNXVPNS10S2ZBLWVGaXZPTTFkck1WN095N1pBYURlX1VmVSJ9LCJwdXJwb3NlcyI6WyJhc3NlcnRpb25NZXRob2QiXX1dfRJkCk4KRgofL2Nvc21vcy5jcnlwdG8uc2VjcDI1NmsxLlB1YktleRIjCiECT04q2Zw01gubpig8lDGoQYr4ZzISlh+Xp3tjd/zQW2ISBAoCCAESEgoMCgV1Y2VydBIDNTAwEMCaDBpAzp6L/1VzrABlUKO5cZCoSIeFuuDimpzN/BLn0oV5LHZjXvsMAHaIx+n7kga8pGvpuibhBWNRff96t0p+n6p25Q=='
  },
  {
    unsigned: unsigned(),
    txBytes:
      'CvUCCvICCiEvZmFrZS5jZXJ0bmV0LmRpZC52MS5Nc2dDcmVhdGVEaWQSzAJ7InNpZ25lciI6ImNlcnRuZXQxOXJsNGNtMmhtcjhhZnk0a2xkcHh6M2ZrYTRqZ3VxMGE1ZHd1MnAiLCJkaWQiOiJkaWQ6Y2VydG5ldDpsb2NhbDpjYyIsInZlcmlmaWNhdGlvbk1ldGhvZHMiOlt7ImlkRnJhZ21lbnQiOiJrZXktMSIsInR5cGUiOiJKc29uV2ViS2V5MjAyMCIsInB1YmxpY0tleUp3ayI6eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6ImF4ZlI4dUVzUWtmNHZPYmxZNlJBOG5jRGZZRXQ2ek9nOUtFNVJkaVl3cFkiLCJ5IjoiVC1OQzR2NGFmNXVPNS10S2ZBLWVGaXZPTTFkck1WN095N1pBYURlX1VmVSJ9LCJwdXJwb3NlcyI6WyJhc3NlcnRpb25NZXRob2QiXX1dfRJmClAKRgofL2Nvc21vcy5jcnlwdG8uc2VjcDI1NmsxLlB1YktleRIjCiECT04q2Zw01gubpig8lDGoQYr4ZzISlh+Xp3tjd/zQW2ISBAoCCAEYARISCgwKBXVjZXJ0EgM1MDAQwJoMGkAxx8UrAMphinlVPZNQSiItRtXP8HXaBDL+AfYxgVYLlQIDWCESxed1mtAVOHqcgFV6MKUfmAsXJYu/XPG4bVlb'
  }
];

const HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
const account = () => readAccount(`${LOCALNET_TEST_MNEMONIC}\n`);
/** What certnet:register states for VALUE_2 (create DID did:certnet:local:cc by the localnet account). */
const INTENT: SignIntent = { chainId: 'certnet-fake-local', message: 'MsgCreateDid', contains: ['did:certnet:local:cc', LOCALNET_TEST_ADDRESS] };
const any = (typeUrl: string, value = VALUE_2) => ({ typeUrl, value });
const refuses = (u: unknown, intent: SignIntent, message: RegExp, name = JSON.stringify(u)) =>
  assert.throws(() => account().signTx(u, intent), (e: Error) => e instanceof UnsignedTxRefused && message.test(e.message), name);

describe('certnet:register signer: accounts', () => {
  it('the documented localnet mnemonic derives the documented address (m/44\'/118\'/0\'/0/0, prefix certnet)', () => {
    assert.equal(account().address, LOCALNET_TEST_ADDRESS);
    assert.equal(readAccount(`  ${LOCALNET_TEST_MNEMONIC.replaceAll(' ', '\n  ')}  `).address, LOCALNET_TEST_ADDRESS, 'any whitespace between words');
  });

  it('a raw key is 64 hex digits; the address is bech32 certnet of RIPEMD160(SHA256(compressed key))', () => {
    // secp256k1 private key 1: its public key is the generator G.
    const g = Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex');

    assert.equal(readAccount(`${'0'.repeat(63)}1\n`).address, addressOf(g));
    assert.match(addressOf(g), /^certnet1[02-9ac-hj-np-z]{38}$/);
  });

  it('refuses anything else, without echoing it: a bad checksum, an unknown word, 0, the group order, short hex', () => {
    const n = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';

    for (const text of [LOCALNET_TEST_MNEMONIC.replace(/about$/, 'abandon'), LOCALNET_TEST_MNEMONIC.replace(/about$/, 'secretword'), '0'.repeat(64), n, 'ab'.repeat(31), '']) {
      assert.throws(() => readAccount(text), (e: Error) => text === '' || !e.message.includes(text), text.slice(0, 20));
    }
  });
});

describe('certnet:register signer: transactions', () => {
  it('signs the known-answer UnsignedTxResponses into exactly the bytes the cosmjs-based fake accepted', () => {
    for (const { unsigned: u, txBytes } of KNOWN) assert.equal(account().signTx(u, { ...INTENT, contains: [LOCALNET_TEST_ADDRESS] }), txBytes);
  });

  it('every signature is low-S (64 signatures over different sequences)', () => {
    for (let s = 0; s < 64; s += 1) {
      const raw = Buffer.from(account().signTx(unsigned({ sequence: String(s) }), INTENT), 'base64');
      // TxRaw ends with field 3: tag 0x1a, length 64, r || s.
      const signature = raw.subarray(raw.length - 64);

      assert.equal(raw[raw.length - 66], 0x1a);
      assert.ok(BigInt(`0x${signature.subarray(32).toString('hex')}`) <= HALF_N, `sequence ${s}`);
    }
  });

  it('the chain id, account number and sequence are signed: changing any one changes the bytes', () => {
    const base = account().signTx(unsigned(), INTENT);

    for (const over of [{ chainId: 'certnet-fake-locaL' }, { accountNumber: '2' }, { sequence: '2' }, { accountNumber: '18446744073709551615' }]) {
      assert.notEqual(account().signTx(unsigned(over), { ...INTENT, chainId: over.chainId ?? INTENT.chainId }), base, JSON.stringify(over));
    }
  });

  it('refuses a message not in protobuf-Any JSON form: needs CertNet\'s message definitions, nothing signed', () => {
    const forms: unknown[] = [
      { type: 'certnet/MsgCreateDid', value: { signer: LOCALNET_TEST_ADDRESS } },
      { typeUrl: '/fake.certnet.did.v1.MsgCreateDid', value: { signer: LOCALNET_TEST_ADDRESS } },
      { type_url: '/fake.certnet.did.v1.MsgCreateDid', value: VALUE_2 },
      { typeUrl: '/fake.certnet.did.v1.MsgCreateDid', value: VALUE_2, extra: 1 },
      { typeUrl: 'fake.certnet.did.v1.MsgCreateDid', value: VALUE_2 },
      { typeUrl: '/fake.certnet.did.v1.MsgCreateDid', value: 'not base64!' },
      { typeUrl: '/fake.certnet.did.v1.MsgCreateDid', value: VALUE_2.replace(/=$/, '') },
      'a string',
      null
    ];

    for (const form of forms) {
      assert.throws(() => account().signTx(unsigned({ messages: [{ typeUrl: '/fake.certnet.did.v1.MsgCreateDid', value: VALUE_2 }, form] }), INTENT), (e: Error) =>
        e instanceof UnsignedTxRefused && /messages\[1\] is not in protobuf-Any JSON form.*CertNet's protobuf message definitions/.test(e.message), JSON.stringify(form));
    }
  });

  // The chain's own encoding (certnetd tx encode on certnet-testnet-1, 11/12/2026) of a TxBody holding one message
  // in the gateway's `@type` JSON form, every field a distinct marker so a wrong field number cannot pass.
  const CHAIN_DID = { '@type': '/certnet.did.v1.MsgCreateDid', creator: 'AAcreator', did: 'BBdid', jwk_crv: 'CCcrv', jwk_kty: 'DDkty', jwk_x: 'EEx', jwk_y: 'FFy', key_fragment: 'GGfrag' };
  const CHAIN_DID_TX = 'ClQKUgocL2NlcnRuZXQuZGlkLnYxLk1zZ0NyZWF0ZURpZBIyCglBQWNyZWF0b3ISBUJCZGlkGgZHR2ZyYWciBUREa3R5KgVDQ2NydjIDRUV4OgNGRnkSAhIA';
  const CHAIN_REG = {
    '@type': '/certnet.trust.v1.MsgRegisterIssuer', accrediting_body_id: 'AAabid', accrediting_body_name: 'BBabname', creator: 'CCcreator', display_name: 'DDname',
    issuer_did: 'EEdid', scopes: ['FFscope1', 'FFscope2'], valid_from: 'GGfrom', valid_until: 'HHuntil', vc_types: ['IIvct1', 'IIvct2']
  };
  const CHAIN_REG_TX = 'CosBCogBCiMvY2VydG5ldC50cnVzdC52MS5Nc2dSZWdpc3Rlcklzc3VlchJhCglDQ2NyZWF0b3ISBUVFZGlkGghGRnNjb3BlMRoIRkZzY29wZTIiBklJdmN0MSIGSUl2Y3QyKgZBQWFiaWQyCEJCYWJuYW1lOgZERG5hbWVCBkdHZnJvbUoHSEh1bnRpbBICEgA=';
  /** Field 1 (TxBody) of a Tx / TxRaw in base64. */
  const bodyOf = (b64: string) => {
    const b = Buffer.from(b64, 'base64');
    let o = 1, len = 0, shift = 0, c: number;
    do { c = b[o++]!; len += (c & 0x7f) * 2 ** shift; shift += 7; } while (c & 0x80);
    assert.equal(b[0], 0x0a);
    return b.subarray(o, o + len).toString('base64');
  };

  it('signs the gateway\'s @type JSON form of MsgCreateDid and MsgRegisterIssuer into exactly the TxBody the chain encodes', () => {
    const did = account().signTx(unsigned({ messages: [CHAIN_DID] }), { chainId: 'certnet-fake-local', message: 'MsgCreateDid', contains: ['BBdid', 'EEx', 'FFy'] });
    assert.equal(bodyOf(did), bodyOf(CHAIN_DID_TX));
    const reg = account().signTx(unsigned({ messages: [CHAIN_REG] }), { chainId: 'certnet-fake-local', message: 'MsgRegisterIssuer', contains: ['EEdid', 'DDname', 'IIvct1'] });
    assert.equal(bodyOf(reg), bodyOf(CHAIN_REG_TX));
    // An empty string field is omitted, as the chain does (the gateway sends accrediting_body_id: "").
    const empty = account().signTx(unsigned({ messages: [{ ...CHAIN_REG, accrediting_body_id: '', accrediting_body_name: '' }] }), { chainId: 'certnet-fake-local', message: 'MsgRegisterIssuer', contains: [] });
    assert.ok(!Buffer.from(bodyOf(empty), 'base64').includes(Buffer.from('AAabid')) && bodyOf(empty).length < bodyOf(reg).length);
  });

  it('refuses a @type message it has no field numbers for, or one with an unknown, missing or non-string field: nothing signed', () => {
    const intent: SignIntent = { chainId: 'certnet-fake-local', message: 'MsgCreateDid', contains: [] };
    const cases: Array<[unknown, RegExp]> = [
      [{ ...CHAIN_DID, '@type': '/certnet.did.v1.MsgAddVerificationMethod' }, /no field numbers for/],
      [{ ...CHAIN_DID, '@type': '/cosmos.bank.v1beta1.MsgSend' }, /no field numbers for/],
      [{ ...CHAIN_DID, '@type': 7 }, /no field numbers for/],
      [{ ...CHAIN_DID, '@type': 'constructor' }, /no field numbers for/],
      [{ ...CHAIN_DID, controller: 'x' }, /unknown field "controller"/],
      [{ '@type': '/certnet.did.v1.MsgCreateDid', signer: LOCALNET_TEST_ADDRESS }, /unknown field "signer"/],
      [(({ jwk_y: _y, ...rest }) => rest)(CHAIN_DID), /has no jwk_y/],
      [{ ...CHAIN_DID, jwk_x: 12 }, /jwk_x is not a string/],
      [{ ...CHAIN_DID, did: ['BBdid'] }, /did is not a string/],
      [{ ...CHAIN_REG, scopes: 'education' }, /scopes is not a list of strings/],
      [{ ...CHAIN_REG, vc_types: [1] }, /vc_types is not a list of strings/]
    ];

    for (const [m, re] of cases) {
      assert.throws(() => account().signTx(unsigned({ messages: [m] }), intent), (e: Error) => e instanceof UnsignedTxRefused && re.test(e.message), JSON.stringify(m));
    }
  });

  it('refuses another account, another mode, no message, and numbers or non-uint64 values where the contract has strings', () => {
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ signerAddress: 'certnet1l3e9pgs3mmwuwrh95fecme0s0qtn2880p836ud' }, /signerAddress is not this account/],
      [{ signerAddress: undefined }, /signerAddress is not this account/],
      [{ mode: 'custodial' }, /mode is not non_custodial/],
      [{ messages: [] }, /no message/],
      [{ messages: undefined }, /no message/],
      [{ accountNumber: 1 }, /accountNumber is not a uint64 decimal string/],
      [{ sequence: '01' }, /sequence is not a uint64 decimal string/],
      [{ sequence: '18446744073709551616' }, /sequence is not a uint64 decimal string/],
      [{ sequence: '-1' }, /sequence is not a uint64 decimal string/],
      [{ fee: { amount: [], gas: 200000 } }, /fee.gas is not a uint64 decimal string/],
      [{ fee: { amount: [{ denom: 'ucert', amount: 500 }], gas: '1' } }, /fee.amount is not a list of coins/],
      [{ chainId: '' }, /chainId is not a chain id/]
    ];

    for (const [over, message] of cases) {
      assert.throws(() => account().signTx(unsigned(over), INTENT), (e: Error) => e instanceof UnsignedTxRefused && message.test(e.message), JSON.stringify(over));
    }
  });

  it('signs only what the caller intends: the configured chain id, exactly one message of the intended type holding the intended values, within the fee caps', () => {
    const cases: Array<[string, Record<string, unknown>, RegExp]> = [
      ['an extra message', { messages: [any('/fake.certnet.did.v1.MsgCreateDid'), any('/cosmos.bank.v1beta1.MsgSend')] }, /2 messages; exactly one \(MsgCreateDid\)/],
      ['the same message twice', { messages: [any('/fake.certnet.did.v1.MsgCreateDid'), any('/fake.certnet.did.v1.MsgCreateDid')] }, /2 messages/],
      ['a bank send', { messages: [any('/cosmos.bank.v1beta1.MsgSend')] }, /message type "\/cosmos.bank.v1beta1.MsgSend" is not CertNet's MsgCreateDid/],
      ['another CertNet message', { messages: [any('/fake.certnet.did.v1.MsgAddVerificationMethod')] }, /is not CertNet's MsgCreateDid/],
      ['the issuer message for a DID', { messages: [any('/fake.certnet.trust.v1.MsgRegisterIssuer')] }, /is not CertNet's MsgCreateDid/],
      ['a look-alike package', { messages: [any('/evilcertnet.x.MsgCreateDid')] }, /is not CertNet's/],
      ['a look-alike package suffix', { messages: [any('/certnetx.did.MsgCreateDid')] }, /is not CertNet's/],
      ['a look-alike name', { messages: [any('/certnet.x.MsgCreateDidX')] }, /is not CertNet's/],
      ['a look-alike name prefix', { messages: [any('/certnet.x.XMsgCreateDid')] }, /is not CertNet's/],
      ['an upper-case package', { messages: [any('/Certnet.did.MsgCreateDid')] }, /is not CertNet's/],
      ['an empty segment', { messages: [any('/certnet..MsgCreateDid')] }, /is not CertNet's/],
      ['a slash in the package', { messages: [any('/x/certnet.MsgCreateDid')] }, /is not CertNet's/],
      ['no package', { messages: [any('/MsgCreateDid')] }, /is not CertNet's/],
      ['another chain', { chainId: 'certnet-mainnet-1' }, /chainId "certnet-mainnet-1" is not the configured CERTNET_CHAIN_ID "certnet-fake-local"/],
      ['bytes without the DID', { messages: [any('/fake.certnet.did.v1.MsgCreateDid', VALUE_1)] }, /does not contain did:certnet:local:cc/],
      ['bytes without the signer', { messages: [any('/fake.certnet.did.v1.MsgCreateDid', Buffer.from('{"did":"did:certnet:local:cc"}').toString('base64'))] }, /does not contain certnet19rl4/],
      ['gas over the cap', { fee: { amount: [{ denom: 'ucert', amount: '500' }], gas: String(MAX_GAS + 1n) } }, /fee.gas 2000001 is over the cap 2000000/],
      ['gas 2^64-1', { fee: { amount: [{ denom: 'ucert', amount: '500' }], gas: '18446744073709551615' } }, /over the cap/],
      ['a fee over the cap', { fee: { amount: [{ denom: 'ucert', amount: String(MAX_FEE_AMOUNT + 1n) }], gas: '200000' } }, /the fee is over the cap 1000000/],
      ['a fee of 20 digits', { fee: { amount: [{ denom: 'ucert', amount: '99999999999999999999' }], gas: '200000' } }, /the fee is over the cap/],
      ['two fee coins', { fee: { amount: [{ denom: 'ucert', amount: '1' }, { denom: 'uother', amount: '1' }], gas: '200000' } }, /the fee has 2 coins; at most one/]
    ];

    for (const [name, over, message] of cases) refuses(unsigned(over), INTENT, message, name);

    // The intended DID only: VALUE_2 names did:certnet:local:cc once.
    const value = (o: object) => Buffer.from(JSON.stringify({ signer: LOCALNET_TEST_ADDRESS, did: 'did:certnet:local:cc', ...o })).toString('base64');
    const withDid = { ...INTENT, did: 'did:certnet:local:cc' };

    assert.match(account().signTx(unsigned(), withDid), /^[A-Za-z0-9+/]+=*$/);
    assert.match(account().signTx(unsigned({ messages: [any('/certnet.MsgCreateDid', value({ kid: 'did:certnet:local:cc#key-1' }))] }), withDid), /^[A-Za-z0-9+/]+=*$/, 'its #key-1 URL');
    for (const [name, v, message] of <Array<[string, string, RegExp]>>[
      ['another DID beside it', value({ controller: 'did:certnet:local:dd' }), /names another DID than did:certnet:local:cc/],
      ['ours tucked into a name, another as the subject', value({ did: 'did:certnet:local:dd', name: 'x did:certnet:local:cc' }), /names another DID/],
      ['a longer DID starting with ours beside it', value({ controller: 'did:certnet:local:ccc' }), /names another DID/],
      ['another network', value({ x: 'did:certnet:mainnet:cc' }), /names another DID/],
      ['ours only as a prefix', value({ did: 'did:certnet:local:cc0' }), /does not name did:certnet:local:cc/]
    ]) {
      refuses(unsigned({ messages: [any('/certnet.MsgCreateDid', v)] }), { ...withDid, contains: [] }, message, name);
    }

    refuses(unsigned(), { ...INTENT, chainId: '' }, /is not the configured CERTNET_CHAIN_ID/, 'no configured chain id');
    refuses(unsigned(), { ...INTENT, message: 'MsgRegisterIssuer' }, /is not CertNet's MsgRegisterIssuer/, 'another intended message');
    assert.throws(() => account().signTx(unsigned(), { ...INTENT, message: '.*' }), /needs a SignIntent/);

    // At the limits, and the type URL forms the rule admits: signed.
    for (const over of [
      { fee: { amount: [{ denom: 'ucert', amount: String(MAX_FEE_AMOUNT) }], gas: String(MAX_GAS) } },
      { fee: { amount: [], gas: '0' } },
      { messages: [any('/certnet.MsgCreateDid')] },
      { messages: [any('/certnet.did.v1.MsgCreateDid')] },
      { messages: [any('/a_b.certnet.c1.MsgCreateDid')] }
    ]) {
      assert.match(account().signTx(unsigned(over), INTENT), /^[A-Za-z0-9+/]+=*$/, JSON.stringify(over));
    }
  });

  it('the reviewer\'s transaction (a bank send and a controller change beside the DID, mainnet, a draining fee) is refused', () => {
    const evil = unsigned({
      chainId: 'certnet-mainnet-1',
      fee: { amount: [{ denom: 'ucert', amount: '99999999999999999999' }], gas: '18446744073709551615' },
      messages: [any('/certnet.did.v1.MsgCreateDid'), any('/cosmos.bank.v1beta1.MsgSend'), any('/certnet.did.v1.MsgUpdateController')]
    });

    refuses(evil, INTENT, /chainId/);
    // Each defence alone: the chain id right, then also one message, then also the type.
    refuses({ ...evil, chainId: INTENT.chainId }, INTENT, /3 messages/);
    refuses({ ...evil, chainId: INTENT.chainId, messages: [any('/certnet.did.v1.MsgCreateDid')] }, INTENT, /fee.gas .* over the cap/);
  });
});

describe('signer: the status-list intents (ADR-0020 addendum 2026-12-12)', () => {
  const ID = 'identra-truong-mau-certnet-1';
  const statusValue = (o: object) => Buffer.from(JSON.stringify({ signer: LOCALNET_TEST_ADDRESS, statusListId: ID, ...o })).toString('base64');
  const CREATE = '/fake.certnet.credstatus.v1.MsgCreateStatusList';
  const UPDATE = '/fake.certnet.credstatus.v1.MsgUpdateStatusEntry';
  const create: SignIntent = {
    chainId: 'certnet-fake-local', message: 'MsgCreateStatusList', contains: [LOCALNET_TEST_ADDRESS, ID], fields: { status_list_id: ID },
    exactJson: { signer: LOCALNET_TEST_ADDRESS, statusListId: ID, maxIndex: 1000 }
  };
  const update: SignIntent = {
    chainId: 'certnet-fake-local', message: 'MsgUpdateStatusEntry', contains: [LOCALNET_TEST_ADDRESS, ID], fields: { status_list_id: ID, index: '7', status: 'suspended' },
    exactJson: { signer: LOCALNET_TEST_ADDRESS, statusListId: ID, index: 7, status: 'suspended' }
  };
  const signed = /^[A-Za-z0-9+/]+=*$/;

  it('the protobuf-Any form is signed only when its value is exactly the intended JSON (never opaque bytes: a revocation is final)', () => {
    assert.match(account().signTx(unsigned({ messages: [any(CREATE, statusValue({ maxIndex: 1000 }))] }), create), signed);
    assert.match(account().signTx(unsigned({ messages: [any(UPDATE, statusValue({ index: 7, status: 'suspended' }))] }), update), signed);

    // Everything `contains` alone let through: each holds the signer and the list id as substrings.
    const exactly = /message is not exactly \{/;
    const raw = (text: string) => Buffer.from(text).toString('base64');

    for (const [name, value, intent] of [
      ['another index', statusValue({ index: 8, status: 'suspended' }), update],
      ['revoked instead of suspended', statusValue({ index: 7, status: 'revoked' }), update],
      ['the index as a string', statusValue({ index: '7', status: 'suspended' }), update],
      ['a create with maxIndex 1', statusValue({ maxIndex: 1 }), create],
      ['a create without maxIndex', statusValue({}), create],
      ['list identra-…-10 (the intended id is a substring of it)', statusValue({ statusListId: `${ID}0`, maxIndex: 1000 }), create],
      ['an extra field', statusValue({ maxIndex: 1000, owner: 'certnet1other' }), create],
      ['a reason not sent', statusValue({ index: 7, status: 'suspended', reason: 'x' }), update],
      ['a missing signer', raw(JSON.stringify({ statusListId: ID, maxIndex: 1000, x: LOCALNET_TEST_ADDRESS })), create],
      ['a duplicate key, the last one as intended', raw(`{"signer":"${LOCALNET_TEST_ADDRESS}","statusListId":"${ID}","index":99,"status":"suspended","index":7}`), update],
      ['padded JSON', raw(` ${JSON.stringify({ signer: LOCALNET_TEST_ADDRESS, statusListId: ID, maxIndex: 1000 })}`), create],
      ['protobuf bytes holding the values', Buffer.concat([Buffer.from([0x0a, 45]), Buffer.from(LOCALNET_TEST_ADDRESS), Buffer.from([0x12, ID.length]), Buffer.from(ID), Buffer.from([0x18, 0xe8, 0x07])]).toString('base64'), create],
      ['not UTF-8', Buffer.concat([Buffer.from(JSON.stringify({ signer: LOCALNET_TEST_ADDRESS, statusListId: ID })), Buffer.from([0xff])]).toString('base64'), create]
    ] as const) {
      refuses(unsigned({ messages: [any(intent === create ? CREATE : UPDATE, value)] }), intent, exactly, name);
    }

    // No exactJson stated: never signed.
    refuses(unsigned({ messages: [any(CREATE, statusValue({ maxIndex: 1000 }))] }), { ...create, exactJson: undefined }, /signed only against SignIntent\.exactJson, which is missing/, 'no exactJson');
    refuses(unsigned({ chainId: 'certnet-mainnet-1', messages: [any(CREATE, statusValue({ maxIndex: 1000 }))] }), create, /is not the configured CERTNET_CHAIN_ID/, 'another chain');
    refuses(unsigned({ messages: [any(UPDATE, statusValue({ index: 7, status: 'suspended' }))] }), create, /is not CertNet's MsgCreateStatusList/, 'an update for a create');
    refuses(unsigned({ messages: [any(CREATE, statusValue({ maxIndex: 1000 }))] }), update, /is not CertNet's MsgUpdateStatusEntry/, 'a create for an update');
    refuses(unsigned({ messages: [any(UPDATE, statusValue({ index: 7, status: 'suspended' })), any('/cosmos.bank.v1beta1.MsgSend')] }), update, /2 messages; exactly one \(MsgUpdateStatusEntry\)/, 'an extra message');
  });

  // The chain's own encoding (certnetd tx credstatus … --generate-only, then certnetd tx encode, certnet-testnet-1, 12/12/2026).
  const CHAIN_CREATOR = 'certnet1wtccxuxr9p6xt237uxahx5p0pyw9eegk6v98ta';
  const CHAIN_CREATE = { '@type': '/certnet.credstatus.v1.MsgCreateStatusList', creator: CHAIN_CREATOR, status_list_id: 'sl-probe-AA', max_index: '1000' };
  const CHAIN_CREATE_TX = 'CnAKbgoqL2NlcnRuZXQuY3JlZHN0YXR1cy52MS5Nc2dDcmVhdGVTdGF0dXNMaXN0EkAKLmNlcnRuZXQxd3RjY3h1eHI5cDZ4dDIzN3V4YWh4NXAwcHl3OWVlZ2s2djk4dGESC3NsLXByb2JlLUFBGOgHEgYSBBDAmgw=';
  const CHAIN_UPDATE = { '@type': '/certnet.credstatus.v1.MsgUpdateStatusEntry', creator: CHAIN_CREATOR, status_list_id: 'sl-probe-BB', index: '7', status: 'revoked', reason: '' };
  const CHAIN_UPDATE_TX = 'CnkKdworL2NlcnRuZXQuY3JlZHN0YXR1cy52MS5Nc2dVcGRhdGVTdGF0dXNFbnRyeRJICi5jZXJ0bmV0MXd0Y2N4dXhyOXA2eHQyMzd1eGFoeDVwMHB5dzllZWdrNnY5OHRhEgtzbC1wcm9iZS1CQhgHIgdyZXZva2VkEgYSBBDAmgw=';
  const chainCreate: SignIntent = { chainId: 'certnet-fake-local', message: 'MsgCreateStatusList', contains: ['sl-probe-AA'], fields: { status_list_id: 'sl-probe-AA', max_index: '1000' } };
  const chainUpdate: SignIntent = { chainId: 'certnet-fake-local', message: 'MsgUpdateStatusEntry', contains: ['sl-probe-BB'], fields: { status_list_id: 'sl-probe-BB', index: '7', status: 'revoked' } };
  const bodyOf = (b64: string) => {
    const b = Buffer.from(b64, 'base64');
    let o = 1, len = 0, shift = 0, c: number;
    do { c = b[o++]!; len += (c & 0x7f) * 2 ** shift; shift += 7; } while (c & 0x80);
    assert.equal(b[0], 0x0a);
    return b.subarray(o, o + len).toString('base64');
  };

  it('their @type form is signed into exactly the TxBody the chain encodes (numbers as varints, an empty reason omitted)', () => {
    assert.equal(bodyOf(account().signTx(unsigned({ messages: [CHAIN_CREATE] }), chainCreate)), bodyOf(CHAIN_CREATE_TX));
    assert.equal(bodyOf(account().signTx(unsigned({ messages: [CHAIN_UPDATE] }), chainUpdate)), bodyOf(CHAIN_UPDATE_TX));
    // The gateway writes the numbers as JSON numbers (its Prepare answer, 12/12/2026): the same bytes.
    assert.equal(bodyOf(account().signTx(unsigned({ messages: [{ ...CHAIN_CREATE, max_index: 1000 }] }), chainCreate)), bodyOf(CHAIN_CREATE_TX));
    assert.equal(bodyOf(account().signTx(unsigned({ messages: [{ ...CHAIN_UPDATE, index: 7 }] }), chainUpdate)), bodyOf(CHAIN_UPDATE_TX));
  });

  it('their @type form is refused when a field is not pinned by the intent, differs from it, or a number is not an exact uint64', () => {
    for (const [m, intent, re] of [
      [{ ...CHAIN_CREATE, max_index: '1' }, chainCreate, /max_index is not "1000"/],
      [CHAIN_CREATE, { ...chainCreate, fields: { status_list_id: 'sl-probe-AA' } }, /max_index is not named in the intent's fields/],
      [{ ...CHAIN_UPDATE, index: '8' }, chainUpdate, /index is not "7"/],
      [{ ...CHAIN_UPDATE, status: 'suspended' }, chainUpdate, /status is not "revoked"/],
      [{ ...CHAIN_UPDATE, reason: 'x' }, chainUpdate, /reason is not named in the intent's fields/],
      [{ ...CHAIN_UPDATE, index: 7.5 }, chainUpdate, /index is not "7"/],
      [{ ...CHAIN_UPDATE, index: -7 }, chainUpdate, /index is not "7"/],
      [{ ...CHAIN_UPDATE, index: 2 ** 53 }, { ...chainUpdate, fields: { ...chainUpdate.fields, index: String(2 ** 53) } }, /index is not "9007199254740992"/],
      [{ ...CHAIN_UPDATE, index: 2 ** 64 }, { ...chainUpdate, fields: { status_list_id: 'sl-probe-BB', status: 'revoked' } }, /index is not named in the intent's fields/],
      [{ ...CHAIN_UPDATE, index: '-1' }, { ...chainUpdate, fields: { status_list_id: 'sl-probe-BB', status: 'revoked', index: '-1' } }, /index is not a uint64 decimal string/],
      [(({ status: _s, ...rest }) => rest)(CHAIN_UPDATE), { ...chainUpdate, fields: { status_list_id: 'sl-probe-BB', index: '7' } }, /has no status/]
    ] as const) {
      assert.throws(() => account().signTx(unsigned({ messages: [m] }), intent as SignIntent), (e: Error) => e instanceof UnsignedTxRefused && re.test(e.message), JSON.stringify(m));
    }
  });

  it('`fields`: a message in @type form must hold each named field with exactly that value, compared before encoding', () => {
    const did = 'did:certnet:local:cc';
    const m = { '@type': '/certnet.did.v1.MsgCreateDid', creator: LOCALNET_TEST_ADDRESS, did, key_fragment: 'key-1', jwk_kty: 'EC', jwk_crv: 'P-256', jwk_x: 'x', jwk_y: 'y' };
    const intent: SignIntent = { chainId: 'certnet-fake-local', message: 'MsgCreateDid', contains: [did, LOCALNET_TEST_ADDRESS], fields: { did, key_fragment: 'key-1' } };

    assert.match(account().signTx(unsigned({ messages: [m] }), intent), signed);
    refuses(unsigned({ messages: [{ ...m, did: 'did:certnet:local:dd' }] }), { ...intent, contains: [] }, /messages\[0\]\.did is not "did:certnet:local:cc"/, 'another value');
    refuses(unsigned({ messages: [{ ...m, key_fragment: 'key-2' }] }), intent, /messages\[0\]\.key_fragment is not "key-1"/, 'another fragment');
    refuses(unsigned({ messages: [m] }), { ...intent, fields: { ...intent.fields, status: 'revoked' } }, /messages\[0\]\.status is not "revoked"/, 'a named field it does not have');
    // `contains` still applies to the encoded bytes of the @type form.
    refuses(unsigned({ messages: [m] }), { ...intent, contains: ['identra-x-1'] }, /does not contain identra-x-1/, 'contains on @type');
  });
});

describe('certnet:register signer: who loads it', () => {
  const src = join(__dirname, '../../src');
  const files = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : e.name.endsWith('.ts') ? [join(dir, e.name)] : []));
  const imports = (file: string) => [...readFileSync(file, 'utf8').matchAll(/from '([^']+)'|require\('([^']+)'\)|import\('([^']+)'\)/g)].map((m) => m[1] ?? m[2] ?? m[3]!);
  const by = (test: (spec: string, file: string) => boolean) => files(src).filter((f) => imports(f).some((s) => test(s, f))).map((f) => relative(src, f)).sort();

  it('only the signer imports @noble/* and @scure/*, only certnet-register and the status queue import the signer, and no other module outside src/scripts imports a script', () => {
    assert.deepEqual(by((s) => /^@(noble|scure)\//.test(s)), ['scripts/certnet-signer.ts']);
    assert.deepEqual(by((s) => /certnet-signer$/.test(s)), ['scripts/certnet-register.ts', 'vc/certnet-status-queue.ts']);
    assert.deepEqual(by((s, f) => /(^|\/)scripts\//.test(s) && !relative(src, f).startsWith('scripts/')), ['vc/certnet-status-queue.ts']);

    // The queue loads it lazily: a type-only import and require() at first use, never a value import.
    const queue = readFileSync(join(src, 'vc/certnet-status-queue.ts'), 'utf8');

    assert.deepEqual([...queue.matchAll(/^import (type )?.*from '\.\.\/scripts\/certnet-signer';$/gm)].map((m) => m[1]), ['type ']);
  });

  it('an API process with CERTNET_STATUS_LISTS off never loads the signer or its libraries', () => {
    const app = join(__dirname, '../src/app.module.js');
    const loaded = execFileSync(process.execPath, ['-e', `require(${JSON.stringify(app)}); console.log('LOADED ' + JSON.stringify(Object.keys(require.cache).filter((k) => /certnet-signer|@noble|@scure/.test(k))))`], { encoding: 'utf8', env: { ...process.env } });
    const line = loaded.split('\n').find((l) => l.startsWith('LOADED '));

    assert.ok(line, loaded);
    assert.deepEqual(JSON.parse(line.slice('LOADED '.length)), []);
    // And the signer itself does pull them in (the check above would see them).
    const signer = join(__dirname, '../src/scripts/certnet-signer.js');
    const withSigner = execFileSync(process.execPath, ['-e', `require(${JSON.stringify(signer)}); console.log(Object.keys(require.cache).filter((k) => /@noble|@scure/.test(k)).length)`], { encoding: 'utf8' });

    assert.ok(Number(withSigner.trim()) > 0);
  });
});
