// A small stand-in for the CertNet gateway, shaped like contract 0.2.0
// (docs/certnet/spec-2026-12-03/3-openapi-0.2.0.yaml): GET /v1/dids/{did}, GET
// /v1/trust-registry/issuers/{did}, GET /v1/credential-statuses/{id} (the whole list), and the
// non-custodial writes POST /v1/dids, POST /v1/trust-registry/issuers, POST /v1/credential-statuses
// and PUT /v1/credential-statuses/{id}/entries (Prepare: an UnsignedTxResponse, nothing changes; like
// the e2e fake, a create of an existing list is 409 ALREADY_EXISTS and an entry change against the
// chain's rules is refused at Prepare too) + POST /v1/tx/broadcast. Tests only; it is not CertNet and implements nothing beyond what these tests need.
//
// Messages are protobuf-Any JSON { typeUrl, value } with visibly stub type URLs and `value` the UTF-8
// JSON of { signer, ...fields } (CertNet's real encodings are not in its package). A broadcast is
// checked independently of the script's signer: the TxRaw is parsed here, the address is derived with
// node:crypto, and the secp256k1 signature over the SignDoc (this chain id, the account's number) is
// verified by OpenSSL, low-S only, with the account's expected sequence. Authorization as on the chain:
// the creator of a DID is its controller; only `accreditors` write the trust registry.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';

import { bech32 } from '@scure/base';

/** The canonical gateway origin of the tests (identifiers stay canonical; network goes to the stub). */
export const GATEWAY = 'https://gateway.certnet.example';
export const NETWORK = 'local';
export const CHAIN_ID = 'certnet-stub-local';

type Json = Record<string, unknown>;

export interface StubGateway {
  url: string;
  /** DID → its document. */
  dids: Map<string, Json>;
  /** DID → the address that created it. */
  controllers: Map<string, string>;
  trust: Map<string, Json>;
  /** Status lists on CertNet: id → owner, maxIndex (exclusive), written entries. */
  statusLists: Map<string, { owner: string; maxIndex: number; entries: Map<number, string> }>;
  /** Addresses allowed to write the trust registry. */
  accreditors: Set<string>;
  /** `unavailable`: every request 503; `reset`: the connection is dropped; `trust-unavailable`: trust lookups 503. */
  mode: 'ok' | 'unavailable' | 'reset' | 'trust-unavailable';
  /** Rewrites every UnsignedTxResponse (tests of certnet:register). */
  tamperPrepare?: (answer: Json) => unknown;
  /** Rewrites every GET /v1/dids answer. */
  tamperRead?: (answer: Json) => unknown;
  /** [status, code] of every Prepare instead of the transaction. */
  prepareError?: [number, string];
  /** [status, code] of every broadcast instead of running it. */
  broadcastError?: [number, string];
  /** `code` of every broadcast answer instead of 0 (nothing is applied). */
  broadcastCode?: number;
  /** After a write, its DID or record answers 404 to this many GETs first (a block not yet visible). */
  readDelay: number;
  requests: Array<{ method: string; path: string }>;
  close(): Promise<void>;
}

const error = (code: string, message: string) => ({ code, message });
const SECP256K1_SPKI = Buffer.from('3036301006072a8648ce3d020106052b8104000a032200', 'hex');
const HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
const TYPE_URL = {
  createDid: '/stub.certnet.did.v1.MsgCreateDid',
  registerIssuer: '/stub.certnet.trust.v1.MsgRegisterIssuer',
  createStatusList: '/stub.certnet.credstatus.v1.MsgCreateStatusList',
  updateStatusEntry: '/stub.certnet.credstatus.v1.MsgUpdateStatusEntry'
};
const PURPOSES = ['authentication', 'assertionMethod'];

const addressOf = (key: Buffer) => bech32.encode('certnet', bech32.toWords(createHash('ripemd160').update(createHash('sha256').update(key).digest()).digest()));

/** Protobuf fields of `buf`: varints as bigint, length-delimited as Buffer (the only wire types used). */
function fields(buf: Buffer): Array<[number, bigint | Buffer]> {
  const out: Array<[number, bigint | Buffer]> = [];
  let i = 0;
  const varint = () => {
    let v = 0n;

    for (let shift = 0n; ; shift += 7n) {
      const b = buf[i++];

      if (b === undefined) throw new Error('truncated');
      v |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) return v;
    }
  };

  while (i < buf.length) {
    const tag = Number(varint());

    if ((tag & 7) === 0) out.push([tag >> 3, varint()]);
    else if ((tag & 7) === 2) {
      const n = Number(varint());

      if (i + n > buf.length) throw new Error('truncated');
      out.push([tag >> 3, buf.subarray(i, i + n)]);
      i += n;
    } else throw new Error('wire type');
  }

  return out;
}

const all = (f: Array<[number, bigint | Buffer]>, no: number) => f.filter(([n]) => n === no).map(([, v]) => v);
const one = (f: Array<[number, bigint | Buffer]>, no: number) => all(f, no)[0];
const bytes = (v: unknown) => (Buffer.isBuffer(v) ? v : Buffer.alloc(0));

function varintBytes(n: bigint): Buffer {
  const out: number[] = [];

  for (; n > 0x7fn; n >>= 7n) out.push(Number(n & 0x7fn) | 0x80);
  out.push(Number(n));

  return Buffer.from(out);
}

/** SignDoc { body_bytes = 1; auth_info_bytes = 2; chain_id = 3; account_number = 4 } as the chain encodes it. */
const signDoc = (body: Buffer, authInfo: Buffer, chainId: string, accountNumber: bigint) =>
  Buffer.concat([
    ...[body, authInfo, Buffer.from(chainId)].flatMap((b, i) => [Buffer.from([((i + 1) << 3) | 2]), varintBytes(BigInt(b.length)), b]),
    ...(accountNumber === 0n ? [] : [Buffer.from([4 << 3]), varintBytes(accountNumber)])
  ]);

export async function startStubGateway(port: number): Promise<StubGateway> {
  const stub: StubGateway = {
    url: `http://127.0.0.1:${port}`,
    dids: new Map(),
    controllers: new Map(),
    trust: new Map(),
    statusLists: new Map(),
    accreditors: new Set(),
    mode: 'ok',
    readDelay: 0,
    requests: [],
    close: async () => undefined
  };
  const accounts = new Map<string, { number: bigint; sequence: bigint }>();
  const hidden = new Map<string, number>();
  let height = 1;
  const account = (address: string) => {
    if (!accounts.has(address)) accounts.set(address, { number: BigInt(accounts.size + 7), sequence: 0n });

    return accounts.get(address)!;
  };
  const visible = (key: string) => {
    const left = hidden.get(key) ?? 0;

    if (left > 0) hidden.set(key, left - 1);

    return left === 0;
  };

  function prepare(kind: keyof typeof TYPE_URL, body: Json | null, payload: Json): [number, unknown] {
    if (stub.prepareError) return [stub.prepareError[0], error(stub.prepareError[1], 'refused by the test')];

    const signer = body?.signerAddress;

    if (typeof signer !== 'string' || !signer.startsWith('certnet1')) return [400, error('SIGNER_REQUIRED', 'signerAddress is required')];

    const acct = account(signer);
    const answer = {
      mode: 'non_custodial',
      chainId: CHAIN_ID,
      signerAddress: signer,
      accountNumber: String(acct.number),
      sequence: String(acct.sequence),
      fee: { amount: [{ denom: 'ucert', amount: '500' }], gas: '200000' },
      messages: [{ typeUrl: TYPE_URL[kind], value: Buffer.from(JSON.stringify({ signer, ...payload })).toString('base64') }],
      broadcastEndpoint: '/v1/tx/broadcast'
    };

    return [200, stub.tamperPrepare ? stub.tamperPrepare(answer) : answer];
  }

  /** A status-list message applied (`dry`: only checked, as at Prepare); the refusal, else null. */
  function applyStatus(typeUrl: string, signer: string, value: Json, dry = false): [number, unknown] | null {
    const id = String(value.statusListId);

    if (typeUrl === TYPE_URL.createStatusList) {
      if (stub.statusLists.has(id)) return [409, error('ALREADY_EXISTS', `status list ${id} already exists`)];
      if (!dry) stub.statusLists.set(id, { owner: signer, maxIndex: Number(value.maxIndex ?? 1000), entries: new Map() });

      return null;
    }

    const list = stub.statusLists.get(id);
    const index = Number(value.index);

    if (!list) return [404, error('STATUS_LIST_NOT_FOUND', `status list ${id} not found`)];
    if (!Number.isSafeInteger(index) || index < 0 || index >= list.maxIndex) return [422, error('STATUS_INDEX_OUT_OF_RANGE', 'index out of range')];
    if (list.owner !== signer) return [403, error('UNAUTHORIZED', 'only the owner of the status list may write its entries')];
    if (list.entries.get(index) === 'revoked' && value.status !== 'revoked') return [409, error('STATUS_ALREADY_REVOKED', 'revoked is final')];
    if (!dry) list.entries.set(index, String(value.status));

    return null;
  }

  function broadcast(body: Json | null): [number, unknown] {
    if (stub.broadcastError) return [stub.broadcastError[0], error(stub.broadcastError[1], 'refused by the test')];

    let raw: Buffer, messages: Array<{ typeUrl: string; value: Json }>, publicKey: Buffer, sequence: bigint, signature: Buffer, bodyBytes: Buffer, authInfo: Buffer;

    try {
      const tx = fields(Buffer.from(String(body?.txBytes), 'base64'));

      raw = Buffer.from(String(body?.txBytes), 'base64');
      [bodyBytes, authInfo] = [bytes(one(tx, 1)), bytes(one(tx, 2))];
      const signatures = all(tx, 3);

      if (signatures.length !== 1) throw new Error('one signature');
      signature = bytes(signatures[0]);
      messages = all(fields(bodyBytes), 1).map((any) => {
        const f = fields(bytes(any));

        return { typeUrl: bytes(one(f, 1)).toString(), value: JSON.parse(bytes(one(f, 2)).toString()) as Json };
      });
      const infos = all(fields(authInfo), 1);

      if (infos.length !== 1) throw new Error('one signer');
      const info = fields(bytes(infos[0]));
      const pub = fields(bytes(one(info, 1)));
      const mode = fields(bytes(one(fields(bytes(one(info, 2))), 1)));

      if (bytes(one(pub, 1)).toString() !== '/cosmos.crypto.secp256k1.PubKey' || one(mode, 1) !== 1n) throw new Error('key type or sign mode');
      publicKey = bytes(one(fields(bytes(one(pub, 2))), 1));
      sequence = (one(info, 3) as bigint | undefined) ?? 0n;
      if (publicKey.length !== 33 || messages.length === 0 || raw.length === 0) throw new Error('shape');
    } catch {
      return [400, error('TX_REJECTED', 'txBytes is not a signed Cosmos TxRaw')];
    }

    const signer = addressOf(publicKey);

    if (messages.some((m) => m.value.signer !== signer)) return [403, error('UNAUTHORIZED', 'not signed by the key of the message signer')];

    const acct = account(signer);

    if (sequence !== acct.sequence) return [409, error('TX_REJECTED', `account sequence mismatch, expected ${acct.sequence}`)];

    const key = createPublicKey({ key: Buffer.concat([SECP256K1_SPKI, publicKey]), format: 'der', type: 'spki' });
    const lowS = signature.length === 64 && BigInt(`0x${signature.subarray(32).toString('hex')}`) <= HALF_N;

    if (!lowS || !verify('sha256', signDoc(bodyBytes, authInfo, CHAIN_ID, acct.number), { key, dsaEncoding: 'ieee-p1363' }, signature)) {
      return [403, error('UNAUTHORIZED', 'signature verification failed')];
    }

    acct.sequence += 1n;
    if (stub.broadcastCode !== undefined) return [200, { txHash: 'AB'.repeat(32), code: stub.broadcastCode, rawLog: 'failed by the test' }];

    for (const { typeUrl, value } of messages) {
      if (typeUrl === TYPE_URL.createDid) {
        const did = String(value.did);
        const vm = (value.verificationMethods as Json[])[0]!;
        const kid = `${did}#${String(vm.idFragment)}`;
        // As the contract's default: both relations unless `purposes` says otherwise.
        const purposes = (vm.purposes as string[] | undefined) ?? PURPOSES;

        if (stub.dids.has(did)) return [409, error('DID_ALREADY_EXISTS', 'DID already exists')];
        stub.dids.set(did, {
          '@context': ['https://www.w3.org/ns/did/v1'],
          id: did,
          verificationMethod: [{ id: kid, type: 'JsonWebKey2020', controller: did, publicKeyJwk: vm.publicKeyJwk }],
          authentication: purposes.includes('authentication') ? [kid] : [],
          assertionMethod: purposes.includes('assertionMethod') ? [kid] : []
        });
        stub.controllers.set(did, signer);
        hidden.set(did, stub.readDelay);
      } else if (typeUrl === TYPE_URL.registerIssuer) {
        const issuerDid = String(value.issuerDid);

        if (!stub.accreditors.has(signer)) return [403, error('UNAUTHORIZED', 'only an accreditor writes the trust registry')];
        if (stub.trust.has(issuerDid)) return [409, error('ALREADY_EXISTS', 'issuer already registered')];
        stub.trust.set(issuerDid, {
          issuerDid,
          ...(value.displayName === undefined ? {} : { displayName: value.displayName }),
          recognition: 'recognized',
          reason: null,
          scopes: value.scopes ?? [],
          vcTypes: value.vcTypes ?? [],
          accreditedBy: signer
        });
        hidden.set(issuerDid, stub.readDelay);
      } else if (typeUrl === TYPE_URL.createStatusList || typeUrl === TYPE_URL.updateStatusEntry) {
        const refused = applyStatus(typeUrl, signer, value);

        if (refused) return refused;
      } else return [400, error('TX_REJECTED', 'unknown message type')];
    }

    height += 1;

    return [200, { txHash: createHash('sha256').update(raw).digest('hex').toUpperCase(), code: 0, height, rawLog: '' }];
  }

  function answer(method: string, path: string, body: Json | null): [number, unknown] {
    const [pathname, search] = path.split('?') as [string, string | undefined];
    const parts = pathname.split('/').map((p) => decodeURIComponent(p));

    if (method === 'POST' && pathname === '/v1/tx/broadcast') return broadcast(body);

    if (method === 'GET' && parts.length === 4 && parts[2] === 'dids') {
      const document = stub.dids.get(parts[3]!);

      if (!document || !visible(parts[3]!)) return [404, error('DID_NOT_FOUND', 'DID not found')];

      const resolved = { did: parts[3], document, metadata: { deactivated: false, versionId: 1, controllerAddress: stub.controllers.get(parts[3]!) }, chain: { blockHeight: height } };

      return [200, stub.tamperRead ? stub.tamperRead(structuredClone(resolved)) : resolved];
    }

    if (method === 'POST' && pathname === '/v1/dids') {
      return prepare('createDid', body, { did: body?.did, verificationMethods: body?.verificationMethods });
    }

    if (parts[2] === 'credential-statuses') {
      const id = parts[3] ?? '';

      if (method === 'POST' && parts.length === 3) {
        const { signerAddress, ...payload } = body ?? {};
        const refused = typeof signerAddress === 'string' ? applyStatus(TYPE_URL.createStatusList, signerAddress, payload, true) : null;

        return refused ?? prepare('createStatusList', body, payload);
      }

      if (method === 'PUT' && parts.length === 5 && parts[4] === 'entries') {
        const { signerAddress, ...rest } = body ?? {};
        const payload = { ...rest, statusListId: id };
        const refused = typeof signerAddress === 'string' ? applyStatus(TYPE_URL.updateStatusEntry, signerAddress, payload, true) : null;

        return refused ?? prepare('updateStatusEntry', body, payload);
      }

      if (method === 'GET' && parts.length === 4) {
        const list = stub.statusLists.get(id);

        if (!list) return [404, error('STATUS_LIST_NOT_FOUND', `status list ${id} not found`)];

        return [200, { statusListId: id, owner: list.owner, maxIndex: list.maxIndex, entries: Object.fromEntries(list.entries), chain: { blockHeight: height } }];
      }
    }

    if (parts[2] === 'trust-registry' && parts[3] === 'issuers') {
      if (method === 'POST' && parts.length === 4) {
        const { signerAddress: _, ...payload } = body ?? {};

        return prepare('registerIssuer', body, payload);
      }

      const record = stub.trust.get(parts[4] ?? '');

      if (method === 'GET' && parts.length === 5) {
        if (stub.mode === 'trust-unavailable') return [503, error('CHAIN_UNAVAILABLE', 'chain down')];
        if (!record || !visible(parts[4]!)) return [404, error('ISSUER_NOT_FOUND', 'issuer not in the trust registry')];

        // The contract's strict vcType match: recognised, but not for this type → unrecognized.
        const vcType = new URLSearchParams(search).get('vcType');
        const unmatched = record.recognition === 'recognized' && vcType !== null && !(record.vcTypes as string[]).includes(vcType);

        return [200, { ...record, ...(unmatched ? { recognition: 'unrecognized', reason: `vcType ${vcType} is not among the issuer's vcTypes` } : {}), chain: { blockHeight: height } }];
      }
    }

    return [404, error('NOT_FOUND', 'not part of this stub')];
  }

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];

    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const path = req.url ?? '/';

      stub.requests.push({ method: req.method ?? '', path });

      if (stub.mode === 'reset') return void req.socket.destroy();

      let body: Json | null = null;

      try {
        body = chunks.length > 0 ? (JSON.parse(Buffer.concat(chunks).toString('utf8')) as Json) : null;
      } catch {
        body = null;
      }

      const [status, out] = stub.mode === 'unavailable' ? [503, error('CHAIN_UNAVAILABLE', 'chain down')] : answer(req.method ?? '', path, body);

      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(out));
    });
  });

  await new Promise<void>((resolve) => server.listen(port, '127.0.0.1', resolve));
  stub.close = () =>
    new Promise((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
  server.unref();

  return stub;
}
