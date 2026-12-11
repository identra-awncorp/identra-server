# Identra Server

NestJS backend for Identra mobile app, website demos, and future super-app modules.

## Stack

- Node.js 24 (minimum 22.12)
- NestJS 11
- Prisma 6
- PostgreSQL
- Redis
- Docker Compose

## Requirements

Before running the project, make sure your local environment has:

- Node.js `24.x` recommended, `22.12` minimum (needed to `require()` ESM-only packages)
- npm from the selected Node.js version
- Docker Desktop with Docker Compose V2

Check versions:

```bash
node -v
npm -v
docker --version
docker compose version
```

The Docker image for this project uses Node.js 24, so local development should
use the same major version whenever possible.

On Windows, reopen Git Bash or PowerShell after installing Node.js or Docker so
the terminal can reload the updated `PATH`.

### The Identra SDK

The server uses `@identra/sdk-core` and `@identra/sdk-server` from the sibling directory
`../identra-sdk` (`file:` dependencies, ADR-0005); the tests also use `@identra/sdk-app` (the
wallet) as a dev dependency. Build the SDK there first, installing its dependencies without
install scripts (its README explains why):

```bash
(cd ../identra-sdk && npm ci --ignore-scripts && npm run build)
npm ci && npm run lint && npm run build && npm test
```

After an SDK rebuild, restart the server; run `npm install` here again only when an SDK
`package.json` changed. The SDK packages are ES modules imported by name from the CommonJS
server (`import … from '@identra/sdk-server'`); Node 24 loads them with `require(esm)`.

### Credential features (optional locally)

Trust list, status lists, issuance and verification need organisation keys
(`IDENTRA_KEYS_DIR`, layout of `identra-sdk/scripts/pki/make-demo-pki.sh`). A local demo set,
kept outside the repository:

```bash
../identra-sdk/scripts/pki/make-demo-pki.sh ~/.identra/demo-pki
node ../identra-sdk/scripts/pki/make-trust-list-source.mjs ~/.identra/demo-pki --out ~/.identra/demo-pki/trust-list.source.json
# The demo set keeps its CA keys in ca/; the server refuses a key directory that holds CA keys
# (ADR-0015 §2), so point it at a view without them:
mkdir -m 700 ~/.identra/server-keys && for f in orgs trust-list-signer root.cert.pem trust-list.source.json; do
  ln -s ~/.identra/demo-pki/$f ~/.identra/server-keys/$f; done
```

Then set `IDENTRA_KEYS_DIR=$HOME/.identra/server-keys` (absolute path) in `.env`. Without it the
server runs without those routes. Sample data, after `npm run build`:
`DEMO_PORTAL_PASSWORD='Identra@2026' DEMO_PORTAL_REGISTRAR_PASSWORD='<private, 20+ characters>' npm run demo:provision`
(school portal accounts: the students' public password and the registrar's own) and
`DEMO_PRODUCT_PROVISION=yes npm run demo:provision-product` (the sample product chain; add
`DEMO_PRODUCT_SERIAL=SN-2026-000002 DEMO_PRODUCT_STAGES=2` for a product still in progress).

### DID trust path (DPKI, optional; not in production)

ADR-0020: beside the X.509 path, a sample issuer `truong-mau-certnet` identified by a
`did:certnet` DID, recognised through the CertNet gateway (its DID documents and trust
registry), and a hosted verifier that also accepts its credentials (`docs/vc-api.md` §4–§6).
It is off unless both of these are set. **DPKI is not part of the production deployment yet:
production needs no change** (ADR-0020 §10: not on the VPS until CertNet has a testnet).

**Whatever the CERTNET variables (CertNet off included), startup refuses an `IDENTRA_DEPLOYMENT`
other than `production` or unset**, e.g. `staging`. Check this before upgrading a deployment that
sets it to something else. (`IDENTRA_DEPLOYMENT=production` still needs `NODE_ENV=production`, and
an unrecognised `NODE_ENV` was already refused: `Production` is not read as development.)

With neither CERTNET variable set, the differences from the release before DPKI are exactly these:

- Verification results (`GET /v1/verification/sessions/:id`, `result`) carry `trustPath: "x509"`.
- `POST /v1/demo/school/login` accepts an optional `issuer` field (an unknown field used to be
  `400 VALIDATION_FAILED`; only `truong-mau` signs in now), and its response has a new `issuer`
  field (`"truong-mau"`).
- A credential signed with a `did:` `kid` is still refused, with a different internal code in
  the verifier's log line.
- Startup refuses any `IDENTRA_DEPLOYMENT` other than `production` or unset (it used to accept any value), even with CertNet off (above).
- The image contains the registration script (`dist/src/scripts/certnet-register.js`) and the
  five libraries it alone uses to sign CertNet transactions (`@noble/curves`, `@noble/hashes`,
  `@scure/bip32`, `@scure/bip39`, `@scure/base`, MIT); nothing runs the script, and the server
  never loads them (`test/certnet-signer.test.ts`, `test/vc-dpki-off.test.ts`).

Unchanged: no new route is reachable (every route of `truong-mau-certnet` is `404`), no outbound
request is made (the gateway fetch is never built), no database migration, no new module
loaded by the server, and `/v1/health` is as before (no `dpki` member).

| Variable | Value |
|---|---|
| `CERTNET_GATEWAY_URL` | The gateway's https origin, optional path prefix (the API is under `<url>/v1`), e.g. `https://gateway.certnet.example`. Trusted configuration: its answers are unsigned. |
| `CERTNET_NETWORK` | `local`, `testnet` or `mainnet`: only DIDs of this network are accepted. `local` is refused in production (`NODE_ENV` or `IDENTRA_DEPLOYMENT` = `production`, exactly; the `IDENTRA_DEPLOYMENT` rule above applies with or without CertNet): a local network's Root Authority, and so who may write its trust registry, is whoever runs it, so a verifier pointed at one would accept anyone's diplomas. |
| `CERTNET_GATEWAY_LOCAL_URL` | Development and tests only (refused in production, `NODE_ENV` or `IDENTRA_DEPLOYMENT` = `production`): `http://127.0.0.1:<port>` or `http://localhost:<port>`, where requests for the gateway origin are sent (a localnet gateway on `:8000`, or the fake one). |
| `CERTNET_CHAIN_ID` | `npm run certnet:register` only, required whenever it signs: the chain id of `CERTNET_NETWORK`'s chain. It signs nothing for another chain id (docs/vc-api.md §4 lists what else it refuses). The server does not read it. |

Only the DID resolver and the trust-registry client reach the gateway, through a fetch limited to
that origin and path prefix (5 s, 64 KB, no redirects) and read-only: it sends only `GET
<url>/v1/dids/<did>` and `GET <url>/v1/trust-registry/issuers/<did>`. Status lists are still read
only from this server. Only the registration script builds a fetch that may write.

The issuer's key files are `orgs/truong-mau-certnet/did.key.pem` (PKCS#8 P-256, mode 600) and
`did.json` (`{ "did", "kid" }`) in `IDENTRA_KEYS_DIR`, written once per environment by the
registration script (after `npm run build`, with the variables above and `IDENTRA_KEYS_DIR`
set; with the view above they land in `~/.identra/demo-pki/orgs/`, outside git). The script
follows CertNet's contract 0.2.0 (`docs/certnet/spec-2026-12-03/` in the umbrella repository,
ADR-0020 decision 14): the gateway holds no key, every write is a Prepare that answers an unsigned
Cosmos transaction, which the script signs (secp256k1, `SIGN_MODE_DIRECT`) and sends to
`POST /v1/tx/broadcast`, then reads the result back.

```bash
npm run certnet:register                # both steps below, in order
npm run certnet:register -- did         # the issuer: generate did.key.pem and certnet-account.key
                                        # if missing (never replaced, never printed); choose the DID
                                        # from the key; Prepare POST /v1/dids, sign, broadcast, read
                                        # GET /v1/dids/<did> back; write did.json once it holds that
                                        # key in assertionMethod and our account as controller
npm run certnet:register -- recognise   # the accrediting body (test deployments only): Prepare
                                        # POST /v1/trust-registry/issuers signed with
                                        # CERTNET_ACCREDITOR_KEY_FILE, broadcast, read back; an existing
                                        # record is fine only if it recognises the issuer for diplomas
npm run certnet:register -- help        # this, and the limits below
npm run certnet:register -- did nha-san-xuat-certnet   # either step for one organisation only
```

Every hosted DID organisation is registered, in order: `truong-mau-certnet` (recognised for
diplomas) and, for the product demo on the DID path (ADR-0020 addendum), `nha-san-xuat-certnet`,
`kiem-dinh-certnet`, `phan-phoi-certnet`, each recognised for its own stage's type only
(`productStageVct`: `https://identra.awncorp.vn/vct/su-kien-vong-doi/v1/cong-doan/<stage>`,
scope `supply-chain`); `deploy/README.md` has the production steps.

The two steps are separate roles in real life (an issuer registers its DID; an accrediting body
records the recognition); the demo runs both. Running it again changes nothing and sends no
write. Signing keys (secp256k1, separate from the DID's P-256 key, outside git, mode 600, never
printed: the script prints only `certnet1…` addresses):

| File | Role |
|---|---|
| `orgs/truong-mau-certnet/certnet-account.key` | The issuer's CertNet account: it creates the DID and becomes its controller (losing it means losing the power to change or deactivate the DID). Created by `-- did` as a new 24-word BIP-39 mnemonic when absent. To use an existing account (one with funds for the fee on a real network, or the funded test wallet of CertNet's localnet, `2-test-vectors.md` section 4), put its mnemonic there, mode 600, before the first run. |
| `CERTNET_ACCREDITOR_KEY_FILE` (absolute path) | The accrediting body's (or Root Authority's) account, which `recognise` signs with when the record is to be written. Never created by the script; refused unless mode 600. |

Both hold a BIP-39 English mnemonic (path `m/44'/118'/0'/0/0`) or 64 hex digits of a raw key.
`recognise` is refused in production (`NODE_ENV` or `IDENTRA_DEPLOYMENT` = `production`) and on
`mainnet`: recording recognition is the accrediting body's act, not the issuer's.

The DID is `did:certnet:<network>:<first 16 bytes of the key's RFC 7638 thumbprint, hex>`, chosen
by the script (the broadcast answer names no DID). So a rerun after a lost answer finds the DID it
created (`GET /v1/dids/<did>`), checks that it holds our key and is controlled by our account, and
writes `did.json` without sending anything; a DID of that name controlled by another account is
refused (exit `3`). The contract does not say whether a `sync` broadcast waits for the block, so
the script reads the result back for up to 8 s.

**Known gap of contract 0.2.0:** it says only that `messages` is "an array of objects", and
CertNet's protobuf message definitions are not in its package. The script signs only messages in
protobuf-`Any` JSON form `{ "typeUrl": "…", "value": "<base64>" }`, taking `value` as opaque
bytes; any other form stops it with a message saying CertNet's message definitions are needed,
before anything is signed. It cannot read what such a message says: the read-back is what checks
the outcome.

Every local check runs before anything is sent: the organisation directory is no link and not
writable by group or others, no X.509 issuing files (`vc`, `vc-product`, `status` keys or chains)
sit beside the DID files, existing key files are regular files with mode 600 holding a usable key
(`did.key.pem` a PKCS#8 P-256 key; created with `wx`, so an existing key is never replaced),
`did.json` is a regular file, and the directory is writable when a file is to be written there.
Exit codes: `0` done, `1` refused (configuration or local files), `2` the gateway did not answer,
refused (`403`: this account is not allowed; `409`: the account's sequence moved or it already
exists, run again; `429`, `503`: try later), answered something else than the contract's success,
gave a transaction the script does not sign, the chain did not accept it (`code` ≠ 0), or what
was written is not readable back in time; `3` the DID document on CertNet does not hold our key or
is controlled by another account (nothing written locally); `4` the trust registry's record does
not recognise the issuer for diplomas (`rejected`, `unrecognized`, or outside its dates: an
earlier record behind "already there"; the accrediting body must correct it, the script never
repairs it).

Then `npm run demo:provision`, with `DEMO_PORTAL_REGISTRAR_PASSWORD_CERTNET` set as well (the
second school's registrar password: private, at least 20 characters, different from the public
student password and from `DEMO_PORTAL_REGISTRAR_PASSWORD`; required only with DPKI configured;
a deployment that ran `demo:provision` with CertNet configured before this variable existed keeps the
second school's registrar on the first school's password until `demo:provision` runs again),
also creates the `cn-sv001`–`cn-sv003` and `cn-phongdaotao` accounts of that school (its own
fictional people, `docs/vc-api.md` §5), and the server starts with it.

## Environment

Create a local environment file:

```bash
cp .env.example .env
```

PowerShell:

```powershell
Copy-Item .env.example .env
```

The default `.env.example` values are configured for running the API directly on
the host machine:

```text
DATABASE_URL=postgresql://identra:identra_password@localhost:5432/identra?schema=public
REDIS_URL=redis://localhost:6379
```

Docker Compose overrides these values for the API container so it can connect to
the `db` and `redis` services inside the compose network.

## Run With Docker

Recommended for local development:

```bash
cp .env.example .env
docker compose up --build
```

PowerShell:

```powershell
Copy-Item .env.example .env
npm.cmd run docker:up
```

Stop containers:

```bash
docker compose down
```

## Run Without Docker

Use this only when PostgreSQL and Redis are already running locally.

```bash
npm ci
npm run prisma:generate
npm run prisma:deploy
npm run seed
npm run start:dev
```

PowerShell:

```powershell
npm.cmd ci
npm.cmd run prisma:generate
npm.cmd run prisma:deploy
npm.cmd run seed
npm.cmd run start:dev
```

## URLs

API:

```text
http://localhost:4000/v1
```

Swagger:

```text
http://localhost:4000/docs
```

GraphQL:

```text
http://localhost:4000/graphql
```

Health check:

```text
http://localhost:4000/v1/health
```

LAN health check for a real phone on the same Wi-Fi:

```text
http://<your-computer-LAN-IP>:4000/v1/health
http://<your-computer-LAN-IP>:4000/v1/auth/status
```

The server binds to `HOST=0.0.0.0` by default so Android phones running Expo Go
can reach it through the computer's LAN IP. If the localhost URL works but the
LAN URL does not, check Windows Firewall, Docker Desktop port publishing, and
whether the phone is on the same Wi-Fi network without client isolation.

## Development Commands

```bash
npm run start:dev
npm run lint
npm run build
npm test
npm run prisma:generate
npm run prisma:deploy     # apply committed migrations
npm run prisma:migrate    # create a new migration after editing schema.prisma
npm run seed
npm run docker:up
npm run docker:down
```

## Tests

`npm test` compiles the tests in `test/` and runs them with Node's built-in test runner
against a real Postgres and Redis. Start two throwaway containers (project-specific names and
ports, so they do not clash with the dev stack on 5432/6379):

```bash
docker run -d --name identra-s0-pg -e POSTGRES_USER=identra -e POSTGRES_PASSWORD=identra_test \
  -e POSTGRES_DB=identra_test -p 127.0.0.1:47432:5432 postgres:16-alpine
docker run -d --name identra-s0-redis -p 127.0.0.1:47379:6379 redis:7-alpine
cp .env.test.example .env.test
npm test
```

The end-to-end files listen on `127.0.0.1:47400`; on a shared machine pick a free port with
`IDENTRA_TEST_PORT` in `.env.test` (and other container ports in its URLs).

The setup step applies the migrations (`prisma migrate deploy`), empties every table and the
Redis database (it refuses unless `.env.test` points at a local `*test*` database), and stops
with an error if either database is unreachable.

Tests that start the app with the credential features need the demo PKI above
(`IDENTRA_TEST_KEYS_DIR` in `.env.test`, default `~/.identra/demo-pki`, read only; the tests
link its server part into a temporary directory without `ca/`): every `vc-*` file, and the
production-mode files `demo-otp-production` and `dependencies-down` (production requires
`IDENTRA_KEYS_DIR`). They fail with a message saying how to create it when it is missing. The
other files (`access-control`, `app-setup`, `demo-otp-disabled`, `demo-portal`, `env-validation`,
`rate-limit`, `dpki-gateway-fetch`) need no keys. The DPKI files (`vc-dpki*`,
`dpki-gateway-fetch`) run a small stub of the CertNet gateway in the test process on
`127.0.0.1:47450` and `:47451`; no CertNet is needed. Remove the containers and their volumes afterwards:

```bash
docker rm -f -v identra-s0-pg identra-s0-redis
```

## Production

The VPS runs `docker-compose.prod.yml` (ADR-0016); `docker-compose.yml` is for developer
machines only. The production image is built on the VPS with `docker build` from the parent
directory holding `identra-sdk/` and `identra-server/` at pinned commits (the SDK is compiled
inside the image; the VPS needs only Docker); Compose then runs that tag. Secrets come from
`/etc/identra/server.env` (template: `.env.production.example`), signing keys from
`/etc/identra/keys` (owned by uid 10001, the container's user). The api container runs
`prisma migrate deploy` and then the server; schema changes ship as migrations in
`prisma/migrations`, never `db push`.

The exact procedure (layout, build with the two commits, first boot, provisioning, update,
rollback), nginx, the Cloudflare rules, rotation and the failed-migration runbook:
`deploy/README.md`.

## Architecture

This project starts as a modular monolith. It deploys as one API service for now,
but source code is split by business domain so modules can be extracted later if
needed.

```text
src/
  common/          shared DTOs and helpers
  config/          environment parsing
  contracts/       API contract schemas
  infrastructure/  database, redis, queues, storage, realtime
  modules/         product domains
```
