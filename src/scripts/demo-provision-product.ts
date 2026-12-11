// npm run demo:provision-product — creates the sample product chain of ADR-0012 §1 (GS1 demo
// prefix 952; not a real product): up to three events signed IN-PROCESS by the three sample
// organisations (san_xuat → kiem_dinh → phan_phoi), each stored through the same check as
// POST /v1/products/:gtin/:serial/events. Idempotent: stages already stored are skipped, so a
// second run changes nothing. Touches only VcStatusIndex/VcStatusList (status entries) and
// ProductEvent. Needs the server's environment (IDENTRA_KEYS_DIR, DATABASE_URL, REDIS_URL, …).
//
//   DEMO_PRODUCT_PROVISION=yes                 required (refuses otherwise)
//   DEMO_PRODUCT_SERIAL=SN-2026-000001         the serial (AI 21), default shown
//   DEMO_PRODUCT_STAGES=3                      1, 2 or 3 stages (2: the page's "in progress" state)
//
// With DPKI configured (CERTNET_GATEWAY_URL and CERTNET_NETWORK) every run also makes sure of the
// four DID samples (ADR-0020 addendum), same GTIN, signed by the -certnet organisations, the same
// four cases as the X.509 samples of the guided page: SN-2026-100001 three stages; SN-2026-100002 two
// stages; SN-2026-100003 three stages, the inspection event revoked; SN-2026-100004 three stages, the
// stored inspection record changed in one base64url character after signing (still JSON), as an
// operator did by hand for SN-2026-000004. Idempotent too: stored stages are skipped, the
// revocation is repeated harmlessly, a record already changed is left as it is. With
// CERTNET_STATUS_LISTS on, a new DID event's status is on CertNet (certnet_status_list
// `identra-<org>-<n>`): the run waits until the status queue (running in this process too) has the
// list on CertNet, since the event is verified, status included, before it is stored.
import 'reflect-metadata';

import { NestFactory } from '@nestjs/core';
import { CONG_DOAN, formatProductCode, productEventHash, type CongDoan } from '@identra/sdk-core';
import { appendProductEvent } from '@identra/sdk-server';

import { AppModule } from '../app.module';
import { PrismaService } from '../infrastructure/prisma/prisma.service';
import { CertNetStatusQueue } from '../vc/certnet-status-queue';
import { ProductEventsService } from '../vc/products';
import { VcCredentialsService } from '../vc/vc-credentials.service';
import { PKI, Pki } from '../vc/vc.providers';

export const DEMO_GTIN = '09520123456788';

/** The DID samples: [serial, stages, what is done to the inspection event afterwards]. */
export const DID_SAMPLES: ReadonlyArray<[string, 1 | 2 | 3, 'revoke' | 'tamper' | null]> = [
  ['SN-2026-100001', 3, null],
  ['SN-2026-100002', 2, null],
  ['SN-2026-100003', 3, 'revoke'],
  ['SN-2026-100004', 3, 'tamper']
];
const INSPECTION = CONG_DOAN.indexOf('kiem_dinh');

/**
 * `compact` with one base64url character of its payload changed so that the payload still parses
 * as JSON (a forger's edit, not garbage); the same method as e2e Demo B. Null if none is found.
 */
export function tamperOneCharacter(compact: string): string | null {
  const [jwt, ...rest] = compact.split('~');
  const [h, p, sig] = jwt!.split('.') as [string, string, string];

  for (let i = Math.floor(p.length / 2); i < p.length; i++) {
    for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789') {
      if (c === p[i]) continue;

      const candidate = p.slice(0, i) + c + p.slice(i + 1);

      try {
        JSON.parse(Buffer.from(candidate, 'base64url').toString('utf8'));

        return [`${h}.${candidate}.${sig}`, ...rest].join('~');
      } catch {
        // the next one
      }
    }
  }

  return null;
}

/** Fictional but realistic sample content, clearly marked as DEMO; times in order and in the past. */
const STAGES: Record<CongDoan, { org: string; thoiDiem: string; diaDiem: string; moTa: string }> = {
  san_xuat: {
    org: 'nha-san-xuat',
    thoiDiem: '2026-11-02T01:30:00Z',
    diaDiem: 'Nhà máy rang xay Mẫu, Buôn Ma Thuột, Đắk Lắk (DEMO)',
    moTa: 'Cà phê Robusta rang mộc, lô DEMO-2026-11-A, túi 500 g. Dữ liệu mẫu, không phải hàng bán thật.'
  },
  kiem_dinh: {
    org: 'kiem-dinh',
    thoiDiem: '2026-11-05T03:00:00Z',
    diaDiem: 'Trung tâm Kiểm định Mẫu, Buôn Ma Thuột, Đắk Lắk (DEMO)',
    moTa: 'Đạt yêu cầu về độ ẩm, tạp chất và dư lượng; phiếu kết quả mẫu KD-DEMO-0042.'
  },
  phan_phoi: {
    org: 'phan-phoi',
    thoiDiem: '2026-11-10T08:15:00Z',
    diaDiem: 'Kho phân phối Mẫu, Quận 7, TP. Hồ Chí Minh (DEMO)',
    moTa: 'Nhập kho, bảo quản nơi khô ráo và giao cho đại lý bán lẻ mẫu.'
  }
};

async function main(): Promise<void> {
  const serial = process.env.DEMO_PRODUCT_SERIAL ?? 'SN-2026-000001';
  const stages = Number(process.env.DEMO_PRODUCT_STAGES ?? '3');

  if (process.env.DEMO_PRODUCT_PROVISION !== 'yes') {
    console.error('demo:provision-product refuses to run: set DEMO_PRODUCT_PROVISION=yes.');
    process.exitCode = 1;

    return;
  }

  // formatProductCode is the SDK's validator of GTIN and serial (isSerial is not exported).
  const valid = (() => {
    try {
      return Boolean(formatProductCode(DEMO_GTIN, serial));
    } catch {
      return false;
    }
  })();

  if (!valid || ![1, 2, 3].includes(stages)) {
    console.error('demo:provision-product: DEMO_PRODUCT_SERIAL must be a GS1 AI (21) value, DEMO_PRODUCT_STAGES 1 to 3.');
    process.exitCode = 1;

    return;
  }

  const app = await NestFactory.createApplicationContext(AppModule, { logger: ['error', 'warn'] });

  try {
    const products = app.get(ProductEventsService);
    const pki = app.get<Pki>(PKI);
    const credentials = app.get(VcCredentialsService);
    const queue = app.get(CertNetStatusQueue);

    /** Stores the first `count` stages of `serial` that are not stored yet, signed by `orgOf(stage)`. */
    const provision = async (serial: string, count: number, orgOf: (stage: CongDoan) => string) => {
      for (const [index, congDoan] of CONG_DOAN.slice(0, count).entries()) {
        const existing = await products.events(DEMO_GTIN, serial);

        if (existing.length > index) {
          console.log(`demo:provision-product: ${DEMO_GTIN}/${serial} ${congDoan} already stored`);
          continue;
        }

        const stage = STAGES[congDoan];
        const org = orgOf(congDoan);
        const did = pki.issuers.some((i) => i.name === org && i.identification === 'did');
        const signer = did ? await pki.keyStore.didSigner!(org) : await pki.keyStore.signer(org, 'vc');
        const iss = await products.issuerId(org);

        if (!signer || !iss) throw new Error(`${org} cannot sign`);

        const { n, ...status } = await credentials.allocateStatus(org);

        if ('statusListId' in status) await queue.waitForList(org, n);

        const compact = await appendProductEvent({
          gtin: DEMO_GTIN,
          serial,
          existing,
          iss,
          // The SDK's AppendProductEventInput still types only { uri, idx }; issueProductEvent takes either form.
          status: status as { uri: string; idx: number },
          claims: { congDoan, thoiDiem: stage.thoiDiem, diaDiem: stage.diaDiem, moTa: stage.moTa },
          verify: products.verifyOptions(),
          signer,
          hasher: pki.hasher,
          random: pki.random,
          clock: pki.clock
        });
        const { seq } = await products.store({ gtin: DEMO_GTIN, serial, compact, actingOrg: org });

        console.log(`demo:provision-product: ${DEMO_GTIN}/${serial} ${congDoan} stored as seq ${seq}`);
      }
    };

    await provision(serial, stages, (congDoan) => STAGES[congDoan].org);

    if (pki.dpki) {
      const prisma = app.get(PrismaService);

      for (const [didSerial, count, after] of DID_SAMPLES) {
        await provision(didSerial, count, (congDoan) => `${STAGES[congDoan].org}-certnet`);

        if (after === null) continue;

        const row = await prisma.productEvent.findUniqueOrThrow({ where: { gtin_serial_seq: { gtin: DEMO_GTIN, serial: didSerial, seq: INSPECTION } } });

        if (after === 'revoke') {
          await credentials.changeStatus(row.issuerName, row.id, 'revoked');
          console.log(`demo:provision-product: ${DEMO_GTIN}/${didSerial} kiem_dinh revoked`);
        } else if ((await productEventHash(row.compact, pki.hasher)) !== row.compactHash) {
          console.log(`demo:provision-product: ${DEMO_GTIN}/${didSerial} kiem_dinh already changed after signing`);
        } else {
          const tampered = tamperOneCharacter(row.compact);

          if (!tampered) throw new Error('no one-character change keeps the payload JSON');
          await prisma.productEvent.update({ where: { id: row.id }, data: { compact: tampered } });
          console.log(`demo:provision-product: ${DEMO_GTIN}/${didSerial} kiem_dinh record changed after signing (one character)`);
        }
      }
    }
  } finally {
    await app.close();
  }
}

main().catch((error: unknown) => {
  const code = (error as { getResponse?: () => { code?: string; reason?: string } })?.getResponse?.();

  console.error(`demo:provision-product failed: ${code ? `${code.code} ${code.reason ?? ''}` : error instanceof Error ? error.name : 'error'}`);
  process.exitCode = 1;
});
