-- Status lists of the DID issuers on CertNet (ADR-0020 addendum 2026-12-12). Additive: existing rows
-- keep `identra` (this server's lists) and older images keep working.
CREATE TYPE "VcStatusSource" AS ENUM ('identra', 'certnet');
CREATE TYPE "CertNetStatusJobKind" AS ENUM ('create_list', 'set_status');
CREATE TYPE "CertNetStatusJobState" AS ENUM ('pending', 'confirmed', 'failed');

ALTER TABLE "VcIssuedCredential" ADD COLUMN "statusSource" "VcStatusSource" NOT NULL DEFAULT 'identra';
ALTER TABLE "ProductEvent" ADD COLUMN "statusSource" "VcStatusSource" NOT NULL DEFAULT 'identra';

CREATE TABLE "CertNetStatusJob" (
    "id" BIGSERIAL NOT NULL,
    "kind" "CertNetStatusJobKind" NOT NULL,
    "issuerName" TEXT NOT NULL,
    "listNumber" INTEGER NOT NULL,
    "statusListId" TEXT NOT NULL,
    "idx" INTEGER,
    "status" TEXT,
    "state" "CertNetStatusJobState" NOT NULL DEFAULT 'pending',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "lastError" TEXT,
    "nextAttemptAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "confirmedAt" TIMESTAMP(3),

    CONSTRAINT "CertNetStatusJob_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "CertNetStatusJob_state_nextAttemptAt_idx" ON "CertNetStatusJob"("state", "nextAttemptAt");
CREATE INDEX "CertNetStatusJob_issuerName_listNumber_idx_idx" ON "CertNetStatusJob"("issuerName", "listNumber", "idx");
-- One create_list per list (a partial unique index: Prisma's schema cannot express it).
CREATE UNIQUE INDEX "CertNetStatusJob_create_list_key" ON "CertNetStatusJob"("issuerName", "listNumber") WHERE "kind" = 'create_list';
