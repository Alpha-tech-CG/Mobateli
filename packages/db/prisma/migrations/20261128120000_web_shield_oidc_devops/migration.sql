-- AlterEnum
ALTER TYPE "Role" ADD VALUE 'devops';

-- AlterTable
ALTER TABLE "assets" ADD COLUMN     "scanTargetId" UUID;

-- CreateTable
CREATE TABLE "scan_targets" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "name" TEXT NOT NULL,
    "origin" TEXT NOT NULL,
    "environment" TEXT NOT NULL DEFAULT 'production',
    "verificationToken" TEXT NOT NULL,
    "verifiedAt" TIMESTAMP(3),
    "verifiedBy" TEXT,
    "openapiPath" TEXT,
    "windowStartHour" INTEGER,
    "windowEndHour" INTEGER,
    "maxRequests" INTEGER NOT NULL DEFAULT 40,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "scan_targets_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "web_scans" (
    "id" UUID NOT NULL,
    "targetId" UUID NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'queued',
    "trigger" TEXT NOT NULL DEFAULT 'manual',
    "requests" INTEGER NOT NULL DEFAULT 0,
    "score" INTEGER,
    "findings" JSONB,
    "observations" JSONB,
    "error" TEXT,
    "stopRequestedAt" TIMESTAMP(3),
    "requestedById" UUID,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "startedAt" TIMESTAMP(3),
    "finishedAt" TIMESTAMP(3),

    CONSTRAINT "web_scans_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "oidc_connections" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "issuer" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "clientSecretEncrypted" TEXT NOT NULL,
    "allowedDomains" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "jitProvisioning" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "oidc_connections_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "scan_targets_organizationId_origin_key" ON "scan_targets"("organizationId", "origin");

-- CreateIndex
CREATE INDEX "web_scans_targetId_createdAt_idx" ON "web_scans"("targetId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "oidc_connections_organizationId_key" ON "oidc_connections"("organizationId");

-- CreateIndex
CREATE UNIQUE INDEX "assets_scanTargetId_key" ON "assets"("scanTargetId");

-- AddForeignKey
ALTER TABLE "assets" ADD CONSTRAINT "assets_scanTargetId_fkey" FOREIGN KEY ("scanTargetId") REFERENCES "scan_targets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "scan_targets" ADD CONSTRAINT "scan_targets_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "web_scans" ADD CONSTRAINT "web_scans_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "scan_targets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "oidc_connections" ADD CONSTRAINT "oidc_connections_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

