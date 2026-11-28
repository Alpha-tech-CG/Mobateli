-- CreateEnum
CREATE TYPE "AssetType" AS ENUM ('repository', 'server', 'container', 'service', 'domain', 'url', 'api', 'cloud_resource', 'database', 'backup');

-- CreateEnum
CREATE TYPE "AssetStatus" AS ENUM ('active', 'inactive', 'deleted', 'quarantined');

-- CreateEnum
CREATE TYPE "VulnStatus" AS ENUM ('open', 'in_progress', 'fixed', 'accepted', 'false_positive');

-- CreateTable
CREATE TABLE "assets" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "type" "AssetType" NOT NULL,
    "name" TEXT NOT NULL,
    "externalKey" TEXT NOT NULL,
    "environment" TEXT,
    "criticality" INTEGER NOT NULL DEFAULT 3,
    "sensitiveData" BOOLEAN NOT NULL DEFAULT false,
    "internetFacing" BOOLEAN,
    "ownerUserId" UUID,
    "team" TEXT,
    "tags" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "status" "AssetStatus" NOT NULL DEFAULT 'active',
    "attributes" JSONB,
    "curatedAt" TIMESTAMP(3),
    "parentId" UUID,
    "repositoryId" UUID,
    "serverId" UUID,
    "bruteforceTargetId" UUID,
    "backupJobId" UUID,
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "assets_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "asset_relations" (
    "id" UUID NOT NULL,
    "fromId" UUID NOT NULL,
    "toId" UUID NOT NULL,
    "kind" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "asset_relations_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "asset_changes" (
    "id" UUID NOT NULL,
    "assetId" UUID NOT NULL,
    "field" TEXT NOT NULL,
    "before" JSONB,
    "after" JSONB,
    "source" TEXT NOT NULL,
    "actorId" UUID,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "asset_changes_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "vulnerabilities" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "assetId" UUID NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "scopeKey" TEXT NOT NULL,
    "category" TEXT NOT NULL,
    "ruleId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "severity" "Severity" NOT NULL,
    "cvss" DECIMAL(3,1),
    "cveIds" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "cwe" TEXT,
    "owaspRef" TEXT,
    "epss" DECIMAL(6,5),
    "inKev" BOOLEAN NOT NULL DEFAULT false,
    "fixAvailable" BOOLEAN,
    "exposure" TEXT,
    "priorityScore" INTEGER NOT NULL,
    "priorityDetail" JSONB NOT NULL,
    "location" TEXT,
    "evidence" TEXT,
    "remediation" TEXT,
    "status" "VulnStatus" NOT NULL DEFAULT 'open',
    "statusReason" TEXT,
    "assigneeId" UUID,
    "team" TEXT,
    "dueAt" TIMESTAMP(3),
    "slaAlertedAt" TIMESTAMP(3),
    "ticketProvider" TEXT,
    "ticketUrl" TEXT,
    "sourceRef" JSONB NOT NULL,
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "resolvedAt" TIMESTAMP(3),

    CONSTRAINT "vulnerabilities_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "sla_policies" (
    "organizationId" UUID NOT NULL,
    "criticalDays" INTEGER NOT NULL DEFAULT 7,
    "highDays" INTEGER NOT NULL DEFAULT 30,
    "mediumDays" INTEGER NOT NULL DEFAULT 90,
    "lowDays" INTEGER NOT NULL DEFAULT 180,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "sla_policies_pkey" PRIMARY KEY ("organizationId")
);

-- CreateTable
CREATE TABLE "cve_intel" (
    "cveId" TEXT NOT NULL,
    "epss" DECIMAL(6,5),
    "inKev" BOOLEAN NOT NULL DEFAULT false,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "cve_intel_pkey" PRIMARY KEY ("cveId")
);

-- CreateTable
CREATE TABLE "api_keys" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "name" TEXT NOT NULL,
    "prefix" TEXT NOT NULL,
    "keyHash" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "createdById" UUID,
    "expiresAt" TIMESTAMP(3),
    "lastUsedAt" TIMESTAMP(3),
    "revokedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "api_keys_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "assets_repositoryId_key" ON "assets"("repositoryId");

-- CreateIndex
CREATE UNIQUE INDEX "assets_serverId_key" ON "assets"("serverId");

-- CreateIndex
CREATE UNIQUE INDEX "assets_bruteforceTargetId_key" ON "assets"("bruteforceTargetId");

-- CreateIndex
CREATE UNIQUE INDEX "assets_backupJobId_key" ON "assets"("backupJobId");

-- CreateIndex
CREATE INDEX "assets_organizationId_type_idx" ON "assets"("organizationId", "type");

-- CreateIndex
CREATE INDEX "assets_parentId_idx" ON "assets"("parentId");

-- CreateIndex
CREATE UNIQUE INDEX "assets_organizationId_externalKey_key" ON "assets"("organizationId", "externalKey");

-- CreateIndex
CREATE INDEX "asset_relations_toId_idx" ON "asset_relations"("toId");

-- CreateIndex
CREATE UNIQUE INDEX "asset_relations_fromId_toId_kind_key" ON "asset_relations"("fromId", "toId", "kind");

-- CreateIndex
CREATE INDEX "asset_changes_assetId_createdAt_idx" ON "asset_changes"("assetId", "createdAt");

-- CreateIndex
CREATE INDEX "vulnerabilities_organizationId_status_priorityScore_idx" ON "vulnerabilities"("organizationId", "status", "priorityScore");

-- CreateIndex
CREATE INDEX "vulnerabilities_assetId_source_scopeKey_idx" ON "vulnerabilities"("assetId", "source", "scopeKey");

-- CreateIndex
CREATE UNIQUE INDEX "vulnerabilities_organizationId_fingerprint_key" ON "vulnerabilities"("organizationId", "fingerprint");

-- CreateIndex
CREATE UNIQUE INDEX "api_keys_keyHash_key" ON "api_keys"("keyHash");

-- CreateIndex
CREATE INDEX "api_keys_organizationId_idx" ON "api_keys"("organizationId");

-- AddForeignKey
ALTER TABLE "assets" ADD CONSTRAINT "assets_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "assets" ADD CONSTRAINT "assets_parentId_fkey" FOREIGN KEY ("parentId") REFERENCES "assets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "assets" ADD CONSTRAINT "assets_repositoryId_fkey" FOREIGN KEY ("repositoryId") REFERENCES "repositories"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "assets" ADD CONSTRAINT "assets_serverId_fkey" FOREIGN KEY ("serverId") REFERENCES "servers"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "assets" ADD CONSTRAINT "assets_bruteforceTargetId_fkey" FOREIGN KEY ("bruteforceTargetId") REFERENCES "bruteforce_targets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "assets" ADD CONSTRAINT "assets_backupJobId_fkey" FOREIGN KEY ("backupJobId") REFERENCES "backup_jobs"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "asset_relations" ADD CONSTRAINT "asset_relations_fromId_fkey" FOREIGN KEY ("fromId") REFERENCES "assets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "asset_relations" ADD CONSTRAINT "asset_relations_toId_fkey" FOREIGN KEY ("toId") REFERENCES "assets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "asset_changes" ADD CONSTRAINT "asset_changes_assetId_fkey" FOREIGN KEY ("assetId") REFERENCES "assets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "vulnerabilities" ADD CONSTRAINT "vulnerabilities_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "vulnerabilities" ADD CONSTRAINT "vulnerabilities_assetId_fkey" FOREIGN KEY ("assetId") REFERENCES "assets"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "sla_policies" ADD CONSTRAINT "sla_policies_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "api_keys" ADD CONSTRAINT "api_keys_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

