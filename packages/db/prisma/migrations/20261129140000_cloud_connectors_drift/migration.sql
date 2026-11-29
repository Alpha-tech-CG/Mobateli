-- Direct read-only cloud connectors (AWS role, Azure Reader, GCP Viewer) and IaC drift.
CREATE TYPE "CloudProvider" AS ENUM ('aws', 'azure', 'gcp');

CREATE TABLE "cloud_connections" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "provider" "CloudProvider" NOT NULL,
    "name" TEXT NOT NULL,
    "accountId" TEXT NOT NULL,
    "settings" JSONB NOT NULL,
    "secretEncrypted" TEXT,
    "repositoryIds" UUID[] DEFAULT ARRAY[]::UUID[],
    "status" TEXT NOT NULL DEFAULT 'pending',
    "lastTestAt" TIMESTAMP(3),
    "lastError" TEXT,
    "lastSyncAt" TIMESTAMP(3),
    "lastSync" JSONB,
    "inventory" JSONB,
    "createdById" UUID,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "cloud_connections_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "cloud_connections_organizationId_provider_accountId_key" ON "cloud_connections"("organizationId", "provider", "accountId");
CREATE INDEX "cloud_connections_organizationId_idx" ON "cloud_connections"("organizationId");

ALTER TABLE "cloud_connections" ADD CONSTRAINT "cloud_connections_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
