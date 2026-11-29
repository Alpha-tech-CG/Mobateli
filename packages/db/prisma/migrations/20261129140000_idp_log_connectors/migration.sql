-- Identity-provider log connectors (Okta, Entra ID): pulled events carry the
-- provider's id so re-pulling a page is idempotent. NULLs stay distinct, so
-- events pushed without an id are unaffected.
ALTER TABLE "security_events" ADD COLUMN "externalId" TEXT;
CREATE UNIQUE INDEX "security_events_organizationId_source_externalId_key" ON "security_events"("organizationId", "source", "externalId");

CREATE TABLE "idp_log_connections" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "provider" TEXT NOT NULL,
    "settings" JSONB NOT NULL,
    "secretEncrypted" TEXT NOT NULL,
    "cursor" JSONB,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "lastPullAt" TIMESTAMP(3),
    "lastStatus" TEXT,
    "lastError" TEXT,
    "lastCount" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "idp_log_connections_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "idp_log_connections_organizationId_provider_key" ON "idp_log_connections"("organizationId", "provider");

ALTER TABLE "idp_log_connections" ADD CONSTRAINT "idp_log_connections_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
