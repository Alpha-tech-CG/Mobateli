-- Scanner worker: trace of each third-party scanner run (ZAP, Prowler, Checkov, KICS).
CREATE TABLE "scanner_runs" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "tool" TEXT NOT NULL,
    "mode" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'queued',
    "reason" TEXT,
    "scanTargetId" UUID,
    "repositoryId" UUID,
    "repositoryScanId" UUID,
    "approvalId" UUID,
    "image" TEXT,
    "summary" JSONB,
    "requestedById" UUID,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "startedAt" TIMESTAMP(3),
    "finishedAt" TIMESTAMP(3),

    CONSTRAINT "scanner_runs_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "scanner_runs_organizationId_createdAt_idx" ON "scanner_runs"("organizationId", "createdAt");
