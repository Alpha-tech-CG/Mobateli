-- AlterEnum
ALTER TYPE "Role" ADD VALUE 'soc_analyst';

-- AlterTable
ALTER TABLE "users" ADD COLUMN     "scopeTeams" TEXT[] DEFAULT ARRAY[]::TEXT[];

-- CreateTable
CREATE TABLE "security_events" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "assetId" UUID,
    "eventTime" TIMESTAMP(3) NOT NULL,
    "source" TEXT NOT NULL,
    "eventType" TEXT NOT NULL,
    "outcome" TEXT,
    "severity" "Severity" NOT NULL DEFAULT 'info',
    "sourceIp" TEXT,
    "destinationIp" TEXT,
    "destinationPort" INTEGER,
    "userRef" TEXT,
    "hostRef" TEXT,
    "message" TEXT,
    "raw" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "security_events_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "detection_rules" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "code" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "severity" "Severity" NOT NULL,
    "mitre" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "definition" JSONB NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "createdById" UUID,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "detection_rules_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "incidents" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "ruleCode" TEXT,
    "groupKey" TEXT,
    "title" TEXT NOT NULL,
    "severity" "Severity" NOT NULL,
    "mitre" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "status" TEXT NOT NULL DEFAULT 'open',
    "assigneeId" UUID,
    "eventIds" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "timeline" JSONB NOT NULL,
    "firstEventAt" TIMESTAMP(3) NOT NULL,
    "lastEventAt" TIMESTAMP(3) NOT NULL,
    "closedAt" TIMESTAMP(3),
    "resolution" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "incidents_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "compliance_attestations" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "framework" TEXT NOT NULL,
    "controlCode" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "note" TEXT,
    "evidenceUrl" TEXT,
    "team" TEXT,
    "attestedById" UUID,
    "reviewBy" TIMESTAMP(3),
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "compliance_attestations_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "metric_snapshots" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "day" DATE NOT NULL,
    "score" INTEGER NOT NULL,
    "openBySeverity" JSONB NOT NULL,
    "overdue" INTEGER NOT NULL,
    "slaCompliance" INTEGER,
    "exposedCritical" INTEGER NOT NULL,
    "incidentsOpen" INTEGER NOT NULL,
    "compliance" JSONB NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "metric_snapshots_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "report_subscriptions" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "userId" UUID NOT NULL,
    "frequency" TEXT NOT NULL,
    "lastSentAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "report_subscriptions_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "security_events_organizationId_eventTime_idx" ON "security_events"("organizationId", "eventTime");

-- CreateIndex
CREATE INDEX "security_events_organizationId_eventType_eventTime_idx" ON "security_events"("organizationId", "eventType", "eventTime");

-- CreateIndex
CREATE UNIQUE INDEX "detection_rules_organizationId_code_key" ON "detection_rules"("organizationId", "code");

-- CreateIndex
CREATE INDEX "incidents_organizationId_status_idx" ON "incidents"("organizationId", "status");

-- CreateIndex
CREATE INDEX "incidents_organizationId_ruleCode_groupKey_idx" ON "incidents"("organizationId", "ruleCode", "groupKey");

-- CreateIndex
CREATE UNIQUE INDEX "compliance_attestations_organizationId_framework_controlCod_key" ON "compliance_attestations"("organizationId", "framework", "controlCode");

-- CreateIndex
CREATE UNIQUE INDEX "metric_snapshots_organizationId_day_key" ON "metric_snapshots"("organizationId", "day");

-- CreateIndex
CREATE UNIQUE INDEX "report_subscriptions_userId_key" ON "report_subscriptions"("userId");

-- AddForeignKey
ALTER TABLE "security_events" ADD CONSTRAINT "security_events_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "detection_rules" ADD CONSTRAINT "detection_rules_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "incidents" ADD CONSTRAINT "incidents_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "compliance_attestations" ADD CONSTRAINT "compliance_attestations_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "metric_snapshots" ADD CONSTRAINT "metric_snapshots_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "report_subscriptions" ADD CONSTRAINT "report_subscriptions_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

