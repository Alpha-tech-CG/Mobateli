-- Bitbucket Cloud and Azure DevOps as SCM providers (extension plateforme, Phase D).

-- AlterEnum
ALTER TYPE "ScmProvider" ADD VALUE 'bitbucket';
ALTER TYPE "ScmProvider" ADD VALUE 'azure_devops';

-- CreateTable
CREATE TABLE "bitbucket_connections" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "workspace" TEXT NOT NULL,
    "authType" TEXT NOT NULL,
    "credentialsEncrypted" TEXT NOT NULL,
    "webhookSecretEncrypted" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "bitbucket_connections_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "azure_devops_connections" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "organizationUrl" TEXT NOT NULL,
    "authType" TEXT NOT NULL,
    "credentialsEncrypted" TEXT NOT NULL,
    "webhookUsername" TEXT NOT NULL,
    "webhookPasswordHash" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "azure_devops_connections_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "bitbucket_connections_organizationId_key" ON "bitbucket_connections"("organizationId");

-- CreateIndex
CREATE UNIQUE INDEX "azure_devops_connections_organizationId_key" ON "azure_devops_connections"("organizationId");

-- AddForeignKey
ALTER TABLE "bitbucket_connections" ADD CONSTRAINT "bitbucket_connections_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "azure_devops_connections" ADD CONSTRAINT "azure_devops_connections_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
