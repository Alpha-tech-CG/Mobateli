-- AlterTable
ALTER TABLE "vulnerabilities" ADD COLUMN     "fixPrUrl" TEXT;

-- AlterTable
ALTER TABLE "web_scans" ADD COLUMN     "approvalId" UUID,
ADD COLUMN     "mode" TEXT NOT NULL DEFAULT 'passive';

