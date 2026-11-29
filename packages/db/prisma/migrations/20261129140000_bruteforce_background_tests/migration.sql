-- BruteForce Shield: tests that finish in a background job (OTP expiry waits
-- up to 10 minutes). "running" rows carry no secret: the valid code stays in
-- the worker's memory only.
ALTER TABLE "bruteforce_tests" ADD COLUMN "status" TEXT NOT NULL DEFAULT 'done';
ALTER TABLE "bruteforce_tests" ADD COLUMN "completedAt" TIMESTAMP(3);
