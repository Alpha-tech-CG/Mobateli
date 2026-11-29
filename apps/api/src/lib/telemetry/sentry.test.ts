import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { gunzipSync } from "node:zlib";
import { captureError, flushSentry, initSentry, sentryEnabled } from "./sentry.js";

/**
 * End to end with the real SDK: the DSN points at a local server standing in
 * for Sentry's ingest, so we read exactly what would leave the process.
 */
test("events reach Sentry scrubbed (beforeSend wired)", async () => {
  const bodies: string[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks);
      bodies.push((req.headers["content-encoding"] === "gzip" ? gunzipSync(raw) : raw).toString("utf8"));
      res.writeHead(200).end("{}");
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address() as AddressInfo;

  try {
    assert.equal(await initSentry({ SENTRY_DSN: `http://publickey@127.0.0.1:${port}/1`, NODE_ENV: "test" }), true);
    assert.equal(sentryEnabled(), true);
    captureError(
      new Error("GitHub 401 with ghp_abcdefghijklmnopqrstuvwxyz0123456789 on postgres://u:s3cr3t@db/x"),
      { area: "http", tags: { route: "/v1/things/:id", url: "/cb?token=leaky" } },
    );
    await flushSentry(5_000);

    const sent = bodies.join("\n");
    assert.ok(sent.includes('"area":"http"'), "event was sent");
    assert.ok(sent.includes("GitHub 401"), "message kept");
    for (const secret of ["ghp_abcdefghijklmnopqrstuvwxyz", "s3cr3t", "leaky"]) {
      assert.ok(!sent.includes(secret), `${secret} leaked`);
    }
  } finally {
    server.close();
  }
});
