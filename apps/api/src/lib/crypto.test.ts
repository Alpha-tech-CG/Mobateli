import { test } from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { DecryptCommand, GenerateDataKeyCommand } from "@aws-sdk/client-kms";
import {
  buildKeyring,
  decrypt,
  encrypt,
  Keyring,
  KmsKeyProvider,
  kmsKekRef,
  LocalKeyProvider,
  openSecret,
  parseCiphertext,
  sealSecret,
  type KmsClientLike,
} from "./crypto.js";

const KEY = randomBytes(32).toString("base64");

test("crypto: round trip", () => {
  assert.equal(decrypt(encrypt("totp-secret", KEY), KEY), "totp-secret");
});

test("crypto: tampered ciphertext is rejected", () => {
  const buf = Buffer.from(encrypt("totp-secret", KEY), "base64");
  buf[buf.length - 1]! ^= 0xff;
  assert.throws(() => decrypt(buf.toString("base64"), KEY));
});

test("crypto: truncated payload (short auth tag) is rejected", () => {
  const buf = Buffer.from(encrypt("", KEY), "base64"); // iv + tag, empty ciphertext
  for (const len of [0, 12, 16, 20, 27]) {
    assert.throws(() => decrypt(buf.subarray(0, len).toString("base64"), KEY), `length ${len}`);
  }
});

// ─── Envelope encryption, versioned keys ───

const K1 = randomBytes(32);
const K2 = randomBytes(32);
const b64 = (b: Buffer) => b.toString("base64");

test("keyring: v2 round trip, stamped with the current key, a fresh data key each time", async () => {
  const ring = await buildKeyring({ ENCRYPTION_KEY: b64(K1), ENCRYPTION_KEY_ID: "k1" });
  const a = await ring.seal("xoxb-secret");
  const b = await ring.seal("xoxb-secret");
  assert.ok(a.startsWith("cg2.local-k1."));
  assert.notEqual(a, b);
  const pa = parseCiphertext(a);
  const pb = parseCiphertext(b);
  assert.ok(pa.format === "v2" && pb.format === "v2");
  assert.notDeepEqual(pa.wrapped, pb.wrapped);
  assert.equal(await ring.open(a), "xoxb-secret");
  assert.equal(ring.needsRotation(a), false);
  assert.ok(!a.includes("xoxb"));
});

test("keyring: legacy ciphertexts (no key id) keep decrypting and are flagged for rotation", async () => {
  const legacy = encrypt("legacy-token", b64(K1));
  // K1 became a previous key, K2 is current.
  const ring = await buildKeyring({
    ENCRYPTION_KEY: b64(K2),
    ENCRYPTION_KEY_ID: "k2",
    ENCRYPTION_KEYS_PREVIOUS: `k1:${b64(K1)}`,
  });
  assert.equal(await ring.open(legacy), "legacy-token");
  assert.equal(ring.needsRotation(legacy), true);
});

test("keyring: round trips across key versions", async () => {
  const v1 = await buildKeyring({ ENCRYPTION_KEY: b64(K1), ENCRYPTION_KEY_ID: "k1" });
  const underK1 = await v1.seal("s1");
  const v2 = await buildKeyring({ ENCRYPTION_KEY: b64(K2), ENCRYPTION_KEY_ID: "k2", ENCRYPTION_KEYS_PREVIOUS: `k1:${b64(K1)}` });
  const underK2 = await v2.seal("s2");
  assert.equal(await v2.open(underK1), "s1");
  assert.equal(await v2.open(underK2), "s2");
  assert.equal(v2.needsRotation(underK1), true);
  assert.equal(v2.needsRotation(underK2), false);
  // Once k1 is retired from the environment, its ciphertexts are unreadable.
  const v3 = await buildKeyring({ ENCRYPTION_KEY: b64(K2), ENCRYPTION_KEY_ID: "k2" });
  await assert.rejects(v3.open(underK1), /no key available/);
  assert.equal(await v3.open(underK2), "s2");
});

test("keyring: tampered v2 ciphertexts are rejected (body, wrapped key, key reference)", async () => {
  const ring = await buildKeyring({ ENCRYPTION_KEY: b64(K2), ENCRYPTION_KEY_ID: "k2", ENCRYPTION_KEYS_PREVIOUS: `k1:${b64(K1)}` });
  const good = await ring.seal("secret");
  const [v, ref, wrapped, body] = good.split(".") as [string, string, string, string];
  const flip = (s: string) => {
    const buf = Buffer.from(s, "base64url");
    buf[buf.length - 1]! ^= 0x01;
    return buf.toString("base64url");
  };
  await assert.rejects(ring.open([v, ref, wrapped, flip(body)].join(".")));
  await assert.rejects(ring.open([v, ref, flip(wrapped), body].join(".")));
  // Re-pointing at another key the deployment holds fails too.
  await assert.rejects(ring.open([v, "local-k1", wrapped, body].join(".")));
  // Swapping the wrapped key of another ciphertext: the header is authenticated.
  const other = (await ring.seal("other")).split(".");
  await assert.rejects(ring.open([v, ref, other[2], body].join(".")));
  await assert.rejects(ring.open("cg2.local-k2.only-three"), /malformed/);
});

test("keyring: v2 body or wrapped key with a truncated auth tag is rejected", async () => {
  const ring = await buildKeyring({ ENCRYPTION_KEY: b64(K1), ENCRYPTION_KEY_ID: "k1" });
  const [v, ref, wrapped, body] = (await ring.seal("")).split(".") as [string, string, string, string];
  // Empty secret: the body is iv + tag only; cut it inside the tag.
  for (const len of [0, 12, 16, 20, 27]) {
    const short = Buffer.from(body, "base64url").subarray(0, len).toString("base64url");
    await assert.rejects(ring.open([v, ref, wrapped, short].join(".")), `body length ${len}`);
  }
  // Wrapped DEK left with a 12-byte tag.
  const w = Buffer.from(wrapped, "base64url");
  await assert.rejects(ring.open([v, ref, w.subarray(0, w.length - 4).toString("base64url"), body].join(".")));
});

test("keyring: duplicate or invalid key ids are refused at boot", async () => {
  await assert.rejects(buildKeyring({ ENCRYPTION_KEY: b64(K1), ENCRYPTION_KEY_ID: "k1", ENCRYPTION_KEYS_PREVIOUS: `k1:${b64(K2)}` }), /duplicate/);
  assert.throws(() => new LocalKeyProvider({ id: "bad.id", key: K1 }), /invalid key id/);
  assert.throws(() => new LocalKeyProvider({ id: "k1", key: randomBytes(16) }), /32 bytes/);
});

test("sealSecret/openSecret: the ENCRYPTION_KEY string selects a keyring", async () => {
  const key = b64(randomBytes(32));
  const sealed = await sealSecret("hello", key);
  assert.equal(await openSecret(sealed, key), "hello");
  assert.equal(await openSecret(encrypt("old", key), key), "old");
});

// ─── AWS KMS provider, mocked client (no AWS) ───

/** A fake KMS: wraps data keys under an in-memory master key, checks every input. */
function fakeKms(keyId: string) {
  const master = randomBytes(32);
  const calls: { name: string; input: Record<string, unknown> }[] = [];
  const client: KmsClientLike = {
    async send(cmd: unknown) {
      if (cmd instanceof GenerateDataKeyCommand) {
        calls.push({ name: "GenerateDataKey", input: cmd.input as unknown as Record<string, unknown> });
        assert.equal(cmd.input.KeyId, keyId);
        assert.equal(cmd.input.KeySpec, "AES_256");
        const plaintext = randomBytes(32);
        const iv = randomBytes(12);
        const c = createCipheriv("aes-256-gcm", master, iv);
        c.setAAD(Buffer.from(JSON.stringify(cmd.input.EncryptionContext)));
        const blob = Buffer.concat([iv, c.update(plaintext), c.final(), c.getAuthTag()]);
        return { Plaintext: new Uint8Array(plaintext), CiphertextBlob: new Uint8Array(blob), KeyId: keyId };
      }
      if (cmd instanceof DecryptCommand) {
        calls.push({ name: "Decrypt", input: cmd.input as unknown as Record<string, unknown> });
        const blob = Buffer.from(cmd.input.CiphertextBlob!);
        // Like the real code: a blob too short for a full 16-byte tag is refused,
        // and the tag length is pinned so a truncated tag cannot authenticate.
        if (blob.length < 12 + 16) throw new Error("InvalidCiphertextException");
        const d = createDecipheriv("aes-256-gcm", master, blob.subarray(0, 12), { authTagLength: 16 });
        d.setAAD(Buffer.from(JSON.stringify(cmd.input.EncryptionContext)));
        d.setAuthTag(blob.subarray(blob.length - 16));
        const plaintext = Buffer.concat([d.update(blob.subarray(12, blob.length - 16)), d.final()]);
        return { Plaintext: new Uint8Array(plaintext), KeyId: keyId };
      }
      throw new Error("unexpected KMS command");
    },
  };
  return { client, calls };
}

const KMS_ID = "arn:aws:kms:eu-west-3:000000000000:key/test";

test("kms: GenerateDataKey on seal, Decrypt on open, with encryption context and pinned key", async () => {
  const { client, calls } = fakeKms(KMS_ID);
  const local = new LocalKeyProvider({ id: "k1", key: K1 });
  const ring = new Keyring(new KmsKeyProvider(client, KMS_ID, { GenerateDataKeyCommand, DecryptCommand }), local);
  const sealed = await ring.seal("gitlab-token");
  assert.ok(sealed.startsWith(`cg2.${kmsKekRef(KMS_ID)}.`));
  assert.ok(!sealed.includes("000000000000"), "the key ARN is not stored");
  assert.equal(await ring.open(sealed), "gitlab-token");
  assert.deepEqual(calls.map((c) => c.name), ["GenerateDataKey", "Decrypt"]);
  assert.equal(calls[1]!.input.KeyId, KMS_ID);
  assert.deepEqual(calls[1]!.input.EncryptionContext, { application: "codegate", purpose: "secret-dek" });
});

test("kms: unwrapped data keys are cached, then expire", async () => {
  const { client, calls } = fakeKms(KMS_ID);
  let t = 0;
  const kms = new KmsKeyProvider(client, KMS_ID, { GenerateDataKeyCommand, DecryptCommand }, () => t);
  const ring = new Keyring(kms, new LocalKeyProvider({ id: "k1", key: K1 }));
  const sealed = await ring.seal("x");
  await ring.open(sealed);
  await ring.open(sealed);
  assert.equal(calls.filter((c) => c.name === "Decrypt").length, 1);
  t = 11 * 60_000;
  await ring.open(sealed);
  assert.equal(calls.filter((c) => c.name === "Decrypt").length, 2);
});

test("kms: local ciphertexts (legacy and v2) stay readable after switching to KMS", async () => {
  const legacy = encrypt("old", b64(K1));
  const localRing = await buildKeyring({ ENCRYPTION_KEY: b64(K1), ENCRYPTION_KEY_ID: "k1" });
  const v2local = await localRing.seal("v2");
  const { client } = fakeKms(KMS_ID);
  const ring = new Keyring(new KmsKeyProvider(client, KMS_ID, { GenerateDataKeyCommand, DecryptCommand }), new LocalKeyProvider({ id: "k1", key: K1 }));
  assert.equal(await ring.open(legacy), "old");
  assert.equal(await ring.open(v2local), "v2");
  assert.equal(ring.needsRotation(v2local), true);
  assert.equal(ring.needsRotation(await ring.seal("new")), false);
});

test("kms: an unusable KMS answer fails closed", async () => {
  const client: KmsClientLike = { send: async () => ({ Plaintext: new Uint8Array(4), CiphertextBlob: new Uint8Array(4) }) };
  const ring = new Keyring(new KmsKeyProvider(client, KMS_ID, { GenerateDataKeyCommand, DecryptCommand }), new LocalKeyProvider({ id: "k1", key: K1 }));
  await assert.rejects(ring.seal("x"), /no usable key/);
});

test("kms: KMS_KEY_ID makes KMS the primary provider (no AWS call at setup)", async () => {
  const ring = await buildKeyring({ ENCRYPTION_KEY: b64(K1), KMS_KEY_ID: KMS_ID, KMS_REGION: "eu-west-3" });
  assert.equal(ring.primary.kekRef, kmsKekRef(KMS_ID));
  assert.equal(ring.local.kekRef, "local-k1");
});
