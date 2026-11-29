import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";

/**
 * Secrets at rest (cahier §10.3: « Clés gérées via KMS », « Rotation régulière
 * des clés »). No secret is ever stored in clear text.
 *
 * Envelope encryption: every secret gets its own random 256-bit data key
 * (DEK). The secret is encrypted with the DEK (AES-256-GCM) and the DEK is
 * stored next to it, wrapped by a key-encryption key (KEK) held by a
 * KeyProvider — a local env key or an AWS KMS key. The ciphertext names the
 * KEK that wrapped its DEK, so the rotation job can tell which rows still
 * depend on a retired key.
 *
 * Wire formats:
 *  - legacy (before key management), base64: [12B iv][16B tag][ciphertext],
 *    under ENCRYPTION_KEY directly. Still readable, rewritten by rotation.
 *  - v2: "cg2.<kekRef>.<wrapped DEK, b64url>.<[iv][tag][ciphertext], b64url>".
 *    The header "cg2.<kekRef>.<wrapped DEK>" is the GCM additional data, so a
 *    ciphertext cannot be re-pointed at another key or another DEK.
 */
const IV_LENGTH = 12;
const TAG_LENGTH = 16;
const DEK_LENGTH = 32;
const V2 = "cg2";
/** Additional data of a locally wrapped DEK: a DEK blob is never a secret blob. */
const DEK_AAD = Buffer.from("codegate-dek-v1");

function key(encryptionKey: string): Buffer {
  return Buffer.from(encryptionKey, "base64");
}

function gcmSeal(k: Buffer, plaintext: Buffer, aad?: Buffer): Buffer {
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv("aes-256-gcm", k, iv);
  if (aad) cipher.setAAD(aad);
  const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), enc]);
}

function gcmOpen(k: Buffer, buf: Buffer, aad?: Buffer): Buffer {
  // A truncated payload would yield a short auth tag, which GCM accepts
  // unless the length is enforced — and short tags are far easier to forge.
  if (buf.length < IV_LENGTH + TAG_LENGTH) throw new Error("ciphertext too short");
  const decipher = createDecipheriv("aes-256-gcm", k, buf.subarray(0, IV_LENGTH), {
    authTagLength: TAG_LENGTH,
  });
  if (aad) decipher.setAAD(aad);
  decipher.setAuthTag(buf.subarray(IV_LENGTH, IV_LENGTH + TAG_LENGTH));
  return Buffer.concat([decipher.update(buf.subarray(IV_LENGTH + TAG_LENGTH)), decipher.final()]);
}

/**
 * Raw AES-256-GCM under one key, legacy format. Kept for short-lived sealed
 * tokens (OIDC login state, minutes) and to read pre-v2 ciphertexts. Anything
 * stored in the database goes through sealSecret/openSecret instead.
 */
export function encrypt(plaintext: string, encryptionKey: string): string {
  return gcmSeal(key(encryptionKey), Buffer.from(plaintext, "utf8")).toString("base64");
}

export function decrypt(payload: string, encryptionKey: string): string {
  return gcmOpen(key(encryptionKey), Buffer.from(payload, "base64")).toString("utf8");
}

// ─── Key providers ────────────────────────────────────────────────────────

export interface DataKey {
  plaintext: Buffer;
  wrapped: Buffer;
}

/** Holds key-encryption keys; never sees the secrets themselves. */
export interface KeyProvider {
  /** Reference stamped on new ciphertexts, e.g. "local-k2" or "kms-3f9a…". */
  readonly kekRef: string;
  /** A fresh DEK, in clear (used once, then zeroed) and wrapped by the current KEK. */
  generateDataKey(): Promise<DataKey>;
  /** Whether this provider holds the KEK named by `kekRef`. */
  canUnwrap(kekRef: string): boolean;
  unwrapDataKey(kekRef: string, wrapped: Buffer): Promise<Buffer>;
}

const KEY_ID = /^[A-Za-z0-9_]{1,32}$/;

/** KEKs from the environment: the current one plus retired ones kept for reading. */
export class LocalKeyProvider implements KeyProvider {
  readonly kekRef: string;
  private readonly keys: Map<string, Buffer>;

  constructor(current: { id: string; key: Buffer }, previous: { id: string; key: Buffer }[] = []) {
    this.keys = new Map();
    for (const k of [current, ...previous]) {
      if (!KEY_ID.test(k.id)) throw new Error(`invalid key id "${k.id}"`);
      if (k.key.length !== 32) throw new Error(`key "${k.id}" must be 32 bytes`);
      // Two keys under one id would make a ciphertext's key ambiguous.
      if (this.keys.has(k.id)) throw new Error(`duplicate key id "${k.id}"`);
      this.keys.set(k.id, k.key);
    }
    this.kekRef = `local-${current.id}`;
  }

  /** Current key first: legacy ciphertexts are most likely under it. */
  allKeys(): Buffer[] {
    return [...this.keys.values()];
  }

  async generateDataKey(): Promise<DataKey> {
    const plaintext = randomBytes(DEK_LENGTH);
    const kek = this.keys.get(this.kekRef.slice("local-".length))!;
    return { plaintext, wrapped: gcmSeal(kek, plaintext, DEK_AAD) };
  }

  canUnwrap(kekRef: string): boolean {
    return kekRef.startsWith("local-") && this.keys.has(kekRef.slice("local-".length));
  }

  async unwrapDataKey(kekRef: string, wrapped: Buffer): Promise<Buffer> {
    const kek = this.keys.get(kekRef.slice("local-".length));
    if (!kek) throw new Error(`unknown key ${kekRef}`);
    return gcmOpen(kek, wrapped, DEK_AAD);
  }
}

/** The part of the AWS SDK KMS client we use, so tests can pass a mock. */
export interface KmsClientLike {
  send(command: unknown): Promise<unknown>;
}

interface KmsCommands {
  GenerateDataKeyCommand: new (input: {
    KeyId: string;
    KeySpec: "AES_256";
    EncryptionContext: Record<string, string>;
  }) => unknown;
  DecryptCommand: new (input: {
    CiphertextBlob: Uint8Array;
    KeyId?: string;
    EncryptionContext: Record<string, string>;
  }) => unknown;
}

/** Bound to every KMS call: a blob from another application does not decrypt here. */
const KMS_CONTEXT = { application: "codegate", purpose: "secret-dek" };
const DEK_CACHE_TTL_MS = 10 * 60_000;
const DEK_CACHE_MAX = 1000;

export function kmsKekRef(keyId: string): string {
  // The key id itself (an ARN names the account) stays out of the database.
  return `kms-${createHash("sha256").update(keyId).digest("hex").slice(0, 12)}`;
}

/**
 * AWS KMS as key-encryption key: KMS generates each DEK and only ever returns
 * it wrapped under the KMS key, which never leaves AWS. Unwrapped DEKs are
 * cached briefly in memory so a webhook burst is not one KMS call per request.
 */
export class KmsKeyProvider implements KeyProvider {
  readonly kekRef: string;
  private readonly cache = new Map<string, { dek: Buffer; expires: number }>();

  constructor(
    private readonly client: KmsClientLike,
    private readonly keyId: string,
    private readonly commands: KmsCommands,
    private readonly now: () => number = Date.now,
  ) {
    this.kekRef = kmsKekRef(keyId);
  }

  async generateDataKey(): Promise<DataKey> {
    const out = (await this.client.send(
      new this.commands.GenerateDataKeyCommand({ KeyId: this.keyId, KeySpec: "AES_256", EncryptionContext: KMS_CONTEXT }),
    )) as { Plaintext?: Uint8Array; CiphertextBlob?: Uint8Array };
    if (!out.Plaintext || !out.CiphertextBlob || out.Plaintext.length !== DEK_LENGTH) {
      throw new Error("KMS GenerateDataKey returned no usable key");
    }
    return { plaintext: Buffer.from(out.Plaintext), wrapped: Buffer.from(out.CiphertextBlob) };
  }

  canUnwrap(kekRef: string): boolean {
    // A KMS blob names its own key: any kms-* ref is readable (a KMS key id
    // change keeps old blobs readable until rotation, subject to IAM).
    return kekRef.startsWith("kms-");
  }

  async unwrapDataKey(kekRef: string, wrapped: Buffer): Promise<Buffer> {
    const cacheKey = wrapped.toString("base64");
    const hit = this.cache.get(cacheKey);
    if (hit && hit.expires > this.now()) return Buffer.from(hit.dek);
    const out = (await this.client.send(
      new this.commands.DecryptCommand({
        CiphertextBlob: wrapped,
        // Pin the key when it is the current one: KMS then refuses a blob
        // wrapped by any other key even if IAM would allow it.
        ...(kekRef === this.kekRef ? { KeyId: this.keyId } : {}),
        EncryptionContext: KMS_CONTEXT,
      }),
    )) as { Plaintext?: Uint8Array };
    if (!out.Plaintext || out.Plaintext.length !== DEK_LENGTH) throw new Error("KMS Decrypt returned no usable key");
    const dek = Buffer.from(out.Plaintext);
    if (this.cache.size >= DEK_CACHE_MAX) this.cache.delete(this.cache.keys().next().value!);
    this.cache.set(cacheKey, { dek: Buffer.from(dek), expires: this.now() + DEK_CACHE_TTL_MS });
    return dek;
  }
}

// ─── Keyring ──────────────────────────────────────────────────────────────

export interface KeyringConfig {
  ENCRYPTION_KEY: string;
  ENCRYPTION_KEY_ID?: string | undefined;
  ENCRYPTION_KEYS_PREVIOUS?: string | undefined;
  KMS_KEY_ID?: string | undefined;
  KMS_REGION?: string | undefined;
}

export class Keyring {
  constructor(
    /** Wraps the DEKs of new ciphertexts. */
    readonly primary: KeyProvider,
    readonly local: LocalKeyProvider,
  ) {}

  private providerFor(kekRef: string): KeyProvider {
    for (const p of [this.primary, this.local]) if (p.canUnwrap(kekRef)) return p;
    throw new Error(`no key available for ${kekRef}`);
  }

  async seal(plaintext: string): Promise<string> {
    const dek = await this.primary.generateDataKey();
    try {
      const header = `${V2}.${this.primary.kekRef}.${dek.wrapped.toString("base64url")}`;
      const body = gcmSeal(dek.plaintext, Buffer.from(plaintext, "utf8"), Buffer.from(header));
      return `${header}.${body.toString("base64url")}`;
    } finally {
      dek.plaintext.fill(0);
    }
  }

  async open(payload: string): Promise<string> {
    const parsed = parseCiphertext(payload);
    if (parsed.format === "legacy") {
      // Trial decryption is safe: GCM authenticates, a wrong key fails.
      for (const k of this.local.allKeys()) {
        try {
          return gcmOpen(k, Buffer.from(payload, "base64")).toString("utf8");
        } catch {
          /* try the next key */
        }
      }
      throw new Error("legacy ciphertext: no local key opens it");
    }
    const dek = await this.providerFor(parsed.kekRef).unwrapDataKey(parsed.kekRef, parsed.wrapped);
    try {
      return gcmOpen(dek, parsed.body, Buffer.from(parsed.header)).toString("utf8");
    } finally {
      dek.fill(0);
    }
  }

  /** Legacy ciphertexts and those wrapped by a non-current key must be re-encrypted. */
  needsRotation(payload: string): boolean {
    const parsed = parseCiphertext(payload);
    return parsed.format === "legacy" || parsed.kekRef !== this.primary.kekRef;
  }
}

type Parsed =
  | { format: "legacy" }
  | { format: "v2"; kekRef: string; wrapped: Buffer; body: Buffer; header: string };

/** Public so the rotation job and its report can name a ciphertext's key (never its content). */
export function parseCiphertext(payload: string): Parsed {
  // Base64 has no ".", so a legacy payload never looks like v2.
  if (!payload.startsWith(`${V2}.`)) return { format: "legacy" };
  const parts = payload.split(".");
  if (parts.length !== 4 || !/^(local|kms)-[A-Za-z0-9_]+$/.test(parts[1]!)) throw new Error("malformed ciphertext");
  return {
    format: "v2",
    kekRef: parts[1]!,
    wrapped: Buffer.from(parts[2]!, "base64url"),
    body: Buffer.from(parts[3]!, "base64url"),
    header: parts.slice(0, 3).join("."),
  };
}

export function parsePreviousKeys(spec: string | undefined): { id: string; key: Buffer }[] {
  if (!spec) return [];
  return spec
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => {
      const [id, b64] = p.split(":");
      return { id: id!, key: Buffer.from(b64 ?? "", "base64") };
    });
}

async function loadKmsProvider(keyId: string, region: string | undefined): Promise<KmsKeyProvider> {
  // Loaded only when KMS is configured: deployments without it never pay for the SDK.
  const sdk = await import("@aws-sdk/client-kms");
  const client = new sdk.KMSClient(region ? { region } : {});
  return new KmsKeyProvider(client, keyId, sdk);
}

export async function buildKeyring(config: KeyringConfig): Promise<Keyring> {
  const local = new LocalKeyProvider(
    { id: config.ENCRYPTION_KEY_ID ?? "k1", key: key(config.ENCRYPTION_KEY) },
    parsePreviousKeys(config.ENCRYPTION_KEYS_PREVIOUS),
  );
  const primary = config.KMS_KEY_ID ? await loadKmsProvider(config.KMS_KEY_ID, config.KMS_REGION) : local;
  return new Keyring(primary, local);
}

/*
 * The deployment's keyring is set up once at boot (configureKeyring). Call
 * sites keep passing ENCRYPTION_KEY around as before; it selects that keyring.
 * A key that matches no configured keyring (unit tests, scripts) gets a local
 * keyring of its own, so behaviour never depends on boot order for correctness.
 */
const keyrings = new Map<string, Promise<Keyring>>();

export function configureKeyring(config: KeyringConfig): Promise<Keyring> {
  const ring = buildKeyring(config);
  keyrings.set(config.ENCRYPTION_KEY, ring);
  // A failed KMS setup must not stay cached as a rejected promise forever.
  ring.catch(() => keyrings.delete(config.ENCRYPTION_KEY));
  return ring;
}

/** Tests: install a keyring built by hand (e.g. with a mocked KMS client). */
export function setKeyring(encryptionKey: string, ring: Keyring): void {
  keyrings.set(encryptionKey, Promise.resolve(ring));
}

export function keyringFor(encryptionKey: string): Promise<Keyring> {
  let ring = keyrings.get(encryptionKey);
  if (!ring) {
    ring = buildKeyring({ ENCRYPTION_KEY: encryptionKey });
    keyrings.set(encryptionKey, ring);
  }
  return ring;
}

/** Encrypt a secret for storage. */
export async function sealSecret(plaintext: string, encryptionKey: string): Promise<string> {
  return (await keyringFor(encryptionKey)).seal(plaintext);
}

/** Decrypt a stored secret, whatever key version wrote it. */
export async function openSecret(payload: string, encryptionKey: string): Promise<string> {
  return (await keyringFor(encryptionKey)).open(payload);
}
