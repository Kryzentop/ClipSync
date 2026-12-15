import assert from "node:assert/strict";
import {
  createCipheriv,
  createDecipheriv,
  pbkdf2Sync,
  randomBytes,
  webcrypto,
} from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

import { createClipSyncServer } from "../dist/server.js";
import { ClipStore } from "../dist/store.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PBKDF2_ITERATIONS = 100_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;

// Reference Node.js crypto matching Web Crypto & Swift CryptoEngine wire format
function encryptNode(plaintext, passphrase) {
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const key = pbkdf2Sync(passphrase, salt, PBKDF2_ITERATIONS, KEY_BYTES, "sha256");

  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    ciphertext: ciphertext.toString("base64"),
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    salt: salt.toString("base64"),
  };
}

function decryptNode(payload, passphrase) {
  const salt = Buffer.from(payload.salt, "base64");
  const iv = Buffer.from(payload.iv, "base64");
  const ciphertext = Buffer.from(payload.ciphertext, "base64");
  const tag = Buffer.from(payload.tag, "base64");

  const key = pbkdf2Sync(passphrase, salt, PBKDF2_ITERATIONS, KEY_BYTES, "sha256");
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);

  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plaintext.toString("utf8");
}

// Reference Web Crypto API implementation (same algorithm as web/app.js)
async function decryptWebCrypto(payload, passphrase) {
  const subtle = webcrypto.subtle;
  const enc = new TextEncoder();
  const salt = Buffer.from(payload.salt, "base64");
  const iv = Buffer.from(payload.iv, "base64");
  const ciphertext = Buffer.from(payload.ciphertext, "base64");
  const tag = Buffer.from(payload.tag, "base64");

  const keyMaterial = await subtle.importKey(
    "raw",
    enc.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveKey"],
  );
  const key = await subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );

  const combined = Buffer.concat([ciphertext, tag]);
  const plainBuf = await subtle.decrypt(
    { name: "AES-GCM", iv, tagLength: TAG_BYTES * 8 },
    key,
    combined,
  );
  return new TextDecoder().decode(plainBuf);
}

describe("ClipSync PBKDF2-SHA256 + AES-256-GCM cryptography", () => {
  test("round-trips UTF-8 plaintext across Node crypto and Web Crypto", async () => {
    const passphrase = "vault-super-secret-passphrase-2026";
    const plaintext = "SELECT * FROM secrets WHERE key = '⌘🔐-clip-sync';";

    const encrypted = encryptNode(plaintext, passphrase);

    assert.equal(Buffer.from(encrypted.salt, "base64").length, SALT_BYTES);
    assert.equal(Buffer.from(encrypted.iv, "base64").length, IV_BYTES);
    assert.equal(Buffer.from(encrypted.tag, "base64").length, TAG_BYTES);
    assert.ok(!encrypted.ciphertext.includes("secrets"));

    const decryptedByNode = decryptNode(encrypted, passphrase);
    assert.equal(decryptedByNode, plaintext);

    const decryptedByWeb = await decryptWebCrypto(encrypted, passphrase);
    assert.equal(decryptedByWeb, plaintext);
  });

  test("detects ciphertext tampering, tag tampering, and wrong passphrase", () => {
    const passphrase = "correct-passphrase";
    const encrypted = encryptNode("export AWS_SECRET_ACCESS_KEY=topsecret", passphrase);

    // Wrong passphrase fails GCM authentication
    assert.throws(() => decryptNode(encrypted, "wrong-passphrase"));

    // Flip 1 bit in ciphertext
    const tamperedCipher = Buffer.from(encrypted.ciphertext, "base64");
    tamperedCipher[0] ^= 0x01;
    assert.throws(() =>
      decryptNode({ ...encrypted, ciphertext: tamperedCipher.toString("base64") }, passphrase),
    );

    // Flip 1 bit in auth tag
    const tamperedTag = Buffer.from(encrypted.tag, "base64");
    tamperedTag[0] ^= 0x80;
    assert.throws(() =>
      decryptNode({ ...encrypted, tag: tamperedTag.toString("base64") }, passphrase),
    );

    // Flip 1 bit in IV
    const tamperedIv = Buffer.from(encrypted.iv, "base64");
    tamperedIv[0] ^= 0x04;
    assert.throws(() =>
      decryptNode({ ...encrypted, iv: tamperedIv.toString("base64") }, passphrase),
    );
  });
});

describe("ClipSync zero-knowledge REST API & persistent store", () => {
  const TOKEN = "test-clipsync-bearer-token-987654";
  const PASSPHRASE = "local-only-e2ee-passphrase";
  let tempDir;
  let dataFile;
  let instance;
  let baseUrl;

  before(async () => {
    tempDir = await mkdtemp(path.join(os.tmpdir(), "clipsync-test-"));
    dataFile = path.join(tempDir, "clips.json");

    const store = new ClipStore(dataFile);
    await store.init();

    const webDir = path.resolve(__dirname, "..", "..", "web");
    instance = createClipSyncServer({
      store,
      token: TOKEN,
      webDir,
      rateLimitMax: 200,
    });

    await new Promise((resolve) => {
      instance.server.listen(0, "127.0.0.1", resolve);
    });
    const addr = instance.server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await instance.close();
    await rm(tempDir, { recursive: true, force: true });
  });

  test("GET /api/health returns service status without auth", async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, "ok");
    assert.equal(body.zeroKnowledge, true);
  });

  test("rejects unauthenticated or invalid Bearer token requests with 401", async () => {
    const noAuth = await fetch(`${baseUrl}/api/clips`);
    assert.equal(noAuth.status, 401);

    const wrongToken = await fetch(`${baseUrl}/api/clips`, {
      headers: { Authorization: "Bearer wrong-token-value" },
    });
    assert.equal(wrongToken.status, 401);

    const basicAuth = await fetch(`${baseUrl}/api/clips`, {
      headers: { Authorization: "Basic dXNlcjpwYXNz" },
    });
    assert.equal(basicAuth.status, 401);
  });

  test("rejects plaintext payloads to enforce zero-knowledge contract", async () => {
    const encrypted = encryptNode("hello", PASSPHRASE);
    const res = await fetch(`${baseUrl}/api/clips`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        ...encrypted,
        plaintext: "should-never-be-accepted",
        language: "text",
        pinned: false,
        device: "TestRunner",
      }),
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.match(body.message, /Zero-knowledge violation/i);
  });

  test("full CRUD lifecycle + zero-knowledge assertion on disk", async () => {
    const secretPlaintext = "SUPER_SECRET_PROD_DB_PASSWORD_DO_NOT_LEAK_94821";
    const encrypted = encryptNode(secretPlaintext, PASSPHRASE);

    // 1. POST /api/clips
    const createRes = await fetch(`${baseUrl}/api/clips`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        ...encrypted,
        language: "bash",
        pinned: false,
        device: "MacBook-Pro",
      }),
    });
    assert.equal(createRes.status, 201);
    const { clip } = await createRes.json();
    assert.ok(clip.id);
    assert.equal(clip.language, "bash");
    assert.equal(clip.pinned, false);
    assert.equal(clip.device, "MacBook-Pro");
    assert.equal(clip.ciphertext, encrypted.ciphertext);

    // Zero-knowledge assertion: raw JSON file on disk MUST NOT contain plaintext or passphrase
    const diskRaw = await readFile(dataFile, "utf8");
    assert.ok(!diskRaw.includes(secretPlaintext), "Plaintext leaked to disk!");
    assert.ok(!diskRaw.includes(PASSPHRASE), "Passphrase leaked to disk!");
    assert.ok(diskRaw.includes(encrypted.ciphertext), "Ciphertext should be persisted");

    // 2. GET /api/clips
    const listRes = await fetch(`${baseUrl}/api/clips`, {
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(listRes.status, 200);
    const { clips, count } = await listRes.json();
    assert.equal(count, 1);
    assert.equal(clips[0].id, clip.id);
    assert.equal(decryptNode(clips[0], PASSPHRASE), secretPlaintext);

    // 3. PATCH /api/clips/:id (pin & retag language)
    const patchRes = await fetch(`${baseUrl}/api/clips/${clip.id}`, {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ pinned: true, language: "swift" }),
    });
    assert.equal(patchRes.status, 200);
    const { clip: patched } = await patchRes.json();
    assert.equal(patched.pinned, true);
    assert.equal(patched.language, "swift");
    assert.equal(decryptNode(patched, PASSPHRASE), secretPlaintext);

    // 4. DELETE /api/clips/:id
    const delRes = await fetch(`${baseUrl}/api/clips/${clip.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(delRes.status, 200);
    const delBody = await delRes.json();
    assert.equal(delBody.deleted, true);

    // Verify deleted
    const afterDel = await fetch(`${baseUrl}/api/clips`, {
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
    const afterList = await afterDel.json();
    assert.equal(afterList.count, 0);
  });

  test("serves the Web Dashboard statically from /", async () => {
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.headers.get("content-type") ?? "", /text\/html/);
    const html = await htmlRes.text();
    assert.match(html, /ClipSync/);

    const jsRes = await fetch(`${baseUrl}/app.js`);
    assert.equal(jsRes.status, 200);
    assert.match(jsRes.headers.get("content-type") ?? "", /javascript/);
  });

  test("enforces per-IP rate limiting with 429", async () => {
    const rlDir = await mkdtemp(path.join(os.tmpdir(), "clipsync-rl-"));
    const rlStore = new ClipStore(path.join(rlDir, "clips.json"));
    await rlStore.init();

    const rlServer = createClipSyncServer({
      store: rlStore,
      token: TOKEN,
      rateLimitMax: 3,
      rateLimitWindowMs: 60_000,
    });

    await new Promise((resolve) => rlServer.server.listen(0, "127.0.0.1", resolve));
    const rlUrl = `http://127.0.0.1:${rlServer.server.address().port}`;

    try {
      for (let i = 0; i < 3; i += 1) {
        const res = await fetch(`${rlUrl}/api/health`);
        assert.equal(res.status, 200);
      }
      const blocked = await fetch(`${rlUrl}/api/health`);
      assert.equal(blocked.status, 429);
      assert.ok(blocked.headers.get("retry-after"));
    } finally {
      await rlServer.close();
      await rm(rlDir, { recursive: true, force: true });
    }
  });
});
