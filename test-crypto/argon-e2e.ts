/* eslint-disable */
declare const require: any;
import * as assert from "assert";
import * as CryptoJS from "crypto-js";

// ---- minimal browser shims: the sandbox page and its embedding parent
const PARENT = { name: "parent" };
let sandboxHandler: any;
const windowMessages: any[] = []; // everything posted with targetOrigin "*"
(globalThis as any).window = {
  parent: PARENT,
  addEventListener: (type: string, fn: any) => { if (type === "message") sandboxHandler = fn; },
  atob: (s: string) => Buffer.from(s, "base64").toString("binary"),
  btoa: (s: string) => Buffer.from(s, "binary").toString("base64"),
};
(globalThis as any).document = {
  getElementById: (id: string) => id === "argon-sandbox" ? {
    contentWindow: { postMessage: (message: any, _o: string, ports: any[]) => {
      windowMessages.push(message);
      setImmediate(() => sandboxHandler({ source: PARENT, data: message, ports }));
    } },
  } : null,
};
require("../src/argon"); // registers the sandbox listener
const argon2 = require("argon2-browser");
const { argonHash, argonVerify, getRawArgonHash } = require("../src/models/argon-client");
const P = require("../src/models/argon-params");
const { encryptString, decryptString } = require("../src/models/encryption");

const raw = (encoded: string) => encoded.split("$")[5];
let passed = 0;
const ok = async (name: string, fn: () => Promise<void>) => { const t = Date.now(); await fn(); passed++; console.log("OK  " + name + "  (" + (Date.now() - t) + " ms)"); };
const SALT = "9c1b7e0a33d84f5e8a2b6d4c1f0e7a59";

(async () => {
  await ok("REGRESSION: default/legacy derivation == the old hard-coded call, byte for byte", async () => {
    const reference = await argon2.hash({ pass: "hunter2", salt: SALT, time: 2, mem: 19456, parallelism: 1, hashLen: 32, type: argon2.ArgonType.Argon2id });
    const viaDefault = await argonHash("hunter2", SALT);               // what old callers (no params) now do
    const viaLegacy = await argonHash("hunter2", SALT, { ...P.LEGACY_ARGON_PARAMS });
    const viaKey = await argonHash("hunter2", SALT, P.getKeyArgonParams({})); // key without `argon`
    assert.strictEqual(viaDefault, reference.encoded);
    assert.strictEqual(viaLegacy, reference.encoded);
    assert.strictEqual(viaKey, reference.encoded);
  });

  await ok("strong parameters produce a different, correct Argon2id hash", async () => {
    const reference = await argon2.hash({ pass: "hunter2", salt: SALT, time: 3, mem: 65536, parallelism: 1, hashLen: 32, type: argon2.ArgonType.Argon2id });
    const strong = await argonHash("hunter2", SALT, { ...P.STRONG_ARGON_PARAMS });
    assert.strictEqual(strong, reference.encoded);
    assert.ok(strong.includes("m=65536,t=3,p=1"));
    assert.notStrictEqual(raw(strong), raw(await argonHash("hunter2", SALT)));
  });

  await ok("verify: correct / wrong password", async () => {
    const h = await argonHash("secret-derived-key", SALT);
    assert.strictEqual(await argonVerify("secret-derived-key", h), true);
    assert.strictEqual(await argonVerify("other", h), false);
  });

  await ok("verify: hostile hash asking for 4 GiB is refused instantly (no allocation)", async () => {
    const evil = "$argon2id$v=19$m=4194304,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";
    const t = Date.now();
    assert.strictEqual(await argonVerify("x", evil), false);
    assert.ok(Date.now() - t < 500);
  });

  await ok("sandbox rejects out-of-range params sent directly", async () => {
    await assert.rejects(argonHash("x", SALT, { time: 3, mem: 4194304, parallelism: 1 }), /out of range/);
    await assert.rejects(argonHash("x", SALT, { time: 0, mem: 65536, parallelism: 1 } as any), /out of range/);
  });

  await ok("sandbox ignores messages that do not come from its parent", async () => {
    let answered = false;
    const ch = new (globalThis as any).MessageChannel();
    ch.port1.onmessage = () => { answered = true; };
    sandboxHandler({ source: { name: "intruder" }, data: { action: "hash", value: "x", salt: SALT }, ports: [ch.port2] });
    await new Promise((r) => setTimeout(r, 300));
    ch.port1.close(); ch.port2.close();
    assert.strictEqual(answered, false);
  });

  await ok("no secret ever travels in a window message (only a bare handshake does)", async () => {
    windowMessages.length = 0;
    const pw = "S3cret-PW-d1stinct-4711", salt = "d1stinct-salt-0123456789abcdef";
    const h = await argonHash(pw, salt);
    await argonVerify(pw, h);
    assert.ok(windowMessages.length >= 2);
    for (const m of windowMessages) {
      assert.deepStrictEqual(m, { action: "connect" });
      const text = JSON.stringify(m);
      assert.ok(!text.includes(pw) && !text.includes(salt) && !text.includes(h));
    }
  });

  await ok("a request sent as a plain window message (secrets in the clear) is refused", async () => {
    let answered = false;
    const ch = new (globalThis as any).MessageChannel();
    ch.port1.onmessage = () => { answered = true; };
    // the legitimate parent, but using the OLD protocol: request inside the window message
    sandboxHandler({ source: PARENT, data: { action: "hash", value: "x", salt: SALT }, ports: [ch.port2] });
    await new Promise((r) => setTimeout(r, 300));
    ch.port1.close(); ch.port2.close();
    assert.strictEqual(answered, false);
  });

  await ok("NEW vault lifecycle: create strong key -> store -> unlock -> decrypt (GCM)", async () => {
    const password = "correct horse battery staple";
    // --- what changePassphrase does
    const rawSaltedHash = await argonHash(password, SALT, { ...P.STRONG_ARGON_PARAMS });
    const salt = SALT, saltedHash = raw(rawSaltedHash);
    const hashOfHash = await argonHash(saltedHash, "0123456789abcdef0123456789abcdef");
    const key = { dataType: "Key", id: "k-new", salt, hash: hashOfHash, argon: { ...P.STRONG_ARGON_PARAMS }, version: 3 };
    const stored = encryptString(JSON.stringify({ secret: "JBSWY3DPEHPK3PXP" }), saltedHash, key.id);
    // --- what the login loop does (key round-trips through JSON storage)
    const k = JSON.parse(JSON.stringify(key));
    const possible = getRawArgonHash(await argonHash(password, k.salt, P.getKeyArgonParams(k)));
    assert.strictEqual(await argonVerify(possible, k.hash), true);
    assert.deepStrictEqual(JSON.parse(decryptString(stored, possible, k.id)), { secret: "JBSWY3DPEHPK3PXP" });
    // wrong password must fail verification
    const wrong = getRawArgonHash(await argonHash("wrong", k.salt, P.getKeyArgonParams(k)));
    assert.strictEqual(await argonVerify(wrong, k.hash), false);
  });

  await ok("OLD vault (no `argon` on key, CryptoJS data) still unlocks and decrypts", async () => {
    const password = "old password";
    // --- build the vault exactly as the ORIGINAL code did (baseline constants, CryptoJS)
    const ref = await argon2.hash({ pass: password, salt: SALT, time: 2, mem: 19456, parallelism: 1, hashLen: 32, type: argon2.ArgonType.Argon2id });
    const oldSaltedHash = raw(ref.encoded);
    const oldHashOfHash = (await argon2.hash({ pass: oldSaltedHash, salt: "abcdef0123456789", time: 2, mem: 19456, parallelism: 1, hashLen: 32, type: argon2.ArgonType.Argon2id })).encoded;
    const oldKey = { dataType: "Key", id: "k-old", salt: SALT, hash: oldHashOfHash, version: 3 }; // NOTE: no argon field
    const oldStored = CryptoJS.AES.encrypt(JSON.stringify({ secret: "KRSXG5CTMVRXEZLU" }), oldSaltedHash).toString();
    // --- new code unlocking it
    const k = JSON.parse(JSON.stringify(oldKey));
    const possible = getRawArgonHash(await argonHash(password, k.salt, P.getKeyArgonParams(k)));
    assert.strictEqual(await argonVerify(possible, k.hash), true);
    assert.deepStrictEqual(JSON.parse(decryptString(oldStored, possible, k.id)), { secret: "KRSXG5CTMVRXEZLU" });
    // ...and the upgrade writes GCM which also opens
    const upgraded = encryptString(decryptString(oldStored, possible, k.id)!, possible, k.id);
    assert.ok(upgraded.startsWith("gcm1:"));
    assert.deepStrictEqual(JSON.parse(decryptString(upgraded, possible, k.id)), { secret: "KRSXG5CTMVRXEZLU" });
  });

  console.log("\nALL " + passed + " E2E TESTS PASSED");
  process.exit(0);
})().catch((e) => { console.error("FAIL:", e); process.exit(1); });
