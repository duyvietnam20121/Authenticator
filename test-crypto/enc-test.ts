/* eslint-disable */
import * as assert from "assert";
import * as nodeCrypto from "crypto";
import * as CryptoJS from "crypto-js";
import {
  Encryption, encryptString, decryptString, isLegacyCiphertext,
} from "../src/models/encryption";
import {
  LEGACY_ARGON_PARAMS, STRONG_ARGON_PARAMS, isValidArgonParams,
  getKeyArgonParams, parseEncodedArgonParams,
} from "../src/models/argon-params";
import { OTPEntry, OTPType, needsCiphertextUpgrade } from "../src/models/otp";

let passed = 0;
const ok = (name: string, fn: () => void) => { fn(); passed++; console.log("OK  " + name); };

const PASS = "c2VjcmV0LWFyZ29uLW91dHB1dC00My1jaGFycy1sb25nLWV4YW1wbGU";
const KEY_ID = "11111111-2222-4333-8444-555555555555";
const JSON_DATA = JSON.stringify({ dataType: "OTPStorage", hash: "h", issuer: "Gõogle ✓", secret: "JBSWY3DPEHPK3PXP" });

ok("GCM round trip (unicode)", () => {
  const c = encryptString(JSON_DATA, PASS, KEY_ID);
  assert.ok(c.startsWith("gcm1:") && !isLegacyCiphertext(c));
  assert.strictEqual(decryptString(c, PASS, KEY_ID), JSON_DATA);
});

ok("fresh random nonce each time", () => {
  const set = new Set(Array.from({ length: 200 }, () => encryptString("x", PASS, KEY_ID)));
  assert.strictEqual(set.size, 200);
});

ok("wrong passphrase / wrong key id are rejected", () => {
  const c = encryptString(JSON_DATA, PASS, KEY_ID);
  assert.strictEqual(decryptString(c, PASS + "x", KEY_ID), null);
  assert.strictEqual(decryptString(c, PASS, "99999999-2222-4333-8444-555555555555"), null);
});

// Buffer values are typed `any` here: the old @types/node and the newer
// generic Uint8Array typings disagree, which only matters for type-checking.
ok("every single flipped bit region is detected (nonce, body, tag)", () => {
  const c: any = encryptString(JSON_DATA, PASS, KEY_ID);
  const raw: any = Buffer.from(c.slice(5), "base64");
  let detected = 0;
  for (let i = 0; i < raw.length; i++) {
    const t: any = Buffer.from(raw); t[i] ^= 0x01;
    assert.strictEqual(decryptString("gcm1:" + t.toString("base64"), PASS, KEY_ID), null, "byte " + i);
    detected++;
  }
  assert.strictEqual(decryptString("gcm1:" + raw.subarray(0, raw.length - 1).toString("base64"), PASS, KEY_ID), null);
  assert.strictEqual(decryptString("gcm1:", PASS, KEY_ID), null);
  assert.strictEqual(decryptString("gcm1:!!!notbase64!!!", PASS, KEY_ID), null);
  console.log("    flipped " + detected + " distinct bytes, all rejected");
});

ok("legacy CryptoJS ciphertext (exactly as the old code wrote it) still decrypts", () => {
  const legacy = CryptoJS.AES.encrypt(JSON_DATA, PASS).toString();
  assert.ok(isLegacyCiphertext(legacy) && legacy.startsWith("U2FsdGVkX1"));
  assert.strictEqual(decryptString(legacy, PASS, KEY_ID), JSON_DATA);
  assert.strictEqual(decryptString(legacy, PASS + "x", KEY_ID), null);
});

ok("interop with node:crypto AES-256-GCM (both directions)", () => {
  const key: any = nodeCrypto.createHmac("sha256", PASS).update("authenticator:aes-256-gcm:v1\x01").digest();
  const aad: any = Buffer.from("authenticator:entry:v1|" + KEY_ID);
  // ours -> node
  const c: any = Buffer.from(encryptString(JSON_DATA, PASS, KEY_ID).slice(5), "base64");
  const d: any = nodeCrypto.createDecipheriv("aes-256-gcm", key, c.subarray(0, 12));
  d.setAAD(aad); d.setAuthTag(c.subarray(c.length - 16));
  assert.strictEqual(Buffer.concat([d.update(c.subarray(12, c.length - 16)), d.final()]).toString("utf8"), JSON_DATA);
  // node -> ours
  const nonce: any = nodeCrypto.randomBytes(12);
  const e: any = nodeCrypto.createCipheriv("aes-256-gcm", key, nonce); e.setAAD(aad);
  const body: any = Buffer.concat([e.update(JSON_DATA, "utf8"), e.final()]);
  const blob: any = Buffer.concat([nonce, body, e.getAuthTag()]).toString("base64");
  assert.strictEqual(decryptString("gcm1:" + blob, PASS, KEY_ID), JSON_DATA);
});

ok("Encryption class: write GCM, read GCM; empty passphrase = no encryption", () => {
  const enc = new Encryption(PASS, KEY_ID);
  const stored = enc.getEncryptedString(JSON_DATA);
  assert.ok(stored.startsWith("gcm1:"));
  const out = enc.decryptEncSecret({ encData: stored } as any);
  assert.strictEqual(out.issuer, "Gõogle ✓");
  assert.strictEqual(new Encryption("", "").getEncryptedString(JSON_DATA), JSON_DATA);
  assert.strictEqual(new Encryption(PASS, "other-id").decryptEncSecret({ encData: stored } as any), null);
});

ok("entries stored in legacy format are flagged for re-save, GCM ones are not", () => {
  const mk = (encData: string, hash: string) => new OTPEntry({
    type: OTPType.totp, index: 0, issuer: "", account: "", encrypted: true,
    hash, keyId: KEY_ID, encData,
  } as any);
  const enc = new Encryption(PASS, KEY_ID);
  const legacyEntry = mk(CryptoJS.AES.encrypt(JSON_DATA, PASS).toString(), "h");
  legacyEntry.applyEncryption(enc);
  assert.strictEqual(legacyEntry.secret, "JBSWY3DPEHPK3PXP");
  assert.strictEqual(needsCiphertextUpgrade(legacyEntry), true);
  const gcmEntry = mk(enc.getEncryptedString(JSON_DATA), "h");
  gcmEntry.applyEncryption(enc);
  assert.strictEqual(gcmEntry.secret, "JBSWY3DPEHPK3PXP");
  assert.strictEqual(needsCiphertextUpgrade(gcmEntry), false);
});

ok("argon params: legacy defaults are exactly the old hard-coded values", () => {
  assert.deepStrictEqual({ ...LEGACY_ARGON_PARAMS }, { time: 2, mem: 19456, parallelism: 1 });
  assert.deepStrictEqual(getKeyArgonParams({}), { time: 2, mem: 19456, parallelism: 1 });
  assert.deepStrictEqual(getKeyArgonParams({ argon: { ...STRONG_ARGON_PARAMS } }), { time: 3, mem: 65536, parallelism: 1 });
});

ok("argon params: out-of-range / malformed values are rejected, never downgraded", () => {
  const bad: any[] = [
    { time: 0, mem: 65536, parallelism: 1 }, { time: 3, mem: 4194304, parallelism: 1 },
    { time: 3, mem: 65536, parallelism: 99 }, { time: 3, mem: 1, parallelism: 1 },
    { time: 3.5, mem: 65536, parallelism: 1 }, { time: "3", mem: 65536, parallelism: 1 },
    null, 5, "x", [], {},
  ];
  for (const b of bad) {
    assert.strictEqual(isValidArgonParams(b), false, JSON.stringify(b));
    assert.throws(() => getKeyArgonParams({ argon: b }), /invalid argon2/);
  }
});

ok("encoded-hash parameter parsing bounds untrusted hashes", () => {
  assert.deepStrictEqual(parseEncodedArgonParams("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA"), { mem: 19456, time: 2, parallelism: 1 });
  assert.strictEqual(parseEncodedArgonParams("$argon2id$v=19$m=4194304,t=2,p=1$c2FsdA$aGFzaA"), null);
  assert.strictEqual(parseEncodedArgonParams("$argon2i$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA"), null);
  assert.strictEqual(parseEncodedArgonParams("garbage"), null);
  assert.strictEqual(parseEncodedArgonParams(undefined), null);
});

console.log("\nALL " + passed + " TESTS PASSED");
