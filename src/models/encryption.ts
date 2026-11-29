import * as CryptoJS from "crypto-js";
import { gcm } from "@noble/ciphers/aes.js";
import { randomBytes } from "@noble/ciphers/utils.js";

/**
 * Authenticated encryption for stored entry data.
 *
 * New format ("gcm1:" + base64(nonce[12] || ciphertext || tag[16])):
 *   AES-256-GCM, random 96-bit nonce per message, key derived from the
 *   passphrase with a labelled HMAC-SHA256 (domain separation, so the raw
 *   Argon2 output is never used directly as an AES key), and the encryption
 *   key id bound as additional authenticated data. Tampering with the
 *   ciphertext, nonce or key id makes decryption fail instead of returning
 *   garbage.
 *
 * Legacy format (CryptoJS passphrase mode: AES-256-CBC, EVP_BytesToKey/MD5, no
 * integrity check) is still READ so existing vaults and backups keep working,
 * but nothing is written in it any more. The two are told apart by prefix:
 * CryptoJS output is base64 starting with "U2FsdGVkX1" and can never contain
 * the ":" in "gcm1:".
 *
 * GCM is used through @noble/ciphers (synchronous) because the rest of the
 * app (Vuex mutations, EncryptionInterface) is synchronous and WebCrypto is
 * async-only.
 */
const GCM_PREFIX = "gcm1:";
const GCM_NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;
const KDF_LABEL = "authenticator:aes-256-gcm:v1";
const AAD_LABEL = "authenticator:entry:v1|";

const utf8 = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

function wordArrayToBytes(words: CryptoJS.lib.WordArray): Uint8Array {
  const bytes = new Uint8Array(words.sigBytes);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = (words.words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
  }
  return bytes;
}

// HKDF-Expand with a single block: the passphrase is already a uniformly
// random 256-bit Argon2 output, so extract is unnecessary.
function deriveAesKey(passphrase: string): Uint8Array {
  return wordArrayToBytes(CryptoJS.HmacSHA256(KDF_LABEL + "\x01", passphrase));
}

function additionalData(keyId: string): Uint8Array {
  return utf8.encode(AAD_LABEL + keyId);
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function fromBase64(text: string): Uint8Array {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** True if `data` is in the old unauthenticated CryptoJS format. */
export function isLegacyCiphertext(data: string): boolean {
  return !data.startsWith(GCM_PREFIX);
}

export function encryptString(
  plaintext: string,
  passphrase: string,
  keyId: string
): string {
  const key = deriveAesKey(passphrase);
  try {
    const nonce = randomBytes(GCM_NONCE_BYTES);
    const sealed = gcm(key, nonce, additionalData(keyId)).encrypt(
      utf8.encode(plaintext)
    );
    const out = new Uint8Array(nonce.length + sealed.length);
    out.set(nonce, 0);
    out.set(sealed, nonce.length);
    return GCM_PREFIX + toBase64(out);
  } finally {
    key.fill(0);
  }
}

/**
 * Decrypts either format. Returns null on a wrong key, a modified message or
 * malformed input; never throws.
 */
export function decryptString(
  data: string,
  passphrase: string,
  keyId: string
): string | null {
  try {
    if (data.startsWith(GCM_PREFIX)) {
      const bytes = fromBase64(data.slice(GCM_PREFIX.length));
      if (bytes.length < GCM_NONCE_BYTES + GCM_TAG_BYTES) {
        return null;
      }
      const key = deriveAesKey(passphrase);
      try {
        const plain = gcm(
          key,
          bytes.subarray(0, GCM_NONCE_BYTES),
          additionalData(keyId)
        ).decrypt(bytes.subarray(GCM_NONCE_BYTES));
        return utf8Decoder.decode(plain);
      } finally {
        key.fill(0);
      }
    }

    const legacy = CryptoJS.AES.decrypt(data, passphrase).toString(
      CryptoJS.enc.Utf8
    );
    return legacy ? legacy : null;
  } catch (error) {
    return null;
  }
}

export class Encryption implements EncryptionInterface {
  private password: string;
  private keyId: string;

  constructor(hash: string, keyId: string) {
    this.password = hash;
    this.keyId = keyId;
  }

  getEncryptedString(data: string): string {
    if (!this.password) {
      return data;
    } else {
      return encryptString(data, this.password, this.keyId);
    }
  }

  decryptSecretString(secret: string) {
    try {
      const decryptedSecret = CryptoJS.AES.decrypt(
        secret,
        this.password
      ).toString(CryptoJS.enc.Utf8);

      if (!decryptedSecret) {
        return null;
      }

      if (decryptedSecret.length < 8) {
        return null;
      }

      if (
        !/^[a-z2-7]+=*$/i.test(decryptedSecret) &&
        !/^[0-9a-f]+$/i.test(decryptedSecret) &&
        !/^blz-/.test(decryptedSecret) &&
        !/^bliz-/.test(decryptedSecret) &&
        !/^stm-/.test(decryptedSecret)
      ) {
        return null;
      }

      return decryptedSecret;
    } catch (error) {
      return null;
    }
  }

  decryptEncSecret(entry: OTPEntryInterface) {
    try {
      if (!entry.encData) {
        return null;
      }

      const decryptedData = decryptString(
        entry.encData,
        this.password,
        this.keyId
      );

      if (!decryptedData) {
        return null;
      }

      return JSON.parse(decryptedData);
    } catch (error) {
      return null;
    }
  }

  getEncryptionStatus(): boolean {
    return this.password ? true : false;
  }

  updateEncryptionPassword(password: string) {
    this.password = password;
  }

  setEncryptionKeyId(id: string): void {
    this.keyId = id;
  }

  getEncryptionKeyId(): string {
    return this.keyId;
  }
}
