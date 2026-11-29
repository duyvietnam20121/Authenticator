import argon2 from "argon2-browser";
import {
  LEGACY_ARGON_PARAMS,
  isValidArgonParams,
  parseEncodedArgonParams,
  ArgonParams,
} from "./models/argon-params";

/**
 * Runs inside the sandboxed iframe. Requests arrive from the embedding
 * extension page together with a private MessagePort; replies go back
 * through that port only (see models/argon-client.ts).
 */
window.addEventListener("message", (event) => {
  // Only the extension page that embeds this sandbox may talk to us.
  if (event.source !== window.parent) {
    return;
  }

  const port = event.ports[0];
  if (!port) {
    return;
  }

  const message = event.data;
  const reply = (payload: { response?: unknown; error?: string }) => {
    port.postMessage(payload);
    port.close();
  };
  const fail = (error: unknown) =>
    reply({ error: error instanceof Error ? error.message : String(error) });

  if (!message || typeof message !== "object") {
    fail("invalid request");
    return;
  }

  switch (message.action) {
    case "hash": {
      if (
        typeof message.value !== "string" ||
        typeof message.salt !== "string"
      ) {
        fail("invalid hash request");
        return;
      }
      // Omitted params = legacy parameters (e.g. hashing a key's hash).
      const params: ArgonParams | undefined =
        message.params === undefined
          ? { ...LEGACY_ARGON_PARAMS }
          : message.params;
      if (!isValidArgonParams(params)) {
        fail("argon2 parameters out of range");
        return;
      }
      Argon.hash(message.value, message.salt, params)
        .then((hash) => reply({ response: hash }))
        .catch(fail);
      break;
    }

    case "verify":
      if (
        typeof message.value !== "string" ||
        typeof message.hash !== "string"
      ) {
        fail("invalid verify request");
        return;
      }
      // verify() trusts the cost parameters embedded in the encoded hash,
      // which may come from an untrusted backup file. Bound them first.
      if (!parseEncodedArgonParams(message.hash)) {
        reply({ response: false });
        return;
      }
      Argon.compareHash(message.hash, message.value)
        .then((result) => reply({ response: result }))
        .catch(fail);
      break;

    default:
      fail("unknown action");
      break;
  }
});

class Argon {
  static async hash(
    value: string,
    salt: string | Uint8Array,
    params: ArgonParams
  ) {
    const hash = await argon2.hash({
      pass: value,
      salt: salt,
      time: params.time,
      mem: params.mem,
      parallelism: params.parallelism,
      hashLen: 32,
      type: argon2.ArgonType.Argon2id,
    });

    return hash.encoded;
  }

  static compareHash(hash: string, value: string) {
    return new Promise((resolve: (value: boolean) => void) => {
      argon2
        .verify({
          pass: value,
          encoded: hash,
        })
        .then(() => resolve(true))
        .catch((e: { message: string; code: number }) => {
          console.error("Error decoding hash", e);
          resolve(false);
        });
    });
  }
}
