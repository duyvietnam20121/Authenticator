import argon2 from "argon2-browser";
import {
  LEGACY_ARGON_PARAMS,
  isValidArgonParams,
  parseEncodedArgonParams,
  ArgonParams,
} from "./models/argon-params";

/**
 * Runs inside the sandboxed iframe.
 *
 * Protocol (see models/argon-client.ts):
 *  1. The embedding extension page sends ONE window message,
 *     `{ action: "connect" }`, carrying a private MessagePort. It contains no
 *     secrets: a sandboxed page has an opaque origin, so that message has to
 *     be posted with targetOrigin "*", and nothing sensitive may travel in it.
 *  2. The password, salt and hashes are sent through the port, which has no
 *     origin concept and can only be read by the two ends of the channel.
 *  3. The reply goes back through the same port, which is then closed.
 */
window.addEventListener("message", (event) => {
  // Only the extension page that embeds this sandbox may talk to us.
  if (event.source !== window.parent) {
    return;
  }

  const port = event.ports[0];
  const handshake = event.data;
  if (!port || !handshake || handshake.action !== "connect") {
    // Requests (which carry secrets) are never accepted as window messages.
    return;
  }

  port.onmessage = (portEvent: MessageEvent) =>
    handleRequest(portEvent.data, port);
});

// Untrusted: arrives over the port, so every field is validated before use.
interface RawRequest {
  action?: unknown;
  value?: unknown;
  salt?: unknown;
  hash?: unknown;
  params?: unknown;
}

function handleRequest(message: unknown, port: MessagePort) {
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

  const request = message as RawRequest;

  switch (request.action) {
    case "hash": {
      if (
        typeof request.value !== "string" ||
        typeof request.salt !== "string"
      ) {
        fail("invalid hash request");
        return;
      }
      // Omitted params = legacy parameters (e.g. hashing a key's hash).
      const params: unknown =
        request.params === undefined
          ? { ...LEGACY_ARGON_PARAMS }
          : request.params;
      if (!isValidArgonParams(params)) {
        fail("argon2 parameters out of range");
        return;
      }
      Argon.hash(request.value, request.salt, params)
        .then((hash) => reply({ response: hash }))
        .catch(fail);
      break;
    }

    case "verify":
      if (
        typeof request.value !== "string" ||
        typeof request.hash !== "string"
      ) {
        fail("invalid verify request");
        return;
      }
      // verify() trusts the cost parameters embedded in the encoded hash,
      // which may come from an untrusted backup file. Bound them first.
      if (!parseEncodedArgonParams(request.hash)) {
        reply({ response: false });
        return;
      }
      Argon.compareHash(request.hash, request.value)
        .then((result) => reply({ response: result }))
        .catch(fail);
      break;

    default:
      fail("unknown action");
      break;
  }
}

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
