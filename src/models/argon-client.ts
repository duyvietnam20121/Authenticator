/**
 * Client for the Argon2 sandbox iframe (`view/argon.html`).
 *
 * Why this module exists
 * ----------------------
 * Previously every call site did its own
 * `window.addEventListener("message", ...)` and never removed the listener.
 * That caused three problems:
 *   1. Listeners leaked on every password check.
 *   2. ANY `message` event resolved the pending promise, so a hash response
 *      could be consumed by a verify request (and vice versa).
 *   3. If the sandbox failed, the promise never settled and the UI hung.
 *
 * Each request now gets its own private `MessageChannel`. The reply travels
 * only through that port, so nothing else on the page can observe or
 * confuse it, and the port is closed as soon as the request settles.
 */

import { ArgonParams } from "./argon-params";

// Stronger parameters take ~1s; leave plenty of headroom for slow devices.
const ARGON_TIMEOUT_MS = 60_000;

type ArgonRequest =
  | { action: "hash"; value: string; salt: string; params?: ArgonParams }
  | { action: "verify"; value: string; hash: string };

interface ArgonReply<T> {
  response?: T;
  error?: string;
}

function getSandboxWindow(): Window {
  const iframe = document.getElementById(
    "argon-sandbox"
  ) as HTMLIFrameElement | null;

  if (!iframe || !iframe.contentWindow) {
    throw new Error("argon-sandbox missing!");
  }

  return iframe.contentWindow;
}

function request<T>(message: ArgonRequest): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let sandbox: Window;
    try {
      sandbox = getSandboxWindow();
    } catch (error) {
      reject(error);
      return;
    }

    const channel = new MessageChannel();

    const timer = setTimeout(() => {
      channel.port1.close();
      reject(new Error("argon-sandbox did not respond in time"));
    }, ARGON_TIMEOUT_MS);

    channel.port1.onmessage = (event: MessageEvent<ArgonReply<T>>) => {
      clearTimeout(timer);
      channel.port1.close();

      const reply = event.data;
      if (!reply || typeof reply !== "object") {
        reject(new Error("argon-sandbox returned a malformed reply"));
      } else if (reply.error) {
        reject(new Error(reply.error));
      } else {
        resolve(reply.response as T);
      }
    };

    // Handshake. A sandboxed page has an opaque origin, so "*" is the only
    // usable targetOrigin for a window message. That is why this message
    // carries NO sensitive data: it only hands the sandbox its end of the
    // private channel. The target is our own iframe's contentWindow, not a
    // broadcast.
    sandbox.postMessage({ action: "connect" }, "*", [channel.port2]);

    // The request (password, salt, hash) goes through the private port, which
    // has no origin concept and is readable only by the two channel ends.
    // Messages sent before the sandbox starts listening are queued.
    channel.port1.postMessage(message);
  });
}

/**
 * Argon2id hash of `value` using `salt`. Returns the encoded hash string.
 * `params` defaults to the legacy parameters in the sandbox; pass a key's
 * parameters (see getKeyArgonParams) when deriving that key's secret.
 */
export function argonHash(
  value: string,
  salt: string,
  params?: ArgonParams
): Promise<string> {
  return request<string>({ action: "hash", value, salt, params });
}

/** Verifies `value` against an encoded Argon2 `hash`. */
export function argonVerify(value: string, hash: string): Promise<boolean> {
  return request<boolean>({ action: "verify", value, hash });
}

/**
 * Extracts the raw hash segment from an encoded Argon2 string.
 * Format: $argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>
 * https://passlib.readthedocs.io/en/stable/lib/passlib.hash.argon2.html#format-algorithm
 */
export function getRawArgonHash(encoded: string | undefined): string {
  const raw = encoded?.split("$")[5];
  if (!raw) {
    throw new Error("argon2 did not return a hash!");
  }
  return raw;
}
