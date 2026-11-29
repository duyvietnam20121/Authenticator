/**
 * Argon2id cost parameters, stored per encryption `Key`.
 *
 * Why per key: the encryption key is derived as Argon2id(password, key.salt).
 * Those parameters used to be hard-coded and NOT stored, so raising them
 * would have made every existing vault undecryptable. Each Key now records
 * the parameters it was derived with; a Key without an `argon` field was
 * created before this change and uses LEGACY_ARGON_PARAMS, so existing
 * vaults keep working unchanged.
 *
 * This module is intentionally free of DOM/extension APIs so it can be used
 * from the sandboxed argon page, extension pages and unit tests alike.
 */

export interface ArgonParams {
  /** Number of passes (Argon2 "t"). */
  time: number;
  /** Memory in KiB (Argon2 "m"). */
  mem: number;
  /** Degree of parallelism / lanes (Argon2 "p"). */
  parallelism: number;
}

/** Parameters every Key created before per-key parameters used. NEVER change. */
export const LEGACY_ARGON_PARAMS: Readonly<ArgonParams> = Object.freeze({
  time: 2,
  mem: 1024 * 19,
  parallelism: 1,
});

/**
 * Parameters for newly created keys: 64 MiB, 3 passes (~3.4x the memory and
 * 1.5x the passes of the legacy setting; about 0.6s on a desktop in wasm).
 */
export const STRONG_ARGON_PARAMS: Readonly<ArgonParams> = Object.freeze({
  time: 3,
  mem: 1024 * 64,
  parallelism: 1,
});

// Keys and hashes can come from untrusted backup files. Without upper bounds
// a crafted file could request gigabytes of memory and crash the popup.
const LIMITS = {
  time: { min: 1, max: 10 },
  mem: { min: 8 * 1024, max: 256 * 1024 },
  parallelism: { min: 1, max: 4 },
};

function inRange(value: unknown, min: number, max: number): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= min &&
    value <= max
  );
}

export function isValidArgonParams(value: unknown): value is ArgonParams {
  if (!value || typeof value !== "object") {
    return false;
  }
  const params = value as Record<string, unknown>;
  return (
    inRange(params.time, LIMITS.time.min, LIMITS.time.max) &&
    inRange(params.mem, LIMITS.mem.min, LIMITS.mem.max) &&
    inRange(params.parallelism, LIMITS.parallelism.min, LIMITS.parallelism.max)
  );
}

/**
 * Parameters to derive a key's encryption secret with. A missing `argon`
 * field means a pre-existing key (legacy parameters). A present but invalid
 * one throws rather than silently falling back, so a tampered key can never
 * downgrade to weaker parameters.
 */
export function getKeyArgonParams(key: { argon?: unknown }): ArgonParams {
  if (key.argon === undefined) {
    return { ...LEGACY_ARGON_PARAMS };
  }
  if (!isValidArgonParams(key.argon)) {
    throw new Error("Key has invalid argon2 parameters");
  }
  const { time, mem, parallelism } = key.argon;
  return { time, mem, parallelism };
}

/**
 * Reads and validates the parameters embedded in an encoded Argon2id hash
 * ("$argon2id$v=19$m=..,t=..,p=..$salt$hash"). Returns null for anything
 * that is not a well-formed argon2id hash within the allowed bounds.
 */
export function parseEncodedArgonParams(encoded: unknown): ArgonParams | null {
  if (typeof encoded !== "string") {
    return null;
  }
  const match = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$/.exec(encoded);
  if (!match) {
    return null;
  }
  const params = {
    mem: Number(match[1]),
    time: Number(match[2]),
    parallelism: Number(match[3]),
  };
  return isValidArgonParams(params) ? params : null;
}
