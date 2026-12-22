// Breach check with Have I Been Pwned's Pwned Passwords range API.
//
// k-anonymity: we hash the password with SHA-1 in the browser and send only
// the first 5 hex characters of the hash. The API answers with every hash
// suffix that shares that prefix (hundreds of them), and we look for ours
// locally. The service never sees the password or its full hash, so it
// cannot tell which of those hundreds of passwords you were checking.
//
// We also ask for padded responses, so the size of the reply does not hint
// at the prefix either. Padding rows have a count of 0 and are ignored.

export const RANGE_API = "https://api.pwnedpasswords.com/range/";

const toHex = (buffer) =>
  [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();

/** SHA-1 of a UTF-8 string, upper-case hex, using the Web Crypto API. */
export async function sha1Hex(text, subtle = globalThis.crypto?.subtle) {
  if (!subtle) throw new Error("This browser does not support the Web Crypto API.");
  const digest = await subtle.digest("SHA-1", new TextEncoder().encode(text));
  return toHex(digest);
}

/** Split a 40-character SHA-1 hex string into the part we send and the part we keep. */
export function splitHash(hashHex) {
  const hash = hashHex.toUpperCase();
  if (!/^[0-9A-F]{40}$/.test(hash)) throw new Error("Expected a 40-character SHA-1 hex string.");
  return { prefix: hash.slice(0, 5), suffix: hash.slice(5) };
}

/**
 * Find our suffix in a range response ("SUFFIX:COUNT" per line).
 * Returns how many times the password appears in known breaches (0 if none).
 */
export function findSuffixCount(responseText, suffix) {
  const target = suffix.toUpperCase();
  for (const rawLine of responseText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const [lineSuffix, count] = line.split(":");
    if (lineSuffix?.toUpperCase() === target) {
      const n = Number.parseInt(count, 10);
      return Number.isFinite(n) && n > 0 ? n : 0;
    }
  }
  return 0;
}

/**
 * Check a password against Pwned Passwords.
 * @returns {Promise<{count: number, prefix: string, rangeSize: number}>}
 */
export async function checkPwned(password, { fetchImpl = globalThis.fetch, signal } = {}) {
  if (!password) throw new Error("Enter a password to check.");
  const { prefix, suffix } = splitHash(await sha1Hex(password));
  const response = await fetchImpl(RANGE_API + prefix, {
    headers: { "Add-Padding": "true" },
    referrerPolicy: "no-referrer",
    cache: "no-store",
    signal,
  });
  if (!response.ok) {
    throw new Error(`The breach service answered with an error (HTTP ${response.status}). Please try again.`);
  }
  const text = await response.text();
  const rangeSize = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().endsWith(":0")).length;
  return { count: findSuffixCount(text, suffix), prefix, rangeSize };
}
