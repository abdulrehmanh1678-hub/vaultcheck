// Secure password and passphrase generator.
//
// All randomness comes from crypto.getRandomValues (a CSPRNG). We never use
// Math.random, and we avoid "modulo bias" with rejection sampling, so every
// character or word is exactly equally likely.

import { EFF_WORDLIST } from "./eff-wordlist.js";

export const CHARSETS = Object.freeze({
  lower: "abcdefghijklmnopqrstuvwxyz",
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits: "0123456789",
  symbols: "!@#$%^&*()-_=+[]{};:,.<>/?~",
});

const AMBIGUOUS = new Set([..."Il1O0o|`'\""]);

const defaultRandom = (array) => globalThis.crypto.getRandomValues(array);

/** Uniform random integer in [0, max) with no modulo bias. */
export function randomInt(max, getRandomValues = defaultRandom) {
  if (!Number.isInteger(max) || max <= 0 || max > 2 ** 32) throw new RangeError("max must be an integer in 1..2^32");
  const limit = Math.floor(2 ** 32 / max) * max; // largest multiple of max below 2^32
  const buffer = new Uint32Array(1);
  for (;;) {
    getRandomValues(buffer);
    if (buffer[0] < limit) return buffer[0] % max;
  }
}

/** Fisher-Yates shuffle using the secure random source. */
export function secureShuffle(items, getRandomValues = defaultRandom) {
  const out = [...items];
  for (let i = out.length - 1; i > 0; i--) {
    const j = randomInt(i + 1, getRandomValues);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

export function buildCharsets({ lower = true, upper = true, digits = true, symbols = true, excludeAmbiguous = false } = {}) {
  const chosen = Object.entries({ lower, upper, digits, symbols })
    .filter(([, on]) => on)
    .map(([name]) => [...CHARSETS[name]].filter((c) => !excludeAmbiguous || !AMBIGUOUS.has(c)).join(""));
  return chosen.filter((set) => set.length > 0);
}

/**
 * Random password with at least one character from every chosen set.
 * @returns {{ password: string, bits: number }}
 */
export function generatePassword(options = {}, getRandomValues = defaultRandom) {
  const length = options.length ?? 20;
  const sets = buildCharsets(options);
  if (sets.length === 0) throw new Error("Choose at least one type of character.");
  if (length < sets.length || length > 256) throw new RangeError(`Length must be between ${sets.length} and 256.`);

  const all = sets.join("");
  const chars = sets.map((set) => set[randomInt(set.length, getRandomValues)]);
  while (chars.length < length) chars.push(all[randomInt(all.length, getRandomValues)]);
  const password = secureShuffle(chars, getRandomValues).join("");
  return { password, bits: passwordEntropy(length, all.length) };
}

/** Entropy of a uniformly random password: length x log2(alphabet). */
export function passwordEntropy(length, alphabetSize) {
  return length * Math.log2(alphabetSize);
}

/**
 * Diceware-style passphrase from the EFF large wordlist.
 * @returns {{ passphrase: string, bits: number, words: string[] }}
 */
export function generatePassphrase(options = {}, getRandomValues = defaultRandom, wordlist = EFF_WORDLIST) {
  const count = options.words ?? 5;
  const separator = options.separator ?? "-";
  if (count < 3 || count > 20) throw new RangeError("Use between 3 and 20 words.");

  let words = Array.from({ length: count }, () => wordlist[randomInt(wordlist.length, getRandomValues)]);
  if (options.capitalize) words = words.map((w) => w[0].toUpperCase() + w.slice(1));
  let bits = passphraseEntropy(count, wordlist.length);
  if (options.includeNumber) {
    const index = randomInt(count, getRandomValues);
    words[index] = words[index] + randomInt(10, getRandomValues);
    bits += Math.log2(10) + Math.log2(count);
  }
  return { passphrase: words.join(separator), bits, words };
}

export function passphraseEntropy(words, listSize = EFF_WORDLIST.length) {
  return words * Math.log2(listSize);
}
