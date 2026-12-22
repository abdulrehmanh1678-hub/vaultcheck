// VaultCheck scoring engine.
//
// The scorer works in "bits of entropy": log2 of the number of guesses an
// attacker who knows common password habits would need. A naive estimate
// (length x log2(character pool)) badly overrates passwords like
// "P@ssw0rd2024!", so we look for patterns first and charge each one only
// what it really costs an attacker to guess, then fill the gaps with
// brute force. A small dynamic program picks the cheapest way to explain
// the whole password, which is what a smart attacker would do too.
//
// Everything here is pure and synchronous so it can run on every keystroke
// and be unit tested in Node.

import { COMMON_PASSWORDS, COMMON_WORDS } from "./common-passwords.js";
import { EFF_WORDLIST } from "./eff-wordlist.js";

const log2 = (x) => Math.log2(x);

// ---------------------------------------------------------------------------
// Character classes
// ---------------------------------------------------------------------------

export const POOL_SIZES = Object.freeze({
  lower: 26,
  upper: 26,
  digit: 10,
  symbol: 33,
  space: 1,
  unicode: 100,
});

export function charClasses(password) {
  const classes = { lower: false, upper: false, digit: false, symbol: false, space: false, unicode: false };
  for (const ch of password) {
    if (/[a-z]/.test(ch)) classes.lower = true;
    else if (/[A-Z]/.test(ch)) classes.upper = true;
    else if (/[0-9]/.test(ch)) classes.digit = true;
    else if (ch === " ") classes.space = true;
    else if (/[\x21-\x7e]/.test(ch)) classes.symbol = true;
    else classes.unicode = true;
  }
  return classes;
}

export function poolSize(classes) {
  let size = 0;
  for (const [name, present] of Object.entries(classes)) {
    if (present) size += POOL_SIZES[name];
  }
  return size;
}

/** Naive entropy: length x log2(pool). Shown in the UI for comparison. */
export function naiveEntropy(password) {
  const chars = [...password];
  if (chars.length === 0) return 0;
  return chars.length * log2(poolSize(charClasses(password)));
}

// ---------------------------------------------------------------------------
// Dictionaries
// ---------------------------------------------------------------------------

function rankedMap(list) {
  const map = new Map();
  list.forEach((word, index) => {
    const key = word.toLowerCase();
    if (!map.has(key)) map.set(key, index + 1);
  });
  return map;
}

const DICTIONARIES = [
  { name: "common-password", ranks: rankedMap(COMMON_PASSWORDS), minLength: 3 },
  { name: "common-word", ranks: rankedMap(COMMON_WORDS), minLength: 3, offset: COMMON_PASSWORDS.length },
  // The EFF list is alphabetical, not ordered by popularity, so every word
  // costs the same: log2(list size).
  { name: "english-word", ranks: rankedMap(EFF_WORDLIST), minLength: 4, uniform: true },
];

const MAX_WORD_LENGTH = 20;

const LEET_MAP = Object.freeze({
  "4": "a", "@": "a", "8": "b", "(": "c", "3": "e", "6": "g", "9": "g",
  "1": "i", "!": "i", "|": "l", "0": "o", "5": "s", "$": "s", "7": "t",
  "+": "t", "2": "z",
});

function deLeet(lower, oneAs = "i") {
  let out = "";
  for (const ch of lower) out += ch === "1" ? oneAs : (LEET_MAP[ch] ?? ch);
  return out;
}

function binomial(n, k) {
  if (k < 0 || k > n) return 0;
  k = Math.min(k, n - k);
  let result = 1;
  for (let i = 1; i <= k; i++) result = (result * (n - k + i)) / i;
  return result;
}

/** Extra bits an attacker pays to guess the capitalisation of a word. */
export function uppercaseBits(token) {
  const upper = [...token].filter((c) => /[A-Z]/.test(c)).length;
  const lower = [...token].filter((c) => /[a-z]/.test(c)).length;
  if (upper === 0) return 0;
  // Capitalised first letter, all caps, or last letter only: trivial guesses.
  if (/^[A-Z][^A-Z]+$/.test(token) || /^[^a-z]+$/.test(token) || /^[^A-Z]+[A-Z]$/.test(token)) return 1;
  let variations = 0;
  for (let i = 1; i <= Math.min(upper, lower); i++) variations += binomial(upper + lower, i);
  return log2(Math.max(variations, 2));
}

function leetBits(original, normalized) {
  const subs = new Set();
  for (let i = 0; i < original.length; i++) {
    const o = original[i].toLowerCase();
    if (o !== normalized[i]) subs.add(o);
  }
  return subs.size === 0 ? 0 : subs.size + 1;
}

/** Find every substring that is a known word, plain, leet-speak or reversed. */
export function dictionaryMatches(password) {
  if (password.length !== [...password].length) return []; // keep indexes simple for non-BMP text
  const matches = [];
  const lower = password.toLowerCase();
  const variants = [
    { text: lower, leet: false },
    { text: deLeet(lower, "i"), leet: true },
    { text: deLeet(lower, "l"), leet: true },
  ];
  const seen = new Set();
  const n = password.length;

  for (let i = 0; i < n; i++) {
    for (let j = i + 2; j < Math.min(n, i + MAX_WORD_LENGTH); j++) {
      const token = password.slice(i, j + 1);
      for (const variant of variants) {
        const candidate = variant.text.slice(i, j + 1);
        const reversed = [...candidate].reverse().join("");
        for (const dict of DICTIONARIES) {
          if (candidate.length < dict.minLength) continue;
          for (const [word, isReversed] of [[candidate, false], [reversed, true]]) {
            const rank = dict.ranks.get(word);
            if (!rank) continue;
            if (isReversed && word === candidate) continue; // palindromes count once
            const extraLeet = variant.leet ? leetBits(token, candidate) : 0;
            if (variant.leet && extraLeet === 0) continue; // same as the plain variant
            const key = `${i}:${j}:${word}:${isReversed}`;
            if (seen.has(key)) continue;
            seen.add(key);
            const baseBits = dict.uniform ? log2(dict.ranks.size) : log2(rank + (dict.offset ?? 0));
            const bits = baseBits + uppercaseBits(token) + extraLeet + (isReversed ? 1 : 0);
            matches.push({
              type: "dictionary",
              dictionary: dict.name,
              i, j, token, word, rank,
              leet: extraLeet > 0,
              reversed: isReversed,
              bits: Math.max(bits, 1),
            });
          }
        }
      }
    }
  }
  return matches;
}

// ---------------------------------------------------------------------------
// Sequences: abcd, 6789, zyxw
// ---------------------------------------------------------------------------

function seqClass(ch) {
  if (/[a-z]/.test(ch)) return "lower";
  if (/[A-Z]/.test(ch)) return "upper";
  if (/[0-9]/.test(ch)) return "digit";
  return null;
}

export function sequenceMatches(password) {
  const matches = [];
  const n = password.length;
  let start = 0;
  while (start < n - 2) {
    const cls = seqClass(password[start]);
    const delta = password.charCodeAt(start + 1) - password.charCodeAt(start);
    let end = start + 1;
    if (cls && (delta === 1 || delta === -1) && seqClass(password[end]) === cls) {
      while (
        end + 1 < n &&
        seqClass(password[end + 1]) === cls &&
        password.charCodeAt(end + 1) - password.charCodeAt(end) === delta
      ) end++;
    }
    const length = end - start + 1;
    if (length >= 3 && cls) {
      const token = password.slice(start, end + 1);
      const first = token[0];
      let startBits = cls === "digit" ? log2(10) : log2(26);
      if ("aAzZ019".includes(first)) startBits = 1;
      if (cls === "upper") startBits += 1;
      const bits = startBits + log2(length) + (delta === -1 ? 1 : 0);
      matches.push({ type: "sequence", i: start, j: end, token, descending: delta === -1, bits });
      start = end;
    } else {
      start++;
    }
  }
  return matches;
}

// ---------------------------------------------------------------------------
// Keyboard walks: qwerty, asdfgh, 1qaz2wsx, zxcvbn
// ---------------------------------------------------------------------------

const KEYBOARD_ROWS = ["1234567890-=", "qwertyuiop[]", "asdfghjkl;'", "zxcvbnm,./"];
const SHIFTED = { "!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7", "*": "8", "(": "9", ")": "0", "_": "-", "+": "=", "{": "[", "}": "]", ":": ";", '"': "'", "<": ",", ">": ".", "?": "/" };

const ADJACENCY = (() => {
  const graph = new Map();
  const at = (r, i) => (r >= 0 && r < KEYBOARD_ROWS.length && i >= 0 ? KEYBOARD_ROWS[r][i] : undefined);
  KEYBOARD_ROWS.forEach((row, r) => {
    [...row].forEach((key, i) => {
      // Rows are staggered half a key to the right as you go down.
      const neighbours = [at(r, i - 1), at(r, i + 1), at(r - 1, i), at(r - 1, i + 1), at(r + 1, i - 1), at(r + 1, i)];
      graph.set(key, new Set(neighbours.filter(Boolean)));
    });
  });
  return graph;
})();

const KEY_COUNT = ADJACENCY.size;
const AVERAGE_DEGREE = [...ADJACENCY.values()].reduce((sum, s) => sum + s.size, 0) / KEY_COUNT;

function normalizeKey(ch) {
  const lower = ch.toLowerCase();
  return SHIFTED[lower] ?? lower;
}

export function keyboardMatches(password) {
  const matches = [];
  const keys = [...password].map(normalizeKey);
  const n = keys.length;
  if (n !== password.length) return matches;
  let start = 0;
  while (start < n) {
    let end = start;
    let turns = 0;
    let lastDirection = null;
    while (end + 1 < n && ADJACENCY.get(keys[end])?.has(keys[end + 1])) {
      const rowA = KEYBOARD_ROWS.findIndex((row) => row.includes(keys[end]));
      const rowB = KEYBOARD_ROWS.findIndex((row) => row.includes(keys[end + 1]));
      const dir = rowA === rowB ? "h" : "v";
      if (lastDirection && dir !== lastDirection) turns++;
      lastDirection = dir;
      end++;
    }
    const length = end - start + 1;
    if (length >= 4) {
      const token = password.slice(start, end + 1);
      const shifted = [...token].filter((c) => /[A-Z]/.test(c) || SHIFTED[c]).length;
      const bits = log2(KEY_COUNT) + (length - 1) * log2(AVERAGE_DEGREE) / 2 + turns + (shifted ? 1 : 0);
      matches.push({ type: "keyboard", i: start, j: end, token, turns, bits });
      start = end + 1;
    } else {
      start++;
    }
  }
  return matches;
}

// ---------------------------------------------------------------------------
// Repeats: aaaa, abcabc, 121212
// ---------------------------------------------------------------------------

export function repeatMatches(password) {
  const matches = [];
  const greedy = /(.+)\1+/gu;
  let m;
  while ((m = greedy.exec(password)) !== null) {
    const whole = m[0];
    // Prefer the shortest repeating unit: "aaaa" -> "a" x 4, not "aa" x 2.
    const lazy = /^(.+?)\1+$/u.exec(whole);
    const base = lazy ? lazy[1] : m[1];
    const count = whole.length / base.length;
    if (whole.length >= 3) {
      const baseBits = estimate(base).bits;
      matches.push({
        type: "repeat",
        i: m.index,
        j: m.index + whole.length - 1,
        token: whole,
        base,
        count,
        bits: baseBits + log2(count),
      });
    }
    greedy.lastIndex = m.index + Math.max(whole.length, 1);
  }
  return matches;
}

// ---------------------------------------------------------------------------
// Years and dates
// ---------------------------------------------------------------------------

const YEAR_SPACE = 150; // 1900-2049

export function dateMatches(password) {
  const matches = [];
  const yearRe = /(19\d\d|20[0-4]\d)/g;
  let m;
  while ((m = yearRe.exec(password)) !== null) {
    matches.push({ type: "year", i: m.index, j: m.index + 3, token: m[0], bits: log2(YEAR_SPACE) });
    yearRe.lastIndex = m.index + 1;
  }

  // dd-mm-yyyy, mm/dd/yy, yyyymmdd, ddmmyy ...
  const dateRe = /(\d{1,4})([-/._ ]?)(\d{1,2})\2(\d{1,4})/g;
  while ((m = dateRe.exec(password)) !== null) {
    const [token, a, sep, b, c] = m;
    if (isPlausibleDate(a, b, c)) {
      const bits = log2(365 * YEAR_SPACE) + (sep ? 2 : 0);
      matches.push({ type: "date", i: m.index, j: m.index + token.length - 1, token, bits });
    }
    dateRe.lastIndex = m.index + 1;
  }
  return matches;
}

function isPlausibleDate(a, b, c) {
  const digits = a.length + b.length + c.length;
  if (digits < 4 || digits > 8) return false;
  const nums = [a, b, c].map(Number);
  const validYear = (s) => s.length === 2 || (s.length === 4 && Number(s) >= 1900 && Number(s) <= 2049);
  const dayMonth = (d, mo) => d >= 1 && d <= 31 && mo >= 1 && mo <= 12;
  if (a.length === 4) return validYear(a) && (dayMonth(nums[2], nums[1]) || dayMonth(nums[1], nums[2])) && c.length <= 2;
  if (c.length === 4 || c.length === 2) {
    return validYear(c) && a.length <= 2 && (dayMonth(nums[0], nums[1]) || dayMonth(nums[1], nums[0]));
  }
  return false;
}

// ---------------------------------------------------------------------------
// Separators between words: "correct-horse", "correct horse"
// ---------------------------------------------------------------------------

const SEPARATORS = " -_.,+/|:;";

/**
 * A separator character sitting between two letters. Passphrases reuse one
 * separator, so an attacker pays for the style once, not per gap.
 */
export function separatorMatches(password) {
  const matches = [];
  for (let i = 1; i < password.length - 1; i++) {
    if (SEPARATORS.includes(password[i]) && /\p{L}/u.test(password[i - 1]) && /\p{L}/u.test(password[i + 1])) {
      matches.push({ type: "separator", i, j: i, token: password[i], bits: 1 });
    }
  }
  return matches;
}

// ---------------------------------------------------------------------------
// Putting it together
// ---------------------------------------------------------------------------

export function findPatterns(password) {
  return [
    ...dictionaryMatches(password),
    ...sequenceMatches(password),
    ...keyboardMatches(password),
    ...repeatMatches(password),
    ...dateMatches(password),
    ...separatorMatches(password),
  ];
}

/**
 * Cheapest explanation of the password: a sequence of non-overlapping
 * pattern matches with brute-forced characters in between.
 */
export function estimate(password) {
  const n = password.length;
  if (n === 0) return { bits: 0, sequence: [], naiveBits: 0 };
  const pool = Math.max(poolSize(charClasses(password)), 10);
  const bruteBits = log2(pool);
  const matches = n > 64 ? [] : findPatterns(password); // keep huge inputs fast

  const byEnd = new Map();
  for (const match of matches) {
    if (!byEnd.has(match.j)) byEnd.set(match.j, []);
    byEnd.get(match.j).push(match);
  }

  const best = new Array(n + 1).fill(Infinity);
  const choice = new Array(n + 1).fill(null);
  best[0] = 0;
  for (let k = 1; k <= n; k++) {
    best[k] = best[k - 1] + bruteBits;
    choice[k] = { type: "bruteforce", i: k - 1, j: k - 1, token: password[k - 1], bits: bruteBits };
    for (const match of byEnd.get(k - 1) ?? []) {
      // Each extra pattern costs one bit for the attacker to guess where it goes.
      const cost = best[match.i] + match.bits + (match.i > 0 ? 1 : 0);
      if (cost < best[k]) {
        best[k] = cost;
        choice[k] = match;
      }
    }
  }

  const sequence = [];
  for (let k = n; k > 0; ) {
    const step = choice[k];
    sequence.unshift(step);
    k = step.i;
  }

  // Merge neighbouring brute-force characters for a readable breakdown.
  const merged = [];
  for (const step of sequence) {
    const last = merged[merged.length - 1];
    if (step.type === "bruteforce" && last?.type === "bruteforce") {
      last.token += step.token;
      last.j = step.j;
      last.bits += step.bits;
    } else {
      merged.push({ ...step });
    }
  }

  return { bits: best[n], sequence: merged, naiveBits: naiveEntropy(password) };
}

// ---------------------------------------------------------------------------
// Crack time
// ---------------------------------------------------------------------------

export const ATTACK_SCENARIOS = Object.freeze([
  { id: "online-throttled", label: "Online attack, rate limited", guessesPerSecond: 100 / 3600 },
  { id: "online", label: "Online attack, no rate limit", guessesPerSecond: 10 },
  { id: "offline-slow", label: "Offline, slow hash (bcrypt)", guessesPerSecond: 1e4 },
  { id: "offline-fast", label: "Offline, fast hash on GPUs", guessesPerSecond: 1e11 },
]);

/** Average time to crack: half the search space at the given rate. */
export function crackSeconds(bits, guessesPerSecond) {
  return Math.pow(2, bits) / 2 / guessesPerSecond;
}

const UNITS = [
  ["century", 3153600000],
  ["year", 31536000],
  ["month", 2628000],
  ["day", 86400],
  ["hour", 3600],
  ["minute", 60],
  ["second", 1],
];

export function formatDuration(seconds) {
  // The universe is about 13.8 billion years old (1.38e8 centuries).
  if (!Number.isFinite(seconds) || seconds > 3153600000 * 1.38e8) return "longer than the age of the universe";
  if (seconds < 1) return "instantly";
  for (const [unit, size] of UNITS) {
    if (seconds >= size) {
      const value = Math.floor(seconds / size);
      if (unit === "century") {
        if (value >= 1000) return `${formatBig(value)} centuries`;
        return value === 1 ? "1 century" : `${value} centuries`;
      }
      return `${value} ${unit}${value === 1 ? "" : "s"}`;
    }
  }
  return "instantly";
}

function formatBig(n) {
  if (n >= 1e12) return `${Math.round(n / 1e12)} trillion`;
  if (n >= 1e9) return `${Math.round(n / 1e9)} billion`;
  if (n >= 1e6) return `${Math.round(n / 1e6)} million`;
  if (n >= 1e3) return `${Math.round(n / 1e3)} thousand`;
  return String(n);
}

// ---------------------------------------------------------------------------
// Score and feedback
// ---------------------------------------------------------------------------

export const SCORE_LABELS = Object.freeze(["Very weak", "Weak", "Fair", "Strong", "Very strong"]);
export const SCORE_THRESHOLDS = Object.freeze([28, 40, 60, 80]);

export function scoreFromBits(bits) {
  let score = 0;
  for (const threshold of SCORE_THRESHOLDS) if (bits >= threshold) score++;
  return score;
}

export function feedback(password, result) {
  const warnings = [];
  const suggestions = [];
  const length = [...password].length;
  const classes = charClasses(password);
  const types = new Set(result.sequence.map((s) => s.type));

  const exactCommon = result.sequence.length === 1 && result.sequence[0].dictionary === "common-password";
  if (exactCommon) warnings.push("This is one of the most common passwords. Attackers try it first.");
  else if (result.sequence.some((s) => s.dictionary === "common-password")) warnings.push("It contains a very common password.");
  if (types.has("dictionary") && result.sequence.some((s) => s.leet)) warnings.push("Swapping letters for look-alike symbols (like @ for a) barely slows attackers down.");
  if (result.sequence.some((s) => s.reversed)) warnings.push("Reversed words are still easy to guess.");
  if (types.has("sequence")) warnings.push("Sequences like abc or 123 are easy to guess.");
  if (types.has("keyboard")) warnings.push("Keyboard patterns like qwerty or asdf are among the first things tried.");
  if (types.has("repeat")) warnings.push("Repeated characters or chunks add very little strength.");
  if (types.has("year") || types.has("date")) warnings.push("Dates and years, especially birthdays, are easy to guess.");

  if (length < 12) suggestions.push("Use at least 12 characters. Length matters more than symbols.");
  const classCount = ["lower", "upper", "digit", "symbol"].filter((c) => classes[c]).length;
  if (classCount < 3 && result.bits < 60) suggestions.push("Mix in upper case letters, numbers or symbols, in unexpected places.");
  const wordCount = result.sequence.filter((s) => s.type === "dictionary").length;
  if (wordCount >= 3 && result.bits < 60) suggestions.push("Add one or two more random words to make the passphrase stronger.");
  else if (wordCount > 0 && result.bits < 60) suggestions.push("Try a passphrase of 4 to 6 random words instead of one word with changes.");
  if (result.bits >= 60) suggestions.push("Use it for one account only, and keep it in a password manager.");
  if (length === 0) return { warnings: [], suggestions: ["Start typing to see how strong your password is."] };
  return { warnings, suggestions };
}

/** Full analysis used by the UI. */
export function analyze(password) {
  const result = estimate(password);
  const exactCommon = result.sequence.length === 1 && result.sequence[0].dictionary === "common-password";
  const score = password.length === 0 ? 0 : exactCommon ? 0 : scoreFromBits(result.bits);
  return {
    length: [...password].length,
    classes: charClasses(password),
    pool: poolSize(charClasses(password)),
    bits: result.bits,
    naiveBits: result.naiveBits,
    sequence: result.sequence,
    score,
    label: SCORE_LABELS[score],
    crackTimes: ATTACK_SCENARIOS.map((s) => ({
      ...s,
      seconds: crackSeconds(result.bits, s.guessesPerSecond),
      display: formatDuration(crackSeconds(result.bits, s.guessesPerSecond)),
    })),
    feedback: feedback(password, result),
  };
}
