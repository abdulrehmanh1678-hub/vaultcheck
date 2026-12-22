import { test, describe } from "node:test";
import assert from "node:assert/strict";
import {
  buildCharsets,
  CHARSETS,
  generatePassphrase,
  generatePassword,
  passphraseEntropy,
  passwordEntropy,
  randomInt,
  secureShuffle,
} from "../js/generator.js";
import { EFF_WORDLIST } from "../js/eff-wordlist.js";

/** Deterministic stand-in for crypto.getRandomValues that replays values. */
function scripted(values) {
  let i = 0;
  return (array) => {
    for (let k = 0; k < array.length; k++) array[k] = values[i++ % values.length];
    return array;
  };
}

describe("randomInt", () => {
  test("stays within range", () => {
    for (let i = 0; i < 2000; i++) {
      const n = randomInt(7);
      assert.ok(Number.isInteger(n) && n >= 0 && n < 7);
    }
  });

  test("rejects values that would cause modulo bias", () => {
    // For max = 3, the limit is floor(2^32 / 3) * 3 = 4294967295, so 4294967295 is rejected.
    const rng = scripted([4294967295, 5]);
    assert.equal(randomInt(3, rng), 2);
  });

  test("is roughly uniform", () => {
    const counts = new Array(10).fill(0);
    const trials = 50000;
    for (let i = 0; i < trials; i++) counts[randomInt(10)]++;
    for (const c of counts) assert.ok(Math.abs(c - trials / 10) < trials * 0.02, `bucket count ${c}`);
  });

  test("validates its argument", () => {
    assert.throws(() => randomInt(0), RangeError);
    assert.throws(() => randomInt(1.5), RangeError);
  });
});

describe("secureShuffle", () => {
  test("keeps every element", () => {
    const items = [..."abcdefghij"];
    assert.deepEqual(secureShuffle(items).sort(), items);
  });
});

describe("generatePassword", () => {
  test("respects the requested length", () => {
    for (const length of [8, 20, 64]) assert.equal(generatePassword({ length }).password.length, length);
  });

  test("includes at least one character of each chosen type", () => {
    for (let i = 0; i < 200; i++) {
      const { password } = generatePassword({ length: 8 });
      assert.match(password, /[a-z]/);
      assert.match(password, /[A-Z]/);
      assert.match(password, /[0-9]/);
      assert.ok([...password].some((c) => CHARSETS.symbols.includes(c)), password);
    }
  });

  test("uses only the chosen types", () => {
    const { password } = generatePassword({ length: 40, upper: false, symbols: false });
    assert.match(password, /^[a-z0-9]+$/);
  });

  test("can avoid look-alike characters", () => {
    for (let i = 0; i < 100; i++) {
      assert.doesNotMatch(generatePassword({ length: 64, excludeAmbiguous: true }).password, /[Il1O0o|]/);
    }
    assert.ok(!buildCharsets({ excludeAmbiguous: true }).join("").includes("0"));
  });

  test("reports entropy as length x log2(alphabet)", () => {
    const { bits } = generatePassword({ length: 10, upper: false, digits: false, symbols: false });
    assert.ok(Math.abs(bits - 10 * Math.log2(26)) < 1e-9);
    assert.equal(passwordEntropy(8, 256), 64);
  });

  test("refuses impossible settings", () => {
    assert.throws(() => generatePassword({ lower: false, upper: false, digits: false, symbols: false }));
    assert.throws(() => generatePassword({ length: 2 }), RangeError);
  });

  test("does not repeat itself", () => {
    const seen = new Set(Array.from({ length: 500 }, () => generatePassword({ length: 16 }).password));
    assert.equal(seen.size, 500);
  });
});

describe("generatePassphrase", () => {
  test("uses the EFF list of 7,776 unique words", () => {
    assert.equal(EFF_WORDLIST.length, 7776);
    assert.equal(new Set(EFF_WORDLIST).size, 7776);
  });

  test("builds the requested number of words with the separator", () => {
    const { passphrase, words } = generatePassphrase({ words: 6, separator: "-" });
    assert.equal(words.length, 6);
    assert.equal(passphrase.split("-").length, 6);
    for (const w of passphrase.split("-")) assert.ok(EFF_WORDLIST.includes(w), w);
  });

  test("can capitalise and add a number", () => {
    const { passphrase } = generatePassphrase({ words: 4, separator: " ", capitalize: true, includeNumber: true });
    const parts = passphrase.split(" ");
    assert.ok(parts.every((p) => /^[A-Z]/.test(p)));
    assert.equal(parts.filter((p) => /\d$/.test(p)).length, 1);
  });

  test("reports about 12.9 bits per word", () => {
    const { bits } = generatePassphrase({ words: 5 });
    assert.ok(Math.abs(bits - 5 * Math.log2(7776)) < 1e-9);
    assert.ok(passphraseEntropy(6) > 77);
  });

  test("is deterministic given the random source", () => {
    const a = generatePassphrase({ words: 3 }, scripted([0, 1, 7775]));
    assert.equal(a.passphrase, [EFF_WORDLIST[0], EFF_WORDLIST[1], EFF_WORDLIST[7775]].join("-"));
  });

  test("validates the word count", () => {
    assert.throws(() => generatePassphrase({ words: 2 }), RangeError);
  });
});
