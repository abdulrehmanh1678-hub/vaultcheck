import { test, describe } from "node:test";
import assert from "node:assert/strict";
import {
  analyze,
  charClasses,
  crackSeconds,
  dateMatches,
  dictionaryMatches,
  estimate,
  formatDuration,
  keyboardMatches,
  naiveEntropy,
  poolSize,
  repeatMatches,
  scoreFromBits,
  separatorMatches,
  sequenceMatches,
  uppercaseBits,
} from "../js/scoring.js";

const types = (password) => estimate(password).sequence.map((s) => s.type);

describe("character classes", () => {
  test("detects each class", () => {
    assert.deepEqual(charClasses("aZ9! é"), { lower: true, upper: true, digit: true, symbol: true, space: true, unicode: true });
    assert.deepEqual(charClasses("abc"), { lower: true, upper: false, digit: false, symbol: false, space: false, unicode: false });
  });

  test("pool size adds up the classes in use", () => {
    assert.equal(poolSize(charClasses("abc")), 26);
    assert.equal(poolSize(charClasses("aB3")), 62);
    assert.equal(poolSize(charClasses("aB3$")), 95);
  });

  test("naive entropy is length x log2(pool)", () => {
    assert.equal(naiveEntropy(""), 0);
    assert.ok(Math.abs(naiveEntropy("abcdefgh") - 8 * Math.log2(26)) < 1e-9);
  });

  test("counts code points, not UTF-16 units", () => {
    assert.equal(analyze("🔒🔒").length, 2);
  });
});

describe("pattern detection", () => {
  test("finds common passwords, case-insensitively", () => {
    const match = dictionaryMatches("PASSWORD").find((m) => m.word === "password" && m.i === 0 && m.j === 7);
    assert.ok(match);
    assert.equal(match.dictionary, "common-password");
  });

  test("sees through leet speak", () => {
    const match = dictionaryMatches("p@ssw0rd").find((m) => m.word === "password");
    assert.ok(match, "p@ssw0rd should match password");
    assert.equal(match.leet, true);
  });

  test("finds reversed words", () => {
    const match = dictionaryMatches("drowssap").find((m) => m.word === "password");
    assert.ok(match);
    assert.equal(match.reversed, true);
  });

  test("finds English words from the EFF list", () => {
    assert.ok(dictionaryMatches("xxbatteryxx").some((m) => m.word === "battery" && m.dictionary === "english-word"));
  });

  test("capitalisation costs little for common patterns, more for odd ones", () => {
    assert.equal(uppercaseBits("password"), 0);
    assert.equal(uppercaseBits("Password"), 1);
    assert.equal(uppercaseBits("PASSWORD"), 1);
    assert.ok(uppercaseBits("pAsSwOrD") > 3);
  });

  test("finds ascending and descending sequences", () => {
    assert.deepEqual(sequenceMatches("xabcdx").map((m) => m.token), ["abcd"]);
    assert.deepEqual(sequenceMatches("98765").map((m) => [m.token, m.descending]), [["98765", true]]);
    assert.deepEqual(sequenceMatches("ab1"), []);
  });

  test("finds keyboard walks, including diagonals", () => {
    assert.ok(keyboardMatches("qwerty").some((m) => m.token === "qwerty"));
    assert.deepEqual(keyboardMatches("1qaz2wsx").map((m) => m.token), ["1qaz", "2wsx"]);
    assert.ok(keyboardMatches("zxcvbn").length === 1);
    assert.deepEqual(keyboardMatches("qpzm"), []);
  });

  test("finds repeats with the shortest unit", () => {
    const [match] = repeatMatches("aaaaaa");
    assert.equal(match.base, "a");
    assert.equal(match.count, 6);
    const [block] = repeatMatches("abcabcabc");
    assert.equal(block.base, "abc");
    assert.equal(block.count, 3);
  });

  test("treats word separators as cheap", () => {
    assert.deepEqual(separatorMatches("correct-horse battery").map((m) => m.token), ["-", " "]);
    assert.deepEqual(separatorMatches("a1-2b"), []);
    assert.deepEqual(types("correct-horse"), ["dictionary", "separator", "dictionary"]);
  });

  test("suggests more words for a short passphrase", () => {
    assert.ok(analyze("correct horse battery").feedback.suggestions.some((s) => /more random words/.test(s)));
  });

  test("finds years and dates", () => {
    assert.ok(dateMatches("rehan1998").some((m) => m.type === "year" && m.token === "1998"));
    assert.ok(dateMatches("15/08/1998").some((m) => m.type === "date" && m.token === "15/08/1998"));
    assert.ok(dateMatches("19980815").some((m) => m.type === "date"));
    assert.ok(!dateMatches("99/99/9999").some((m) => m.type === "date"));
  });
});

describe("entropy estimate", () => {
  test("random characters are scored as brute force", () => {
    const pw = "xK9#mQ2$vL7@pR4!";
    const result = estimate(pw);
    assert.deepEqual(types(pw), ["bruteforce"]);
    assert.ok(Math.abs(result.bits - naiveEntropy(pw)) < 1e-9);
  });

  test("patterns make the estimate far lower than the naive one", () => {
    for (const pw of ["P@ssw0rd2024!", "qwerty123", "iloveyou", "abcabcabc", "1qaz2wsx"]) {
      const result = estimate(pw);
      assert.ok(result.bits < result.naiveBits / 2, `${pw}: ${result.bits} vs ${result.naiveBits}`);
    }
  });

  test("never scores higher than brute force", () => {
    for (const pw of ["Summer2024", "hello world", "Tr0ub4dor&3", "zzzzzzzzzzzz", "a"]) {
      const result = estimate(pw);
      assert.ok(result.bits <= result.naiveBits + 1e-9, pw);
    }
  });

  test("the breakdown covers every character exactly once", () => {
    for (const pw of ["P@ssw0rd2024!", "correct horse battery staple", "xK9#mQ", "lahore786"]) {
      const { sequence } = estimate(pw);
      assert.equal(sequence.map((s) => s.token).join(""), pw);
      assert.equal(sequence[0].i, 0);
      assert.equal(sequence.at(-1).j, pw.length - 1);
    }
  });

  test("longer random passphrases beat short clever passwords", () => {
    assert.ok(estimate("correct horse battery staple").bits > estimate("P@ssw0rd2024!").bits + 20);
  });

  test("stays fast on long input", () => {
    const start = performance.now();
    analyze("a".repeat(500) + "B1!");
    analyze("correct-horse-battery-staple-orbit-velvet-quiz".repeat(1));
    assert.ok(performance.now() - start < 500);
  });
});

describe("score, crack time and feedback", () => {
  test("score thresholds", () => {
    assert.equal(scoreFromBits(0), 0);
    assert.equal(scoreFromBits(30), 1);
    assert.equal(scoreFromBits(45), 2);
    assert.equal(scoreFromBits(70), 3);
    assert.equal(scoreFromBits(100), 4);
  });

  test("common passwords are always very weak", () => {
    for (const pw of ["password", "123456", "qwerty", "iloveyou", "Password"]) {
      assert.equal(analyze(pw).score, 0, pw);
    }
  });

  test("strong passwords score highly", () => {
    assert.equal(analyze("xK9#mQ2$vL7@pR4!").score, 4);
    assert.ok(analyze("velvet-orbit-quiz-lantern-moss-thimble").score >= 3);
  });

  test("crack time halves the search space", () => {
    assert.equal(crackSeconds(10, 1), 512);
    assert.equal(crackSeconds(0, 1), 0.5);
  });

  test("formats durations for humans", () => {
    assert.equal(formatDuration(0.2), "instantly");
    assert.equal(formatDuration(1), "1 second");
    assert.equal(formatDuration(150), "2 minutes");
    assert.equal(formatDuration(86400 * 3), "3 days");
    assert.equal(formatDuration(31536000 * 5), "5 years");
    assert.equal(formatDuration(3153600000 * 5), "5 centuries");
    assert.match(formatDuration(3153600000 * 5e6), /million centuries/);
    assert.equal(formatDuration(Infinity), "longer than the age of the universe");
    assert.equal(formatDuration(3153600000 * 1e9), "longer than the age of the universe");
  });

  test("gives warnings that match the patterns found", () => {
    const { warnings } = analyze("qwerty").feedback;
    assert.ok(warnings.some((w) => /most common/.test(w)));
    assert.ok(analyze("p@ssw0rd99x").feedback.warnings.some((w) => /look-alike/.test(w)));
    assert.ok(analyze("kz1998mq").feedback.warnings.some((w) => /Dates/.test(w)));
  });

  test("empty input gives a friendly prompt", () => {
    const result = analyze("");
    assert.equal(result.score, 0);
    assert.equal(result.bits, 0);
    assert.equal(result.feedback.suggestions.length, 1);
  });

  test("reports four attack scenarios, slowest attack first", () => {
    const { crackTimes } = analyze("Summer2024!");
    assert.equal(crackTimes.length, 4);
    for (let i = 1; i < crackTimes.length; i++) assert.ok(crackTimes[i].seconds <= crackTimes[i - 1].seconds);
  });
});
