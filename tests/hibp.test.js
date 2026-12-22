import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { checkPwned, findSuffixCount, RANGE_API, sha1Hex, splitHash } from "../js/hibp.js";

// SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
const PASSWORD_SHA1 = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";

describe("hashing", () => {
  test("SHA-1 matches the known test vector", async () => {
    assert.equal(await sha1Hex("password"), PASSWORD_SHA1);
    assert.equal(await sha1Hex("abc"), "A9993E364706816ABA3E25717850C26C9CD0D89D");
  });

  test("hashes UTF-8, not UTF-16", async () => {
    // SHA-1 of the UTF-8 bytes of "é" (C3 A9)
    assert.equal(await sha1Hex("\u00e9"), "BF15BE717AC1B080B4F1C456692825891FF5073D");
  });

  test("splits into a 5 character prefix and 35 character suffix", () => {
    const { prefix, suffix } = splitHash(PASSWORD_SHA1.toLowerCase());
    assert.equal(prefix, "5BAA6");
    assert.equal(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
    assert.equal(prefix.length + suffix.length, 40);
  });

  test("rejects anything that isn't a SHA-1 hex string", () => {
    assert.throws(() => splitHash("abc"));
    assert.throws(() => splitHash("Z".repeat(40)));
  });
});

describe("range response parsing", () => {
  const body = [
    "0018A45C4D1DEF81644B54AB7F969B88D65:1",
    "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365",
    "011053FD0102E94D6AE2F8B83D76FAF94F6:0",
    "",
  ].join("\r\n");

  test("returns the count for a matching suffix", () => {
    assert.equal(findSuffixCount(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"), 9659365);
  });

  test("is case-insensitive", () => {
    assert.equal(findSuffixCount(body, "1e4c9b93f3f0682250b6cf8331b7ee68fd8"), 9659365);
  });

  test("returns 0 when the suffix is missing", () => {
    assert.equal(findSuffixCount(body, "F".repeat(35)), 0);
  });

  test("treats padding rows (count 0) as not found", () => {
    assert.equal(findSuffixCount(body, "011053FD0102E94D6AE2F8B83D76FAF94F6"), 0);
  });
});

describe("checkPwned", () => {
  test("sends only the 5 character prefix, with padding requested", async () => {
    const calls = [];
    const fakeFetch = async (url, init) => {
      calls.push({ url, init });
      return { ok: true, status: 200, text: async () => "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0" };
    };
    const result = await checkPwned("password", { fetchImpl: fakeFetch });

    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, RANGE_API + "5BAA6");
    assert.equal(calls[0].init.headers["Add-Padding"], "true");
    assert.equal(calls[0].init.referrerPolicy, "no-referrer");
    const sentData = JSON.stringify(calls[0].init) + calls[0].url.slice(RANGE_API.length);
    assert.ok(!sentData.includes("password"), "the password must never be sent");
    assert.ok(!sentData.includes("1E4C9B93"), "the hash suffix must never be sent");
    assert.deepEqual(result, { count: 42, prefix: "5BAA6", rangeSize: 1 });
  });

  test("reports 0 for an unbreached password", async () => {
    const fakeFetch = async () => ({ ok: true, status: 200, text: async () => "0018A45C4D1DEF81644B54AB7F969B88D65:3" });
    const { count } = await checkPwned("a-very-unusual-passphrase", { fetchImpl: fakeFetch });
    assert.equal(count, 0);
  });

  test("surfaces HTTP errors", async () => {
    const fakeFetch = async () => ({ ok: false, status: 503, text: async () => "" });
    await assert.rejects(checkPwned("password", { fetchImpl: fakeFetch }), /HTTP 503/);
  });

  test("refuses an empty password without making a request", async () => {
    let called = false;
    await assert.rejects(checkPwned("", { fetchImpl: async () => { called = true; } }));
    assert.equal(called, false);
  });
});
