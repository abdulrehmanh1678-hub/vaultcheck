import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

// What a chat app or a search result shows for a link to the site. A picture of another size is cropped or left out.
test("a link to the site previews with a title, a description and a real picture", () => {
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  const meta = (name) => html.match(new RegExp(`<meta (?:property|name)="${name}" content="([^"]*)"`))?.[1];
  const home = html.match(/<link rel="canonical" href="([^"]*)"/)[1];
  assert.equal(meta("og:url"), home);
  assert.ok(meta("og:title").length <= 60 && meta("og:description").length <= 160);
  const picture = readFileSync(new URL(`../${meta("og:image").slice(home.length)}`, import.meta.url));
  assert.deepEqual([picture.readUInt32BE(16), picture.readUInt32BE(20)], [1200, 630]);
  assert.deepEqual([meta("og:image:width"), meta("og:image:height")], ["1200", "630"]);
});
