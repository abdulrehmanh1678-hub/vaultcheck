// Copies the static site into dist/ for deployment (e.g. GitHub Pages).
// There is no bundling step: the app is plain ES modules.
import { cp, mkdir, rm, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const root = fileURLToPath(new URL("..", import.meta.url));
const dist = join(root, "dist");
const entries = ["index.html", "css", "js", "assets"];

await rm(dist, { recursive: true, force: true });
await mkdir(dist, { recursive: true });
for (const entry of entries) {
  await cp(join(root, entry), join(dist, entry), { recursive: true });
}
await writeFile(join(dist, ".nojekyll"), "");
console.log(`Built ${entries.join(", ")} into dist/`);
