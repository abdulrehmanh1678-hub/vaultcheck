// VaultCheck UI. Wires the pure modules to the page. Nothing here stores,
// logs or transmits the password, except the 5-character hash prefix sent
// by the breach check when the user presses the button.

import { analyze } from "./scoring.js";
import { checkPwned, sha1Hex, splitHash } from "./hibp.js";
import { generatePassphrase, generatePassword } from "./generator.js";

const $ = (selector) => document.querySelector(selector);

const els = {
  password: $("#password"),
  toggle: $("#toggle-visibility"),
  meter: $("#meter"),
  scoreLabel: $("#score-label"),
  bits: $("#bits"),
  results: $("#results"),
  length: $("#stat-length"),
  pool: $("#stat-pool"),
  naive: $("#stat-naive"),
  real: $("#stat-real"),
  classes: $("#classes"),
  crackTimes: $("#crack-times"),
  breakdown: $("#breakdown"),
  warnings: $("#warnings"),
  suggestions: $("#suggestions"),
  breachButton: $("#breach-button"),
  breachResult: $("#breach-result"),
  kAnonDetail: $("#k-anon-detail"),
  themeToggle: $("#theme-toggle"),
  genOutput: $("#gen-output"),
  genBits: $("#gen-bits"),
  genCopy: $("#gen-copy"),
  genAgain: $("#gen-again"),
  genTest: $("#gen-test"),
  passphraseOptions: $("#passphrase-options"),
  passwordOptions: $("#password-options"),
};

// ---------------------------------------------------------------------------
// Small DOM helpers (textContent only, never innerHTML with user data)
// ---------------------------------------------------------------------------

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "className") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key.startsWith("data-")) node.setAttribute(key, value);
    else node[key] = value;
  }
  for (const child of children) node.append(child);
  return node;
}

function formatRate(perSecond) {
  if (perSecond < 1) return `${Math.round(perSecond * 3600)} / hour`;
  if (perSecond >= 1e9) return `${perSecond / 1e9} billion / s`;
  if (perSecond >= 1e3) return `${(perSecond / 1e3).toLocaleString()} thousand / s`;
  return `${perSecond} / s`;
}

const PATTERN_NAMES = {
  dictionary: "Dictionary word",
  sequence: "Sequence",
  keyboard: "Keyboard pattern",
  repeat: "Repeat",
  year: "Year",
  date: "Date",
  separator: "Separator",
  bruteforce: "Random characters",
};

function describeStep(step) {
  if (step.type === "dictionary") {
    const kind = { "common-password": "common password", "common-word": "common word", "english-word": "English word" }[step.dictionary];
    const extras = [step.leet && "leet speak", step.reversed && "reversed"].filter(Boolean).join(", ");
    return `${kind}${extras ? ` (${extras})` : ""}`;
  }
  if (step.type === "repeat") return `"${step.base}" × ${step.count}`;
  if (step.type === "sequence") return step.descending ? "descending" : "ascending";
  if (step.type === "keyboard") return step.turns ? `${step.turns} turn${step.turns > 1 ? "s" : ""}` : "straight line";
  if (step.type === "bruteforce") return `${[...step.token].length} char${[...step.token].length > 1 ? "s" : ""}`;
  return "";
}

// ---------------------------------------------------------------------------
// Strength checker
// ---------------------------------------------------------------------------

function render(password) {
  const result = analyze(password);
  const empty = password.length === 0;

  els.meter.dataset.score = empty ? "-1" : String(result.score);
  els.meter.setAttribute("aria-valuenow", empty ? "0" : String(result.score));
  els.meter.setAttribute("aria-valuetext", empty ? "No password entered" : result.label);
  els.scoreLabel.dataset.score = empty ? "-1" : String(result.score);
  els.scoreLabel.textContent = empty ? "Waiting for a password" : result.label;
  els.bits.textContent = empty ? "" : `≈ ${result.bits.toFixed(1)} bits`;
  els.results.hidden = empty;
  els.breachButton.disabled = empty;
  els.breachResult.textContent = "";
  els.breachResult.className = "breach-result";
  if (empty) return;

  els.length.textContent = String(result.length);
  els.pool.textContent = String(result.pool);
  els.naive.textContent = `${result.naiveBits.toFixed(1)} bits`;
  els.real.textContent = `${result.bits.toFixed(1)} bits`;

  for (const li of els.classes.children) {
    const on = result.classes[li.dataset.class];
    li.classList.toggle("on", on);
    li.setAttribute("aria-label", `${li.textContent}: ${on ? "used" : "not used"}`);
  }

  els.crackTimes.replaceChildren(
    ...result.crackTimes.map((t) =>
      el("tr", {}, [el("td", { text: t.label }), el("td", { text: formatRate(t.guessesPerSecond) }), el("td", { text: t.display })]),
    ),
  );

  els.breakdown.replaceChildren(
    ...result.sequence.map((step) =>
      el("li", { "data-type": step.type }, [
        el("span", { className: "token", text: step.token }),
        el("span", { className: "meta", text: [PATTERN_NAMES[step.type], describeStep(step), `${step.bits.toFixed(1)} bits`].filter(Boolean).join(" · ") }),
      ]),
    ),
  );

  els.warnings.replaceChildren(...result.feedback.warnings.map((w) => el("li", { text: w })));
  els.suggestions.replaceChildren(...result.feedback.suggestions.map((s) => el("li", { text: s })));
}

let frame = 0;
els.password.addEventListener("input", () => {
  cancelAnimationFrame(frame);
  frame = requestAnimationFrame(() => render(els.password.value));
});

els.toggle.addEventListener("click", () => {
  const show = els.password.type === "password";
  els.password.type = show ? "text" : "password";
  els.toggle.textContent = show ? "Hide" : "Show";
  els.toggle.setAttribute("aria-pressed", String(show));
  els.password.focus();
});

// ---------------------------------------------------------------------------
// Breach check
// ---------------------------------------------------------------------------

let breachController = null;

async function showHashSplit(password) {
  const { prefix, suffix } = splitHash(await sha1Hex(password));
  els.kAnonDetail.replaceChildren(
    el("p", { text: "SHA-1 of your password, computed on this device:" }),
    el("p", { className: "hash" }, [el("span", { className: "sent", text: prefix }), el("span", { className: "kept", text: suffix })]),
    el("p", { text: `Sent: ${prefix} (5 of 40 characters). Kept here: the other 35, which are compared against the reply locally.` }),
  );
}

els.breachButton.addEventListener("click", async () => {
  const password = els.password.value;
  if (!password) return;
  breachController?.abort();
  breachController = new AbortController();
  els.breachButton.disabled = true;
  els.breachResult.className = "breach-result";
  els.breachResult.textContent = "Checking…";
  try {
    await showHashSplit(password);
    const { count, rangeSize } = await checkPwned(password, { signal: breachController.signal });
    if (els.password.value !== password) return; // the user kept typing
    if (count > 0) {
      els.breachResult.className = "breach-result bad";
      els.breachResult.textContent = `Found in known breaches ${count.toLocaleString()} time${count === 1 ? "" : "s"}. Don't use this password anywhere.`;
    } else {
      els.breachResult.className = "breach-result good";
      els.breachResult.textContent = `Not found in known breaches. Your hash was hidden among ${rangeSize.toLocaleString()} others with the same prefix.`;
    }
  } catch (error) {
    if (error.name === "AbortError") return;
    els.breachResult.className = "breach-result error";
    els.breachResult.textContent = `Couldn't reach the breach service: ${error.message}`;
  } finally {
    els.breachButton.disabled = !els.password.value;
  }
});

// ---------------------------------------------------------------------------
// Generator
// ---------------------------------------------------------------------------

const genInputs = {
  words: $("#gen-words"),
  separator: $("#gen-separator"),
  capitalize: $("#gen-capitalize"),
  number: $("#gen-number"),
  length: $("#gen-length"),
  lower: $("#gen-lower"),
  upper: $("#gen-upper"),
  digits: $("#gen-digits"),
  symbols: $("#gen-symbols"),
  ambiguous: $("#gen-ambiguous"),
};

const mode = () => document.querySelector('input[name="gen-mode"]:checked').value;

function generate() {
  $("#gen-words-value").textContent = genInputs.words.value;
  $("#gen-length-value").textContent = genInputs.length.value;
  const isPassphrase = mode() === "passphrase";
  els.passphraseOptions.hidden = !isPassphrase;
  els.passwordOptions.hidden = isPassphrase;
  try {
    if (isPassphrase) {
      const { passphrase, bits } = generatePassphrase({
        words: Number(genInputs.words.value),
        separator: genInputs.separator.value,
        capitalize: genInputs.capitalize.checked,
        includeNumber: genInputs.number.checked,
      });
      els.genOutput.textContent = passphrase;
      els.genBits.textContent = `${bits.toFixed(1)} bits of true randomness`;
    } else {
      const { password, bits } = generatePassword({
        length: Number(genInputs.length.value),
        lower: genInputs.lower.checked,
        upper: genInputs.upper.checked,
        digits: genInputs.digits.checked,
        symbols: genInputs.symbols.checked,
        excludeAmbiguous: genInputs.ambiguous.checked,
      });
      els.genOutput.textContent = password;
      els.genBits.textContent = `About ${bits.toFixed(1)} bits of true randomness`;
    }
  } catch (error) {
    els.genOutput.textContent = "";
    els.genBits.textContent = error.message;
  }
}

for (const input of [...Object.values(genInputs), ...document.querySelectorAll('input[name="gen-mode"]')]) {
  input.addEventListener("input", generate);
}
els.genAgain.addEventListener("click", generate);

function toast(message) {
  const node = el("div", { className: "toast", text: message, role: "status" });
  document.body.append(node);
  setTimeout(() => node.remove(), 1800);
}

els.genCopy.addEventListener("click", async () => {
  const value = els.genOutput.textContent;
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    toast("Copied to clipboard");
  } catch {
    toast("Copy failed. Select the text and copy it manually.");
  }
});

els.genTest.addEventListener("click", () => {
  els.password.value = els.genOutput.textContent;
  render(els.password.value);
  document.querySelector("#checker").scrollIntoView({ block: "start" });
  els.password.focus({ preventScroll: true });
});

// ---------------------------------------------------------------------------
// Theme (follows the system until toggled; the choice is not saved)
// ---------------------------------------------------------------------------

const systemDark = window.matchMedia("(prefers-color-scheme: dark)");
const isDark = () => (document.documentElement.dataset.theme ?? (systemDark.matches ? "dark" : "light")) === "dark";

function syncThemeButton() {
  const dark = isDark();
  els.themeToggle.setAttribute("aria-pressed", String(dark));
  els.themeToggle.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
}

els.themeToggle.addEventListener("click", () => {
  document.documentElement.dataset.theme = isDark() ? "light" : "dark";
  syncThemeButton();
});
systemDark.addEventListener("change", syncThemeButton);

syncThemeButton();
generate();
render(els.password.value);
