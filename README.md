# VaultCheck

**A private password strength checker, breach checker and secure generator that runs entirely in your browser.**

**[Try it live → abdulrehmanh1678-hub.github.io/vaultcheck](https://abdulrehmanh1678-hub.github.io/vaultcheck/)**

[![CI](https://github.com/abdulrehmanh1678-hub/vaultcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/abdulrehmanh1678-hub/vaultcheck/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Dependencies: none](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen.svg)

Most strength meters count character types: `P@ssw0rd2024!` has upper case, lower case, a digit and a symbol, so it gets a green bar. An attacker cracks it in under a second. VaultCheck scores passwords the way attackers guess them, checks them against hundreds of millions of breached passwords without revealing them, and generates ones that are actually strong.

![VaultCheck on desktop in light mode, analysing the password P@ssw0rd2024!](docs/screenshots/desktop-light.png)

## Features

- **Realistic strength scoring.** Detects common passwords, dictionary words (including leet speak like `p@ssw0rd` and reversed words), keyboard walks (`qwerty`, `1qaz`), sequences (`abcd`, `9876`), repeats (`aaaa`, `abcabc`), years and dates. Shows both the naive entropy and the realistic one, so you can see the gap.
- **"What an attacker sees" breakdown.** The password is split into the pieces an attacker would guess, each with its cost in bits.
- **Crack time estimates** for four attack scenarios, from a rate-limited login page to a GPU rig attacking a fast hash.
- **Private breach check** against [Have I Been Pwned](https://haveibeenpwned.com/Passwords) using k-anonymity. Only 5 characters of a SHA-1 hash ever leave the browser, and the UI shows you exactly which ones.
- **Secure generator** for random passwords and Diceware-style passphrases (EFF large wordlist), using `crypto.getRandomValues` with unbiased rejection sampling.
- **Nothing stored or logged.** No cookies, no analytics, no local storage, no backend.
- **Accessible and responsive.** Keyboard friendly, screen reader labels and live regions, visible focus, reduced-motion support, light and dark themes that follow your system.
- **Zero runtime dependencies.** Plain HTML, CSS and ES modules. Tests use Node's built-in test runner.

## Screenshots

| | |
|---|---|
| ![The strength checker in light mode: the password P@ssw0rd2024! is rated Very weak at 19.8 bits against a naive 85.4 bits, the crack-time table shows "instantly" for a GPU attack, and the breakdown splits it into the common password "P@ssw0rd" in leet speak, the year "2024" and one random character "!", followed by warnings about common passwords, look-alike symbols and dates.](docs/screenshots/checker-breakdown.png) | ![The generator in dark mode, in password mode, showing a random 20-character password with about 129.5 bits of randomness, a length slider and checkboxes for lower case, upper case, digits, symbols and avoiding look-alike characters.](docs/screenshots/generator.png) |
| **Strength checker.** A password that passes most "complexity rules" is rated Very weak, with the reasons shown. | **Generator.** Random passwords or passphrases with the exact entropy shown. |

![VaultCheck in dark mode: a six-word passphrase is rated Strong, every crack-time scenario shows centuries or "longer than the age of the universe", and the generator panel offers a new passphrase.](docs/screenshots/desktop-dark.png)

<p align="center"><img src="docs/screenshots/mobile.png" width="300" alt="VaultCheck on a phone-sized screen in light mode, with the heading, the privacy note and the strength checker stacked in one column."></p>

## How it works

### 1. Realistic entropy

Entropy here means `log2(number of guesses)`. A naive estimate is `length × log2(character pool)`, which assumes every character was picked at random. People don't pick passwords at random, and attackers know it.

VaultCheck finds every pattern it can in the password (all overlapping candidates) and gives each one a cost:

| Pattern | Example | Cost in bits |
|---|---|---|
| Common password | `password`, `iloveyou` | `log2(rank)` in a ranked list |
| Dictionary word | `battery` | `log2(7776)` ≈ 12.9 for an EFF word |
| Capitalisation | `Password`, `pAsSwOrD` | +1 for obvious styles, more for unusual ones |
| Leet speak | `p@ssw0rd` | +1 per substituted character type, +1 |
| Reversed word | `drowssap` | +1 |
| Sequence | `abcd`, `98765` | start + `log2(length)` (+1 if descending) |
| Keyboard walk | `qwerty`, `zxcvbn` | start key + adjacent-key choices + direction changes |
| Repeat | `aaaa`, `abcabc` | cost of the unit + `log2(repeats)` |
| Year / date | `1998`, `15/08/1998` | `log2(150)` / `log2(365 × 150)` |
| Separator | `-` between words | 1 |
| Anything else | `x7#` | `log2(pool)` per character (brute force) |

A dynamic program then picks the **cheapest** way to cover the whole password with non-overlapping patterns and brute-forced gaps, adding a bit for every extra pattern. That is the attacker's best strategy, so it is our estimate. It runs in milliseconds on every keystroke. The approach is inspired by Dropbox's [zxcvbn](https://github.com/dropbox/zxcvbn), written from scratch and kept small.

The checker can't know how a password was made, so it rates a generated passphrase by what an attacker would see. The generator panel reports the exact entropy of what it produced.

### 2. Crack time

Guesses = `2^bits`; on average an attacker finds the password after searching half of them.

| Scenario | Guess rate |
|---|---|
| Online attack, rate limited | 100 per hour |
| Online attack, no rate limit | 10 per second |
| Offline, slow hash (bcrypt) | 10,000 per second |
| Offline, fast hash on GPUs | 100 billion per second |

Scores: Very weak (< 28 bits), Weak (< 40), Fair (< 60), Strong (< 80), Very strong (80+). An exact match with a common password is always Very weak.

### 3. Private breach check (k-anonymity)

```
password  ──SHA-1──▶  5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
                      └─┬─┘ └───────────────┬───────────────────┘
               sent to the API      stays in your browser
```

1. The password is hashed with SHA-1 using the Web Crypto API, on your device.
2. Only the first 5 hex characters (the prefix) are sent to `https://api.pwnedpasswords.com/range/{prefix}`.
3. The API returns every breached hash suffix that shares that prefix, usually several hundred, with how often each was seen.
4. VaultCheck looks for the remaining 35 characters in that list locally.

The service never receives the password or its full hash, and can't tell which of the hundreds of matching passwords you were checking. VaultCheck also sends `Add-Padding: true`, so the response is padded with fake entries and its size reveals nothing. The check only runs when you press the button.

### 4. Secure generation

- Randomness comes only from `crypto.getRandomValues`. `Math.random` is never used.
- `randomInt(n)` uses rejection sampling to avoid modulo bias, so every character or word is exactly equally likely.
- Passwords include at least one character from each type you choose, then go through a Fisher-Yates shuffle.
- Passphrases use the [EFF large wordlist](https://www.eff.org/dice) of 7,776 words, ≈ 12.9 bits per word. Five words give about 64.6 bits; six give about 77.5.

## Privacy and security

- Everything runs client-side. There is no server code.
- No cookies, analytics, local storage or logging. Your theme choice isn't saved either.
- A strict Content Security Policy (`default-src 'none'`) allows only this site's own scripts and styles, and only one network destination: the Pwned Passwords API.
- `Referrer-Policy: no-referrer`, so the API doesn't learn which page sent the request.
- Results are rendered with `textContent`, never `innerHTML`, so a pasted password can't inject markup.
- The password input turns off autocomplete, autocorrect and spellcheck, so browsers don't send it to spelling services.

Estimates are a guide, not a guarantee. Use a password manager, use a different password for every account, and turn on two-factor sign-in.

## Run it locally

Requires Node.js 20 or later. There is nothing to install.

```bash
git clone https://github.com/abdulrehmanh1678-hub/vaultcheck.git
cd vaultcheck
npm start          # http://localhost:5173
npm test           # 60 unit tests
npm run build      # static site in dist/
```

ES modules don't load from `file://` URLs, so open the app through `npm start` (a tiny zero-dependency static server) or any static file server.

## Deploy to GitHub Pages

The CI workflow runs the tests on Node 20 and 22 for every push and pull request. To publish the site:

1. In the repository, open **Settings → Pages** and set **Source** to **GitHub Actions**.
2. Push to `main`. After the tests pass, the workflow publishes `dist/` to Pages. You can also run the **CI** workflow from the Actions tab with **Deploy to GitHub Pages** ticked.

To turn automatic deploys off (for example in a fork), add a repository variable `DEPLOY_PAGES` = `false`.

## Project structure

```
index.html              Page markup and Content Security Policy
css/styles.css          Styles, light and dark themes
js/scoring.js           Pattern matching, entropy, crack time, feedback (pure)
js/hibp.js              SHA-1, k-anonymity range check (pure, fetch injectable)
js/generator.js         CSPRNG password and passphrase generator (pure)
js/app.js               UI wiring
js/common-passwords.js  Ranked common passwords and words
js/eff-wordlist.js      EFF large wordlist (CC BY 3.0 US)
tests/                  Unit tests (node:test)
scripts/                Dev server and build script
.github/workflows/      CI and GitHub Pages deployment
```

## Testing

`npm test` runs 60 tests with Node's built-in runner, covering:

- character classes, pool size and naive entropy
- every pattern detector, including leet speak, reversed words, keyboard diagonals, repeat units and date validation
- the dynamic program (covers every character once, never exceeds brute force, patterns cost less than naive)
- score thresholds, crack-time maths and duration formatting
- SHA-1 test vectors and UTF-8 hashing
- that the breach check sends only the 5-character prefix, asks for padding and never sends the password or suffix (using a mock `fetch`)
- range-response parsing, including padding rows
- unbiased random integers, character-type guarantees, look-alike exclusion and passphrase entropy

## Credits

- Breach data: [Have I Been Pwned](https://haveibeenpwned.com/) Pwned Passwords by Troy Hunt (CC BY 4.0).
- Passphrase words: [EFF large wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation (CC BY 3.0 US).
- Scoring approach inspired by [zxcvbn](https://github.com/dropbox/zxcvbn).

## License

[MIT](LICENSE)
