# Web interface

The browser client of the public API (AGPL-3.0-or-later). React 19, TypeScript, Vite, TanStack Router and Query,
React Aria Components, Tailwind CSS, pnpm.

Two sites, each with a build and a name of its own, so that the one where people sign in runs none of the other's code:

| Site        | Source                           | Pages                                                                                                                                                                                                    |
| ----------- | -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| sign-in     | `sign-in.html`, `src/sign-in/`   | `/`: the ways to sign in, the emergency account's sign-in, its first passkey by a code, one more passkey; the same for a local user, with their name beside the code. `/#acme` fills in the organization |
| sign-in     | `sso.html`, `src/sso/`           | `/sso/<org>/<provider>`: to an identity provider and back. It asks that provider, wherever it is, and uses no passkey                                                                                    |
| application | `index.html`, `src/application/` | `/` asks for the organization, `/orgs/<org>` shows who is signed in and until when                                                                                                                       |

`src/shared/` is of both: the request to the API, its failures, the parts of a page.

## Work on it

Node is the version in `.nvmrc`; corepack fetches the pnpm that `package.json` names.

    cd web
    corepack pnpm install --frozen-lockfile
    corepack pnpm exec playwright install --only-shell chromium   # once
    corepack pnpm run dev                                          # /, /sign-in.html and /sso.html, without an API
    ../scripts/web-check.sh                                        # every check

The dev server is not under the Content-Security-Policy; the browser tests are.

## Rules

- **Dependencies:** exact versions, the lock file committed, no install scripts
  (`allowBuilds` is empty), no version younger than one day. A new direct dependency is a
  reviewed line in its pull request.
- **Licences:** MIT, Apache-2.0, ISC, BSD and 0BSD (`scripts/licences.js`). Another one is the
  owner's decision, for one package and one licence at a time, with the reason, in
  `licence-exceptions.json`; an entry that nothing needs any more fails. The binaries of
  `lightningcss` for every platform in the lock file are there one by one. pnpm lists only the
  packages of the machine it runs on, so an entry for another platform's binary stays while the
  lock file has it, and its licence is read only on that platform (CI is Linux x86-64).
- **Code** (`eslint.config.js`, errors, and no comment turns them off): no raw HTML, nothing in
  browser storage (but for `src/shared/journey.ts`, which keeps a sign-in under way in its tab), no inline script or style, no `eval`, no third-party origin (but for `src/sign-in/program.ts`, which names this computer). A file of `src/`
  imports only `src/` (no test file) and the packages under `dependencies`. The rules match names in
  the text of the code: a name put together at run time, `document.write` through a variable, and
  what a dependency does are not seen. Texts shown to the user are in `src/strings.ts`.
- **Failures:** decided by the status and the reason of an answer, never by its text, which is not shown. A request is
  sent again by itself only when the answer has `Retry-After`, as then nothing was done, and never one with a passkey's
  answer in it, whose challenge can be spent by then. A browser may still repeat a `POST` that was cut. Each has 15 s.
- **A device, the API and an identity provider are asked only after a press on a button.** From the address the pages take the
  organization's name, and what a provider sends back, if the person was sent to it from this tab.
- **A provider's code is used once.** The page asks the provider for the token with it; where the list of providers says
  `server_finishes`, the page hands it to the API, which has the client's secret, and sends it again only when the API answers that nothing was done (`Retry-After`).
- **The oldest browsers:** Chrome and Edge 116, Firefox 128, Safari 17.4, by the documentation of what is used:
  `AbortSignal.any` (MDN's compatibility data: 116, 124, 17.4) and Tailwind 4 (111, 128, 16.4). The build is for older ones than
  that. The tests run in Chromium alone; the oldest Safari is a lab check.
- **Tests:** `*.test.ts` or `*.test.tsx` anywhere (Vitest), `e2e/*.spec.ts` (Playwright).
  The browser tests play the API (`e2e/played.ts`) and check every request against `api/openapi/customer.json`; a passkey is
  made and used with Chromium's made-up security key. `scripts/sign-in-check.sh` runs `real/` with the real
  programs, a cluster and an identity provider of its own (`crates/oidc/examples/provider.rs`); CI does it too (workflow `sign-in`).
  Its last step (`real/chrome/`) needs Google Chrome itself, as only that binds a session to a key; without it the script fails.
  `scripts/test-integrity.sh` reports a test or a case that is removed, renamed or skipped.
- **What the pages are served with on a controller:** `sites.json`, read by `torngatd web` (`crates/torngatd/src/web/files.rs`):
  the pages of each of the two names, by path, and every header. The build has to give one folder for each name
  (`sign-in/`, `application/`) with its pages and an `assets/` of files named `NAME-HASH.EXT` (a hash of 8 letters), and
  `sites.json` beside them. `__API__`, `__SIGN_IN__` and `__APPLICATION__` in it and in an HTML page become the operator's origins.
  Its headers are written out once more in `crates/torngatd/src/web/files/tests.rs`: change both.
- **Headers of the tests here:** `scripts/serve.js` serves the build as `torngatd web` does, from the same `sites.json`, with
  `signin.localhost` and `console.localhost` as the two names. `e2e/app.spec.ts` holds the headers written out: change both.

## Content-Security-Policy and the libraries

- Tailwind builds one CSS file; nothing is inline.
- React's `style` prop, which React Aria uses, is applied through the DOM's style object. The
  policy does not restrict that: no `style-src-attr` is needed.
- React Aria adds one `<style>` element for pressable elements. `style-src` allows its exact text
  by hash.
- React Aria also adds a `<style>` when an overlay (dialog, popover) locks scrolling on iOS. The
  page has no overlay yet; the change that adds the first one adds that hash and a test on an iOS
  user agent.
