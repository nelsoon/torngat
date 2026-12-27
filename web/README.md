# Web interface

The browser client of the public API (AGPL-3.0-or-later). So far: the toolchain and its rules,
and one page with the product's name. React 19, TypeScript, Vite, TanStack Router and Query,
React Aria Components, Tailwind CSS, pnpm.

## Work on it

Node is the version in `.nvmrc`; corepack fetches the pnpm that `package.json` names.

    cd web
    corepack pnpm install --frozen-lockfile
    corepack pnpm exec playwright install --only-shell chromium   # once
    corepack pnpm run dev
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
  browser storage, no inline script or style, no `eval`, no third-party origin. A file of `src/`
  imports only `src/` (no test file) and the packages under `dependencies`. The rules match names in
  the text of the code: a name put together at run time, `document.write` through a variable, and
  what a dependency does are not seen. Texts shown to the user are in `src/strings.ts`.
- **Tests:** `*.test.ts` or `*.test.tsx` anywhere (Vitest), `e2e/*.spec.ts` (Playwright).
  `scripts/test-integrity.sh` reports a test or a case that is removed, renamed or skipped.
- **What the pages are served with on a controller:** `sites.json`, read by `torngatd web` (`crates/torngatd/src/web/files.rs`):
  the pages of each of the two names, by path, and every header. The build has to give one folder for each name
  (`sign-in/`, `application/`) with its pages and an `assets/` of files named `NAME-HASH.EXT` (a hash of 8 letters), and
  `sites.json` beside them. `__API__`, `__SIGN_IN__` and `__APPLICATION__` in it and in an HTML page become the operator's origins.
  Its headers are written out once more in `crates/torngatd/src/web/files/tests.rs`: change both.
- **Headers of the tests here,** until the two pages are built: `headers.js` is what the build must be served with. Its Content-Security-Policy has
  no `unsafe-inline` and no `unsafe-eval`, and allows no Trusted Types policy. `e2e/app.spec.ts` holds
  the same values written out: change both.

## Content-Security-Policy and the libraries

- Tailwind builds one CSS file; nothing is inline.
- React's `style` prop, which React Aria uses, is applied through the DOM's style object. The
  policy does not restrict that: no `style-src-attr` is needed.
- React Aria adds one `<style>` element for pressable elements. `style-src` allows its exact text
  by hash.
- React Aria also adds a `<style>` when an overlay (dialog, popover) locks scrolling on iOS. The
  page has no overlay yet; the change that adds the first one adds that hash and a test on an iOS
  user agent.
