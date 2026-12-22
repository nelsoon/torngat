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
  owner's decision.
- **Code** (`eslint.config.js`, errors, and no comment turns them off): no raw HTML, nothing in
  browser storage, no inline script or style, no `eval`, no third-party origin. Texts shown to the
  user are in `src/strings.ts`.
- **Headers:** `headers.js` is what the build must be served with. Its Content-Security-Policy has
  no `unsafe-inline` and no `unsafe-eval`.

## Content-Security-Policy and the libraries

- Tailwind builds one CSS file; nothing is inline.
- React's `style` prop, which React Aria uses, is applied through the DOM's style object. The
  policy does not restrict that: no `style-src-attr` is needed.
- React Aria adds one `<style>` element for pressable elements. `style-src` allows its exact text
  by hash.
- React Aria also adds a `<style>` when an overlay (dialog, popover) locks scrolling on iOS. The
  page has no overlay yet; the change that adds the first one adds that hash and a test on an iOS
  user agent.
