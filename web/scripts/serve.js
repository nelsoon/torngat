// Serves dist/ as `torngatd web` does (crates/torngatd/src/web/files.rs), for the browser tests only:
// what sites.json lists, by name and path, with its headers.
import { readdirSync, readFileSync } from 'node:fs'
import { createServer } from 'node:http'

const port = Number(process.env.PORT ?? 4173)
// `*.localhost` is this computer for a browser, and secure enough for a passkey without TLS.
/** @type {Record<string, string>} */
const names = { 'sign-in': 'signin.localhost', application: 'console.localhost' }
/** @param {string} text */
const filled = (text) =>
  text
    .replaceAll('__SIGN_IN__', `http://${names['sign-in']}:${port}`)
    .replaceAll('__APPLICATION__', `http://${names.application}:${port}`)
    .replaceAll('__API__', `http://api.localhost:${port}`)

/** @type {Record<string, string>} */
const types = { css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8' }
/** @typedef {{ file: string, headers: Record<string, string> }} Page */
/** @type {Record<string, Record<string, any>>} */
const { everywhere, ...sites } = JSON.parse(
  filled(readFileSync(new URL('../dist/sites.json', import.meta.url), 'utf8')),
)

/** @type {Map<string, { headers: Record<string, string>, body: string | Buffer }>} */
const answers = new Map()
for (const [site, pages] of Object.entries(sites)) {
  const dist = new URL(`../dist/${site}/`, import.meta.url)
  for (const [path, { file, headers }] of Object.entries(pages)) {
    answers.set(`${names[site]}${path}`, {
      headers: { ...everywhere, ...headers, 'Content-Type': 'text/html; charset=utf-8' },
      body: filled(readFileSync(new URL(file, dist), 'utf8')),
    })
  }
  for (const name of readdirSync(new URL('assets/', dist))) {
    const type = types[name.split('.').at(-1) ?? '']
    if (!type) throw new Error(`${name}: no type for it`)
    answers.set(`${names[site]}/assets/${name}`, {
      headers: { ...everywhere, 'Content-Type': type },
      body: readFileSync(new URL(`assets/${name}`, dist)),
    })
  }
}

createServer((request, response) => {
  const { hostname, pathname } = new URL(request.url ?? '/', `http://${request.headers.host}`)
  // By its address, which only these tests have, the application.
  const name = hostname === '127.0.0.1' ? names.application : hostname
  // `/orgs/*`: every path that begins so.
  const below = () =>
    [...answers.keys()].find(
      (at) => at.endsWith('*') && (name + pathname).startsWith(at.slice(0, -1)),
    )
  const answer = answers.get(name + pathname) ?? answers.get(below() ?? '')
  response.writeHead(answer ? 200 : 404, answer?.headers ?? everywhere).end(answer?.body)
}).listen(port, '127.0.0.1')
