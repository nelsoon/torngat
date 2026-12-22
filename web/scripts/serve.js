// Serves dist/ with the headers of headers.js, for the browser tests only.
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { extname, join, normalize } from 'node:path'
import { fileURLToPath } from 'node:url'

import { securityHeaders } from '../headers.js'

const dist = fileURLToPath(new URL('../dist/', import.meta.url))
/** @type {Record<string, string>} */
const types = {
  '.css': 'text/css; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
}

createServer(async (request, response) => {
  const path = normalize(new URL(request.url ?? '/', 'http://localhost').pathname)
  // Every path without a file extension is a page of the router.
  const file = extname(path) ? path : 'index.html'
  try {
    const body = await readFile(join(dist, file))
    response.writeHead(200, {
      ...securityHeaders,
      'Content-Type': types[extname(file)] ?? 'application/octet-stream',
    })
    response.end(body)
  } catch {
    response.writeHead(404, securityHeaders).end()
  }
}).listen(Number(process.env.PORT ?? 4173), '127.0.0.1')
