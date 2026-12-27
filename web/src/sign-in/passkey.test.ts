import { afterEach, expect, test, vi } from 'vitest'

import { show } from './passkey'

afterEach(() => vi.unstubAllGlobals())

test('a browser that gave up before this clock says so is told as over', async () => {
  vi.stubGlobal('PublicKeyCredential', class {})
  const get = () => Promise.reject(new DOMException('', 'TimeoutError'))
  vi.stubGlobal('navigator', { credentials: { get } })
  const challenge = { challenge: '', rp_id: '', sealed: '', expires_in: 60 }
  const waits = {
    signal: new AbortController().signal,
    onWait: () => undefined,
    onDevice: () => undefined,
  }
  const shown = show({ ...challenge, until: Date.now() + 60_000 }, waits)
  await expect(shown).rejects.toMatchObject({ kind: 'over' })
})
