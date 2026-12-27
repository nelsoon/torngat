import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'

import { arrive, Sso } from './Sso'
import '../styles.css'

const arrived = arrive()

const root = document.getElementById('root')
if (root) {
  createRoot(root).render(
    <StrictMode>
      <Sso {...arrived} />
    </StrictMode>,
  )
}
