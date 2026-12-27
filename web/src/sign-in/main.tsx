import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'

import { SignIn } from './SignIn'
import '../styles.css'

const root = document.getElementById('root')
if (root) {
  createRoot(root).render(
    <StrictMode>
      <SignIn org={window.location.hash.slice(1)} />
    </StrictMode>,
  )
}
