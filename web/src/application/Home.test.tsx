import { createMemoryHistory, RouterProvider } from '@tanstack/react-router'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test } from 'vitest'

import { makeRouter } from './router'

afterEach(cleanup)

test("the home route shows the product's name and switches the theme", async () => {
  render(<RouterProvider router={makeRouter(createMemoryHistory({ initialEntries: ['/'] }))} />)

  expect((await screen.findByRole('heading', { level: 1 })).textContent).toBe('Torngat')
  const toggle = screen.getByRole('button', { name: 'Dark theme' })
  const before = document.documentElement.classList.contains('dark')
  fireEvent.click(toggle)
  expect(document.documentElement.classList.contains('dark')).toBe(!before)
})
