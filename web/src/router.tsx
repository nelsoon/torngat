import {
  createRootRoute,
  createRoute,
  createRouter,
  type RouterHistory,
} from '@tanstack/react-router'

import { App } from './App'

const rootRoute = createRootRoute()
const homeRoute = createRoute({ getParentRoute: () => rootRoute, path: '/', component: App })
const routeTree = rootRoute.addChildren([homeRoute])

export function makeRouter(history?: RouterHistory) {
  return createRouter({ routeTree, ...(history && { history }) })
}

declare module '@tanstack/react-router' {
  interface Register {
    router: ReturnType<typeof makeRouter>
  }
}
