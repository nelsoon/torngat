import {
  createRootRoute,
  createRoute,
  createRouter,
  type RouterHistory,
} from '@tanstack/react-router'

import { isName } from '../shared/config'
import { Shell, Title } from '../shared/parts'
import { strings } from '../strings'
import { Home } from './Home'
import { Organization } from './Organization'

const rootRoute = createRootRoute({ notFoundComponent: NoPage })
const homeRoute = createRoute({ getParentRoute: () => rootRoute, path: '/', component: Home })
const orgRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/orgs/$org',
  component: function OrganizationPage() {
    const { org } = orgRoute.useParams()
    // Put into a path of the API, so it has to be a name.
    return isName(org) ? <Organization key={org} org={org} /> : <NoPage />
  },
})
const routeTree = rootRoute.addChildren([homeRoute, orgRoute])

function NoPage() {
  return (
    <Shell>
      <Title first>{strings.application.noPage}</Title>
    </Shell>
  )
}

export function makeRouter(history?: RouterHistory) {
  return createRouter({ routeTree, ...(history && { history }) })
}

declare module '@tanstack/react-router' {
  interface Register {
    router: ReturnType<typeof makeRouter>
  }
}
