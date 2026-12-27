import { useNavigate } from '@tanstack/react-router'

import { Asks, Press, Shell, Title, useOrganization } from '../shared/parts'
import { strings } from '../strings'

/** Asks which organization: who comes from the sign-in's page never sees it. */
export function Home() {
  const navigate = useNavigate()
  const { field, withName } = useOrganization()
  return (
    <Shell>
      <Title first>{strings.product}</Title>
      <Asks
        onSubmit={() => withName((org) => void navigate({ to: '/orgs/$org', params: { org } }))}
      >
        {field}
        <Press>{strings.application.open}</Press>
      </Asks>
    </Shell>
  )
}
