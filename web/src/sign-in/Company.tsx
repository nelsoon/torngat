import { leave, pathOf, type Provider } from '../shared/journey'
import { Press, Title, Trouble, Words } from '../shared/parts'
import { request, type Waits } from '../shared/request'
import { useTask } from '../shared/useTask'
import { strings } from '../strings'

const text = strings.signIn

/** Where the people of `org` sign in. The API counts how often an address asks for nothing. */
export async function providersOf(org: string, waits: Waits): Promise<Provider[]> {
  const path = `/v1/orgs/${org}/signIn`
  return (await request<{ providers: Provider[] }>('GET', path, waits)).providers
}

/** The organization's identity providers, each by the address that a person knows it by. */
export function Company({
  org,
  providers,
  onBack,
}: {
  org: string
  providers: Provider[]
  onBack: () => void
}) {
  const { run, problem } = useTask()
  const choose = (provider: Provider) =>
    // A browser can refuse to keep anything.
    run(async () => {
      const step = { at: 'chosen', org, provider } as const
      leave(step)
      window.location.assign(pathOf(step))
    })
  const some = providers.length > 0
  return (
    <>
      <Title>{some ? text.companyTitle(org) : text.noCompany(org)}</Title>
      <Words>{some ? text.companyText : text.noCompanyText}</Words>
      {problem && <Trouble>{strings.problems[problem](org)}</Trouble>}
      {providers.map((provider) => (
        <Press key={provider.name} onPress={() => void choose(provider)}>
          {text.goTo(new URL(provider.issuer).host, providers.length > 1 && provider.name)}
        </Press>
      ))}
      <Press look="plain" onPress={onBack}>
        {strings.back}
      </Press>
    </>
  )
}
