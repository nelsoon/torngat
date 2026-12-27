/** The origins of the operator's three names, which `torngatd web` writes into each page. */
function origin(name: 'api' | 'sign-in' | 'application'): string {
  const meta = document.querySelector<HTMLMetaElement>(`meta[name="torngat-${name}"]`)
  return meta?.content ?? ''
}

export const api = (path: string) => origin('api') + path

/** The application's page of the organization `org`. */
export const applicationOf = (org: string) => `${origin('application')}/orgs/${org}`

/** The sign-in's page, with the organization filled in. */
export const signInTo = (org: string) => `${origin('sign-in')}/#${org}`

/** Whether `text` can be an organization's name, as the API reads one. */
export const isName = (text: string) => /^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/.test(text)
