import type { Kind } from './shared/problem'

/** What a person reads when a step did not go on, unless the step has its own words for it. */
const problems: Record<Kind, (org: string) => string> = {
  refused: (org) =>
    `This passkey does not open an emergency account of ${org}. Check the organization's name, or ask who runs the platform.`,
  over: () => 'That took too long, or the platform was just restarted. Try again.',
  frozen: (org) => `${org} is frozen by the platform. No passkey can be added now.`,
  inUse: (org) =>
    `${org} is in use already, so this code can no longer be used. Ask who runs the platform.`,
  tooMany: () => 'Too many tries were refused from your network. Wait a minute, then try again.',
  busy: () => 'The platform is busy. Try again in a moment.',
  unreachable: () => 'The platform cannot be reached. Check your connection, then try again.',
  failed: () => 'Something went wrong. Try again, and if it stays, ask who runs the platform.',
  untouched: () =>
    'Nothing happened yet. Have your security key plugged in, or your phone near, then try again. A security key needs a PIN.',
  there: () => 'This device has a passkey of the account already. Use another one.',
  cannot: () => 'This device cannot keep a passkey. If it is a security key, give it a PIN first.',
  noPasskeys: () => 'This browser cannot use a passkey. Use another browser.',
}

/** Every text the interface shows, so that a second language is a file. */
export const strings = {
  product: 'Torngat',
  darkTheme: 'Dark theme',
  back: 'Back',
  problems,
  tryingAgain: (seconds: number) => `The platform is busy: trying again in ${seconds} s`,

  organization: 'Organization',
  organizationHint: 'Its short name, such as acme.',
  noName: 'Small letters, digits and dashes, a letter first: 63 at most.',

  signIn: {
    title: 'Sign in',
    emergency: 'Use the emergency account',
    code: 'I have a code',
    waiting: 'Follow your browser: it asks for the passkey.',

    account: (org: string) => `Emergency account of ${org}`,
    accountText:
      'For when nobody can sign in the usual way. Have the security key, phone or computer that keeps its passkey ready.',
    withPasskey: 'Sign in with the passkey',
    another: 'Add another passkey',

    codeTitle: (org: string) => `Make a passkey for ${org}`,
    codeText:
      'It opens the emergency account, and earlier ones stop working. Whoever has it can do everything in the organization.',
    codeLabel: 'Code',
    codeHint: 'It begins with torngate1.',
    noCode: 'That is not a whole code. Copy all of it.',
    nameLabel: 'Name of the new passkey',
    nameHint: 'Where it is kept, not whose it is: such as "safe in the office".',
    noPasskeyName: 'A name of 1 to 64 characters.',
    makeIt: 'Make the passkey',

    addTitle: (org: string) => `Add a passkey to ${org}`,
    addText: 'First show a passkey that the account has. Then the new one is made and shown once.',
    showOld: 'Show a passkey the account has',
    newTitle: 'Now the new one',
    newText: 'Put the first device away and have the new one ready. You have about a minute.',

    confirmTitle: 'Show the new passkey once',
    confirmText: 'Until you do, it does not count. You have about a minute.',
    confirmIt: 'Show the new passkey',

    doneTitle: 'The passkey is ready',
    doneText: (name: string, org: string) => `"${name}" now opens the emergency account of ${org}.`,
    doneMore: 'Have a second one, kept in another place: a lost passkey cannot be made again.',
    signInNow: 'Sign in now',

    /** With a code. */
    codeProblems: {
      refused: () =>
        'This code does not work, or no longer. Check the organization, then ask for a new code.',
      over: () => 'That took too long, or the device was not accepted. Begin again.',
    },
    /** One more. */
    addProblems: {
      over: () =>
        'That took too long, or the account has four passkeys already, or one of that name. Begin again.',
    },
    /** After the last request, which may have been carried out. */
    maybeDone:
      'If you had just shown the new passkey, it may be ready all the same: try to sign in with it.',
  },

  application: {
    open: 'Open',
    signedInTo: 'Signed in to',
    as: 'As',
    emergencyAccount: 'the emergency account',
    person: (name: string, provider: string) => `${name}, of ${provider}`,
    until: 'Until',
    ending: (minutes: number) =>
      `Your session ends in ${minutes === 1 ? 'a minute' : `${minutes} minutes`}. Finish what you do, then sign in again.`,
    nothingHere: 'Nothing can be managed here yet: use the torngat command.',
    signOut: 'Sign out',
    notSignedOut: 'You may still be signed in.',
    looking: 'Looking who is signed in…',
    signedOut: (org: string) => `You are signed out of ${org}`,
    over: (org: string) => `Your session at ${org} is over`,
    nobody: (org: string) => `You are not signed in to ${org}`,
    notShown: (org: string) => `${org} cannot be shown now`,
    signIn: 'Sign in',
    again: 'Try again',
    noPage: 'There is no such page',
  },
} as const
