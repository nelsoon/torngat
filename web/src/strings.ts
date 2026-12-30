import type { Kind } from './shared/problem'

/** What a person reads when a step did not go on, unless the step has its own words for it. */
const problems: Record<Kind, (org: string) => string> = {
  refused: (org) =>
    `This passkey did not open the emergency account of ${org}. Try once more. If it stays so, check the organization's name, or ask who runs the platform.`,
  invalid: () => 'The platform did not take what was sent. Check what you typed, then try again.',
  over: () => 'That took too long, or the platform was just restarted. Try again.',
  frozen: (org) => `${org} is frozen by the platform. No passkey can be added now.`,
  inUse: (org) =>
    `${org} is in use already, so this code can no longer be used. Ask who runs the platform.`,
  tooMany: () => 'Too many tries were refused from your network. Wait a minute, then try again.',
  personFull: () =>
    'You have eight sessions of the command line, so there is no place for one here. End one with "torngat logout", then sign in again.',
  organizationFull: (org) =>
    `${org} has as many sessions as it can have. Sign out where you do not need yours, or ask its administrator.`,
  busy: () => 'The platform is busy. Try again in a moment.',
  unreachable: () => 'The platform cannot be reached. Check your connection, then try again.',
  failed: () => 'Something went wrong. Try again, and if it stays, ask who runs the platform.',
  untouched: () =>
    'Nothing happened yet. Have your security key plugged in, or your phone near, then try again. A security key needs a PIN.',
  another: () => 'That was another passkey. Show the one that you just made.',
  there: () => 'This device has a passkey of the account already. Use another one.',
  cannot: () => 'This device cannot keep a passkey. If it is a security key, give it a PIN first.',
  noPasskeys: () => 'This browser cannot use a passkey. Use another browser.',
  notBegun: () => 'This sign-in was not begun here, or is over. Begin again.',
  noStorage: () =>
    'Your browser does not let this page keep anything. Allow site data for it, then begin again.',
  saidNo: () => "Your company's sign-in did not let you in. Begin again, or ask who runs it.",
  provider: () =>
    "Your company's sign-in cannot be used from here: it cannot be reached, or is not set up for a browser. Try again later, or tell your organization's administrator.",
}

/** The same for a local user. */
const userProblems: Partial<typeof problems> = {
  refused: (org) =>
    `This passkey did not sign you in to ${org}. Try once more. If it stays so, check the organization's name, or ask its administrator.`,
}

/** What went wrong with an account's passkey. */
export const problemOf = (of: { org: string; kind: 'emergency' | 'user' }, kind: Kind) =>
  ((of.kind === 'user' && userProblems[kind]) || problems[kind])(of.org)

/** The same where no passkey is asked for. */
const companyProblems: Partial<typeof problems> = {
  refused: () =>
    "The platform did not accept your company's sign-in. Begin again. If it stays so, tell your organization's administrator.",
  over: () => 'That took too long, or the sign-in was changed meanwhile. Begin again.',
}

/** Every text the interface shows, so that a second language is a file. */
export const strings = {
  product: 'Torngat',
  darkTheme: 'Dark theme',
  back: 'Back',
  problems,
  tryingAgain: (seconds: number) => `The platform is busy: trying again in ${seconds} s`,

  asking: 'Asking the platform…',

  organization: 'Organization',
  organizationHint: 'Its short name, such as acme.',
  noName: 'Small letters, digits and dashes, a letter first: 63 at most.',

  signIn: {
    title: 'Sign in',
    company: 'Sign in with your company account',
    companyTitle: (org: string) => `Sign in to ${org}`,
    companyText: 'You go to the page where you always sign in, and come back here.',
    /** `name` where there are several, as two can be at one address. */
    goTo: (host: string, name: string | false) => `Go to ${host}${name ? ` (${name})` : ''}`,
    noCompany: (org: string) => `Nobody signs in to ${org} here with a company account`,
    noCompanyText:
      "Check the organization's name. If it is right, sign in with the torngat command, or ask your organization's administrator.",
    user: 'Sign in with a passkey',
    emergency: 'Use the emergency account',
    code: 'I have a code for the emergency account',
    userCode: 'I have a code',
    waiting: 'Follow your browser: it asks for the passkey.',

    accounts: {
      emergency: {
        title: (org: string) => `Emergency account of ${org}`,
        text: 'For when nobody can sign in the usual way. Have the security key, phone or computer that keeps its passkey ready.',
        codeText:
          'It opens the emergency account, and earlier ones stop working. Whoever has it can do everything in the organization.',
        codeRefused:
          'This code does not work, or no longer. Check the organization, then ask for a new code.',
        doneText: (name: string, org: string) =>
          `"${name}" now opens the emergency account of ${org}.`,
        programText: (org: string) =>
          `The torngat command on this computer gets full control of ${org} for one hour. It signs in as the emergency account.`,
        programClose: 'Close this page if you did not just type torngat login --emergency.',
      },
      user: {
        title: (org: string) => `Sign in to ${org} with a passkey`,
        text: 'The first time, choose "I have a code".',
        codeText: 'It signs you in from now on, and earlier ones stop working.',
        codeRefused:
          "This code does not work, or no longer. Check the organization and your user name, then ask your organization's administrator for a new code.",
        doneText: (name: string, org: string) => `"${name}" now signs you in to ${org}.`,
        programText: (org: string) =>
          `The torngat command on this computer signs in to ${org} as you, a local user, and can do there what you can.`,
        programClose: 'Close this page if you did not just type torngat login --user.',
      },
    },
    withPasskey: 'Sign in with the passkey',
    another: 'Add another passkey',

    program: (org: string) => `Let the torngat command into ${org}?`,
    programLetIn: 'Let it in with the passkey',

    codeTitle: (org: string) => `Make a passkey for ${org}`,
    userLabel: 'User name',
    userHint: 'The one that came with your code, such as marie.',
    codeLabel: 'Code',
    codeHint: 'It begins with torngate1.',
    noCode: 'That is not a whole code. Copy all of it.',
    nameLabel: 'Name of the new passkey',
    nameHint: 'Where it is kept, not whose it is: such as "safe in the office".',
    noPasskeyName:
      'A name of 1 to 64 characters, and no hidden ones: type it anew if it looks right.',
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
    doneMore: 'Have a second one, kept in another place: a lost passkey cannot be made again.',
    signInNow: 'Sign in now',

    /** One answer of the API has several causes: those that a step can have. */
    over: {
      /** With a code: nothing was asked of a device yet, and it takes the place of all passkeys. */
      code: 'Something changed meanwhile. Begin again.',
      begin: 'That took too long, or the account has four passkeys already. Begin again.',
      enrol: 'That took too long, or the device was not accepted. Begin again.',
      confirm:
        'That took too long, that name is taken, or the passkey was not accepted. Begin again.',
    },
    /** After the last request, which may have been carried out: the browser itself can send it twice. */
    maybeDone:
      'If you had just shown the new passkey, it may be ready all the same: try to sign in with it.',
  },

  sso: {
    title: (org: string) => `Signing in to ${org}`,
    going: 'One moment…',
    beginAgain: 'Begin again',
    problem: (kind: Kind, org: string) => (companyProblems[kind] ?? problems[kind])(org),
    toRegister: (address: string) =>
      `For the administrator: at the identity provider, a public client for a web page needs exactly this return address: ${address}`,
  },

  application: {
    open: 'Open',
    signedInTo: 'Signed in to',
    as: 'As',
    emergencyAccount: 'the emergency account',
    localUser: 'a local user',
    person: (name: string, provider: string) => `${name}, of ${provider}`,
    until: 'Until',
    ending: (minutes: number) =>
      `Your session ends in ${minutes === 1 ? 'a minute' : `${minutes} minutes`}. Finish what you do, then sign in again.`,
    nothingHere: 'Nothing can be changed here yet: use the torngat command.',
    /** The command signs none of them in. */
    localCannot: 'Nothing can be changed here yet.',
    emergencyCannot:
      'So far this account can only sign in and add a passkey here. To change something, use the torngat command: torngat login --emergency.',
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
