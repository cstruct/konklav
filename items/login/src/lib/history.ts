// Which views the tab's history steps back from. A view opened by a button
// from sign-in or the account gets a history entry, so the browser's Back
// returns to where it was opened instead of leaving the page, and with it
// a login request.

const NESTED = {
  "reset-start": "sign-in",
  "sign-up": "sign-in",
  "email-link": "sign-in",
  phone: "sign-in",
  "change-password": "account",
  totp: "account",
} as const;

export type Nested = keyof typeof NESTED;

/** Whether a view is one Back steps back from. */
export function isNested(kind: string): kind is Nested {
  return Object.hasOwn(NESTED, kind);
}

/** The view Back returns to from a nested one. */
export function backTo(kind: Nested): (typeof NESTED)[Nested] {
  return NESTED[kind];
}
