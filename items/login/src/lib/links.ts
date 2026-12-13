// Links the page handles besides login requests: a password reset link
// (`#reset=<token>`), an invite link (`#invite=<token>`) and a sign-in
// link (`#email-link=<token>`). Their tokens
// travel in the fragment, which browsers never send to a server, so they
// stay out of access logs, and the page drops them from the address as
// soon as it has read them.

/** What the address's fragment asks the page to do. */
export type Link =
  | { kind: "reset"; token: string }
  | { kind: "invite"; token: string }
  | { kind: "email-link"; token: string };

/**
 * A challenge token as Konklav makes them, `<challenge id>.<secret>`: a
 * UUID, a dot, and base64url. Anything else isn't one.
 */
const TOKEN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[A-Za-z0-9_-]{16,512}$/;

/** The link in `hash` (`location.hash`), or `null` for none or a malformed one. */
// r[impl oidc.provider.login-page.link-tokens]
export function linkFrom(hash: string): Link | null {
  const params = new URLSearchParams(hash.startsWith("#") ? hash.slice(1) : hash);
  for (const kind of ["reset", "invite", "email-link"] as const) {
    const token = params.get(kind);
    if (token !== null) return TOKEN.test(token) ? { kind, token } : null;
  }
  return null;
}

/**
 * The address without its fragment, for `history.replaceState`, so the
 * token is gone from the address bar and the tab's history before the page
 * uses it.
 */
// r[impl oidc.provider.login-page.link-tokens]
export function withoutFragment(page: URL): string {
  return `${page.pathname}${page.search}`;
}

const INVITE_KEY = "konklav-login:invite";

/**
 * Keeps an invite's token in this tab while an identity provider has the
 * browser; the provider's return URL can't carry it.
 */
export function rememberInvite(token: string | null): void {
  try {
    if (token) sessionStorage.setItem(INVITE_KEY, token);
    else sessionStorage.removeItem(INVITE_KEY);
  } catch {
    // Storage disabled: the person opens the link again.
  }
}

/** The invite token kept by `rememberInvite`, removed as it is read. */
export function recallInvite(): string | null {
  try {
    const token = sessionStorage.getItem(INVITE_KEY);
    sessionStorage.removeItem(INVITE_KEY);
    return token && TOKEN.test(token) ? token : null;
  } catch {
    return null;
  }
}

const LINK_PROVIDER_KEY = "konklav-login:link-provider";

/**
 * Keeps the identity provider a sign-in went to in this tab, so that if it
 * comes back with `account_not_linked`, the page can offer to link it
 * (`r[oidc.provider.login-page.provider-link]`).
 */
export function rememberProvider(provider: string | null): void {
  try {
    if (provider) sessionStorage.setItem(LINK_PROVIDER_KEY, provider);
    else sessionStorage.removeItem(LINK_PROVIDER_KEY);
  } catch {
    // Storage disabled: the person links the provider from their account.
  }
}

/** The provider kept by `rememberProvider`, removed as it is read. */
export function recallProvider(): string | null {
  try {
    const provider = sessionStorage.getItem(LINK_PROVIDER_KEY);
    sessionStorage.removeItem(LINK_PROVIDER_KEY);
    return provider;
  } catch {
    return null;
  }
}
