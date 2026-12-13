// What the server says about this deployment, from `config.json` next to
// the page.

export interface IdentityProvider {
  id: string;
  name: string;
}

export interface Settings {
  title: string;
  /** Whether passkey sign-in is configured. */
  passkeys: boolean;
  /** Identity providers to offer, in configuration order. */
  identity_providers: IdentityProvider[];
  /**
   * The address identity providers send the browser back to, which must be
   * one of their return URLs exactly.
   */
  return_to: string | null;
  /** Whether someone who isn't a member of the tenant a client asks for may request access. */
  access_requests: boolean;
  /** Whether to offer password reset links, which the deployment delivers. */
  // r[impl oidc.provider.login-page.password-reset]
  password_reset: boolean;
  /** Whether to offer sign-in with an emailed link, which the deployment delivers. */
  // r[impl oidc.provider.login-page.passwordless]
  email_link: boolean;
  /** Whether to offer sign-in with a code by SMS, which the deployment delivers. */
  phone_code: boolean;
  /** Whether to offer setting up email-code factors, whose codes the deployment delivers. */
  // r[impl oidc.provider.login-page.factors]
  email_factors: boolean;
  /** The colour of buttons and links, `#rrggbb`. */
  accent_color: string | null;
  /** Whether `brand/logo` serves the deployment's logo. */
  logo: boolean;
  /** Whether `brand/favicon` serves the deployment's tab icon. */
  favicon: boolean;
}

export const DEFAULTS: Settings = {
  title: "Sign in",
  passkeys: false,
  identity_providers: [],
  return_to: null,
  access_requests: false,
  password_reset: false,
  email_link: false,
  phone_code: false,
  email_factors: false,
  accent_color: null,
  logo: false,
  favicon: false,
};

export async function load(page: URL): Promise<Settings> {
  try {
    const response = await fetch(new URL("config.json", new URL("./", page)), { cache: "no-store" });
    if (!response.ok) return DEFAULTS;
    return { ...DEFAULTS, ...((await response.json()) as Partial<Settings>) };
  } catch {
    return DEFAULTS;
  }
}
