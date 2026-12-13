// What a person signed in on the login page, without a login request, can
// do to their own account. Kept apart from the views so it can be tested.

import type { Konklav } from "./api";
import { t } from "./i18n";
import { createCredential, type CreationOptionsJson } from "./webauthn";

/** The part of `Konklav` these calls need. */
export type Caller = Pick<Konklav, "call">;

/** What `GET /v1/credentials` answers for one credential. */
export interface OwnCredential {
  id: string;
  kind: "password" | "secret_key" | "email_link" | "phone_otp" | "federated" | "client" | "public_key" | string;
  created_at: string;
  mfa_factors_required: number;
  email?: string;
  phone?: string;
  provider?: string;
}

/** What `GET /v1/passkeys` answers for one passkey. */
export interface OwnPasskey {
  id: string;
  label: string;
  created_at: string;
  last_used_at?: string | null;
}

/** What `GET /v1/mfa` answers for one factor. */
export interface OwnFactor {
  id: string;
  kind: "totp" | "email_code" | string;
  active: boolean;
  created_at: string;
}

/**
 * Changes the password. Konklav keeps this session and ends the subject's
 * others, which the page then tells the person.
 */
// r[impl oidc.provider.login-page.password-change]
export async function changePassword(konklav: Caller, current: string, password: string): Promise<string> {
  await konklav.call("POST", "/password/change", { current, new: password });
  return t("account.passwordChanged");
}

/** Ends every other session of the person's, keeping this one. */
// r[impl oidc.provider.login-page.sign-out-others]
export async function signOutOthers(konklav: Caller): Promise<string> {
  await konklav.call("POST", "/sign-out/others");
  return t("account.signedOutOthers");
}

/**
 * Whom the person is signed in as, for people to read: the email address
 * (or phone number) of their first credential that has one.
 */
export function shownIdentity(credentials: readonly OwnCredential[]): string | null {
  for (const kind of ["password", "email_link", "federated", "phone_otp"]) {
    const found = credentials.find((c) => c.kind === kind && (c.email ?? c.phone));
    if (found) return (found.email ?? found.phone)!;
  }
  return null;
}

/** The most MFA factors any of the person's sign-in credentials requires. */
export function factorsRequired(credentials: readonly OwnCredential[]): number {
  return credentials.reduce((most, c) => Math.max(most, c.mfa_factors_required), 0);
}

/**
 * Why a factor can't be removed, or null when it can: removing an active
 * factor mustn't leave fewer than the account requires to sign in.
 */
// r[impl oidc.provider.login-page.factors]
export function factorRemovalProblem(factor: OwnFactor, factors: readonly OwnFactor[], required: number): string | null {
  if (!factor.active) return null;
  const left = factors.filter((f) => f.active).length - 1;
  if (left >= required) return null;
  return required === 1 ? t("account.factorRequired") : t("account.factorsRequired", { count: required });
}

/** Registers a passkey under `label`; null when the person cancels. */
// r[impl oidc.provider.login-page.passkeys]
export async function registerPasskey(
  konklav: Caller,
  label: string,
  create: (options: CreationOptionsJson) => Promise<Record<string, unknown> | null> = createCredential,
): Promise<OwnPasskey | null> {
  const { ceremony, options } = await konklav.call<{ ceremony: string; options: CreationOptionsJson }>(
    "POST",
    "/passkeys/registration/options",
    { label },
  );
  const credential = await create(options);
  if (!credential) return null;
  return konklav.call<OwnPasskey>("POST", "/passkeys/registration", { ceremony, credential });
}

/** Removes a passkey. */
// r[impl oidc.provider.login-page.passkeys]
export async function removePasskey(konklav: Caller, id: string): Promise<void> {
  await konklav.call("DELETE", `/passkeys/${encodeURIComponent(id)}`);
}

/** Removes an MFA factor. */
// r[impl oidc.provider.login-page.factors]
export async function removeFactor(konklav: Caller, id: string): Promise<void> {
  await konklav.call("DELETE", `/mfa/${encodeURIComponent(id)}`);
}

/** Enrolls an email-code factor; Konklav sends its first code. */
// r[impl oidc.provider.login-page.factors]
export async function enrollEmailFactor(konklav: Caller, email: string): Promise<OwnFactor> {
  return konklav.call<OwnFactor>("POST", "/mfa/email", { email });
}

/** Activates a factor with a code from it. */
export async function activateFactor(konklav: Caller, id: string, code: string): Promise<void> {
  await konklav.call("POST", `/mfa/${encodeURIComponent(id)}/activate`, { code: code.trim() });
}

/**
 * Starts linking an identity provider's account to the person signed in:
 * the browser goes to the address this answers, and the provider sends it
 * back to `returnTo` with `?linked=true` or `?error=…`.
 */
// r[impl oidc.provider.login-page.provider-link]
export async function startLink(konklav: Caller, provider: string, returnTo: string | null): Promise<string> {
  const { authorization_url } = await konklav.call<{ authorization_url: string }>(
    "POST",
    `/credentials/oidc/${encodeURIComponent(provider)}/link`,
    returnTo ? { return_to: returnTo } : {},
  );
  return authorization_url;
}

/** The identity providers the person hasn't linked yet, in the order offered. */
// r[impl oidc.provider.login-page.provider-link]
export function unlinked<P extends { id: string }>(providers: readonly P[], credentials: readonly OwnCredential[]): P[] {
  const linked = new Set(credentials.filter((c) => c.kind === "federated").map((c) => c.provider));
  return providers.filter((p) => !linked.has(p.id));
}
