// The page's decisions, kept apart from the DOM so they can be tested.

import { KonklavError } from "./api";
import { t } from "./i18n";
import { isNative, prompts, type LoginRequest } from "./login-request";

/** What the page does once it knows the request and whether someone is signed in. */
export type Start =
  /** The address named a request that isn't one, or that has expired. */
  | { kind: "expired" }
  /** Single sign-on: accept the request with the session there is. */
  | { kind: "accept" }
  /** Answer the client without showing anything. */
  | { kind: "reject"; error: "login_required" }
  | { kind: "sign-in" }
  /** Opened without a request: show who is signed in. */
  | { kind: "account" };

/**
 * Whether to look for an existing sign-in: not with `prompt=login`, which
 * asks for a fresh one.
 */
export function shouldRestore(request: LoginRequest | null): boolean {
  return !prompts(request).has("login");
}

export function start(request: LoginRequest | null, expired: boolean, signedIn: boolean): Start {
  if (expired) return { kind: "expired" };
  if (request && signedIn) return { kind: "accept" };
  if (request && prompts(request).has("none")) return { kind: "reject", error: "login_required" };
  if (signedIn) return { kind: "account" };
  return { kind: "sign-in" };
}

/**
 * After accepting failed for a session there was already, such as one too
 * old for the request's `max_age`: `prompt=none` must not show anything, so
 * the client is told a login is required; otherwise the person signs in
 * again.
 */
export function afterRefusedAccept(request: LoginRequest): Start {
  return prompts(request).has("none") ? { kind: "reject", error: "login_required" } : { kind: "sign-in" };
}

/**
 * The tenant to enter before accepting: the one the request asks for
 * (`tenant:<id>`), when the session isn't in it already.
 */
export function tenantToEnter(request: LoginRequest | null, currentTenant: string | undefined): string | null {
  const wanted = request?.tenant ?? null;
  return wanted && wanted !== currentTenant ? wanted : null;
}

/**
 * A sentence for Konklav's error `code` (with the response's `status` for
 * codes the page doesn't know). Codes are stable; Konklav's `message` may
 * change between releases, so the page never shows it.
 */
// r[impl oidc.provider.login-page.errors]
export function codeText(code: string | undefined, status: number): string {
  switch (code) {
    case "INVALID_REQUEST":
      return t("error.invalidRequest");
    case "UNAUTHENTICATED":
    case "SESSION_ENDED":
      return t("error.sessionEnded");
    case "INVALID_CREDENTIALS":
      return t("error.invalidCredentials");
    case "FORBIDDEN":
      return t("error.forbidden");
    case "NOT_FOUND":
      return t("error.notFound");
    case "CONFLICT":
      return t("error.conflict");
    case "SUBJECT_ERASED":
      return t("error.erased");
    case "RATE_LIMITED":
      // The page counts the wait down beside this (`limit.svelte.ts`).
      return t("error.rateLimited");
    case "OVERLOADED":
      return t("error.overloaded");
    case "INTERNAL":
      return t("error.internal");
    case "SIGNING_KEY_UNAVAILABLE":
    case "CLAIMS_HOOK_UNAVAILABLE":
    case "DATABASE_UNAVAILABLE":
    case "MIGRATIONS_PENDING":
      return t("error.unavailable");
    default:
      // New codes may be added: go by the status, as Konklav advises.
      if (status >= 500) return t("error.unavailable");
      return t("error.unknown", { code: code ?? status });
  }
}

/** A sentence for anything a page action threw. */
export function errorText(error: unknown): string {
  if (error instanceof KonklavError) return codeText(error.code, error.status);
  // WebAuthn's refusals, such as a passkey this site can't use.
  if (typeof DOMException !== "undefined" && error instanceof DOMException) return t("error.passkeyRefused");
  // What `fetch` throws when it gets no answer at all.
  if (error instanceof TypeError) return t("error.network");
  // The page's own errors are written for people already.
  if (error instanceof Error) return error.message;
  return t("error.generic");
}

/** A message for a failed sign-in, by Konklav's error code. */
export function signInError(code: string | undefined, fallback: string): string {
  return code === "INVALID_CREDENTIALS" ? t("error.signIn") : fallback;
}

/** A message for a failed password change, by Konklav's error code. */
// r[impl oidc.provider.login-page.password-change]
export function passwordChangeError(code: string | undefined, fallback: string): string {
  switch (code) {
    case "INVALID_CREDENTIALS":
      return t("error.currentPassword");
    case "INVALID_REQUEST":
      return t("error.passwordRefused", { count: MIN_PASSWORD_LENGTH });
    default:
      return fallback;
  }
}

/** A message for a failed sign-in with an emailed link. */
// r[impl oidc.provider.login-page.passwordless]
export function emailLinkError(code: string | undefined, fallback: string): string {
  return code === "INVALID_CREDENTIALS" ? t("error.linkUsed") : fallback;
}

/** A message for a failed sign-in with a code sent by SMS. */
// r[impl oidc.provider.login-page.passwordless]
export function phoneCodeError(code: string | undefined, fallback: string): string {
  return code === "INVALID_CREDENTIALS" ? t("error.phoneCode") : fallback;
}

/** A message for `?error=…` after an identity provider sent the browser back. */
export function federationError(error: string): string {
  switch (error) {
    case "account_not_linked":
      return t("error.providerNotLinked");
    case "account_linked_elsewhere":
      return t("error.providerLinkedElsewhere");
    case "requirements_not_met":
      return t("error.providerWeak");
    case "provider_error":
      return t("error.providerRefused");
    default:
      return t("error.providerFailed");
  }
}

/** What `/v1/tenants/{id}/access-request` answers. */
export interface AccessRequest {
  id: string;
  state: "pending" | "approved" | "denied" | "withdrawn";
  created_at: string;
  decided_at?: string | null;
}

export function accessRequestPath(tenant: string): string {
  return `/tenants/${encodeURIComponent(tenant)}/access-request`;
}

/** The tenant a login request names refused the person signed in. */
export class NoAccess extends Error {
  readonly tenant: string;

  constructor(tenant: string, message: string) {
    super(message);
    this.tenant = tenant;
  }
}

/**
 * After the requested tenant refused the person: offer to request access
 * when the server takes requests, except with `prompt=none`, which must not
 * show anything.
 */
// r[impl oidc.provider.login-page.access-requests]
export function afterNoAccess(request: LoginRequest, accessRequests: boolean): Start | { kind: "ask" } {
  if (prompts(request).has("none")) return { kind: "reject", error: "login_required" };
  return accessRequests ? { kind: "ask" } : { kind: "sign-in" };
}

/**
 * Whether to ask before accepting: always for a native app's request,
 * even with a sign-in already there, since the app gets a session of its
 * own that can act for the person.
 */
// r[impl session.native-handoff.confirm]
export function needsConfirmation(request: LoginRequest | null, confirmed: boolean): boolean {
  return isNative(request) && !confirmed;
}

/** What `POST /v1/invites/preview` answers. */
export interface InvitePreview {
  state: "pending" | "redeemed";
  expires_at: string;
  link_only: boolean;
  sign_up?: boolean;
  public_metadata: Record<string, unknown>;
}

/** How the page offers to redeem an invite. */
export type InviteStep =
  /** Unknown, expired, revoked or used: the page doesn't say which. */
  | { kind: "unusable" }
  /** A link-only invite, someone signed in: redeem it as them. */
  | { kind: "confirm" }
  /** A link-only invite, nobody signed in: sign in (or sign up) first. */
  | { kind: "sign-in"; signUp: boolean }
  /** An emailed invite: the password of its address, new or existing. */
  | { kind: "password" };

/**
 * How to redeem the invite a link names, from its preview (`null` when the
 * preview failed) and whether someone is signed in.
 */
// r[impl oidc.provider.login-page.invites]
export function inviteStep(preview: InvitePreview | null, signedIn: boolean): InviteStep {
  if (!preview || preview.state !== "pending") return { kind: "unusable" };
  if (!preview.link_only) return { kind: "password" };
  if (signedIn) return { kind: "confirm" };
  return { kind: "sign-in", signUp: preview.sign_up === true };
}

/** A message for a failed redemption, by Konklav's error code. */
export function inviteError(code: string | undefined, signingUp: boolean, fallback: string): string {
  switch (code) {
    case "CONFLICT":
      return signingUp ? t("error.inviteSignUpConflict") : t("error.inviteMember");
    case "INVALID_CREDENTIALS":
      return signingUp ? t("error.inviteSignUpUsed") : t("error.invitePassword");
    default:
      return signInError(code, fallback);
  }
}

/** A message for a failed password reset, by Konklav's error code. */
export function resetError(code: string | undefined, fallback: string): string {
  switch (code) {
    case "INVALID_CREDENTIALS":
      return t("error.resetUsed");
    case "INVALID_REQUEST":
      return t("error.passwordRefused", { count: MIN_PASSWORD_LENGTH });
    default:
      return signInError(code, fallback);
  }
}

/** The page's shortest password, as Konklav's own check. */
export const MIN_PASSWORD_LENGTH = 8;

/**
 * Why a new password can't be used, before asking Konklav: too short, or
 * not typed the same twice. `null` when it can.
 */
export function newPasswordProblem(password: string, repeated: string): string | null {
  if ([...password].length < MIN_PASSWORD_LENGTH) return t("error.passwordTooShort", { count: MIN_PASSWORD_LENGTH });
  if (password !== repeated) return t("error.passwordsDiffer");
  return null;
}

/**
 * What to tell the person about a new password as they type it: whether
 * it is long enough yet, and whether the repeat differs (only once they
 * have started typing it).
 */
export function passwordFeedback(password: string, repeated: string): { longEnough: boolean; mismatch: boolean } {
  return {
    longEnough: [...password].length >= MIN_PASSWORD_LENGTH,
    mismatch: repeated.length > 0 && password !== repeated && !password.startsWith(repeated),
  };
}

/**
 * How long ago a session may have authenticated to change its factors:
 * Konklav allows ten minutes, less a margin for the time the person takes.
 */
const RECENT_AUTH_SECONDS = 10 * 60 - 60;

/**
 * Whether to step up before setting up a factor: the session's last
 * authentication (`auth_time`, Unix seconds) is too old, or unknown.
 */
// r[impl oidc.provider.login-page.totp]
export function needsStepUp(authTime: number | undefined, now: number): boolean {
  return authTime === undefined || now - authTime > RECENT_AUTH_SECONDS;
}

/**
 * Whether completing MFA starts by setting up an authenticator app: the
 * partial session's subject has no active factor to prove. Konklav allows
 * it only while the credential awaits MFA setup, and refuses otherwise.
 */
// r[impl oidc.provider.login-page.mfa-setup]
export function setsUpFactor(activeFactors: number): boolean {
  return activeFactors === 0;
}

/**
 * A phone number as Konklav keeps them (E.164): what was typed without the
 * spaces, dashes, dots and brackets people write numbers with.
 */
export function normalizePhone(typed: string): string {
  return typed.replace(/[\s().-]/g, "");
}

/** A TOTP seed in groups of four, easier to type. */
export function groupedSecret(secret: string): string {
  return secret.match(/.{1,4}/g)?.join(" ") ?? secret;
}
