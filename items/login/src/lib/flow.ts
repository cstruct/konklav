// The page's decisions, kept apart from the DOM so they can be tested.

import { KonklavError } from "./api";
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

const UNAVAILABLE = "Sign-in isn't available right now. Try again later, and tell an administrator if it keeps happening.";

/**
 * A sentence for Konklav's error `code` (with the response's `status` for
 * codes the page doesn't know). Codes are stable; Konklav's `message` may
 * change between releases, so the page never shows it.
 */
// r[impl oidc.provider.login-page.errors]
export function codeText(code: string | undefined, status: number): string {
  switch (code) {
    case "INVALID_REQUEST":
      return "That wasn't accepted. Check what you entered and try again.";
    case "UNAUTHENTICATED":
    case "SESSION_ENDED":
      return "Your sign-in has ended. Sign in again.";
    case "INVALID_CREDENTIALS":
      return "That isn't right. Check it and try again.";
    case "FORBIDDEN":
      return "You aren't allowed to do that.";
    case "NOT_FOUND":
      return "That isn't available here.";
    case "CONFLICT":
      return "That conflicts with something that already exists.";
    case "SUBJECT_ERASED":
      return "This account no longer exists.";
    case "RATE_LIMITED":
      // The page counts the wait down beside this (`limit.svelte.ts`).
      return "Too many attempts.";
    case "OVERLOADED":
      return "Sign-in is busy right now. Try again in a moment.";
    case "INTERNAL":
      return "Something went wrong on the server. Try again, and tell an administrator if it keeps happening.";
    case "SIGNING_KEY_UNAVAILABLE":
    case "CLAIMS_HOOK_UNAVAILABLE":
    case "DATABASE_UNAVAILABLE":
    case "MIGRATIONS_PENDING":
      return UNAVAILABLE;
    default:
      // New codes may be added: go by the status, as Konklav advises.
      if (status >= 500) return UNAVAILABLE;
      return `Something went wrong (${code ?? status}). Try again.`;
  }
}

/** A sentence for anything a page action threw. */
export function errorText(error: unknown): string {
  if (error instanceof KonklavError) return codeText(error.code, error.status);
  // WebAuthn's refusals, such as a passkey this site can't use.
  if (typeof DOMException !== "undefined" && error instanceof DOMException)
    return "Your browser couldn't use a passkey here. Try another way to sign in.";
  // What `fetch` throws when it gets no answer at all.
  if (error instanceof TypeError) return "Couldn't reach the server. Check your connection and try again.";
  // The page's own errors are written for people already.
  if (error instanceof Error) return error.message;
  return "Something went wrong. Try again.";
}

/** A message for a failed sign-in, by Konklav's error code. */
export function signInError(code: string | undefined, fallback: string): string {
  switch (code) {
    case "INVALID_CREDENTIALS":
      return "That email address and password don't match.";
    default:
      return fallback;
  }
}

/** A message for a failed password change, by Konklav's error code. */
// r[impl oidc.provider.login-page.password-change]
export function passwordChangeError(code: string | undefined, fallback: string): string {
  switch (code) {
    case "INVALID_CREDENTIALS":
      return "Your current password isn't right.";
    case "INVALID_REQUEST":
      return `Konklav didn't accept that password. Use at least ${MIN_PASSWORD_LENGTH} characters.`;
    default:
      return fallback;
  }
}

/** A message for `?error=…` after an identity provider sent the browser back. */
export function federationError(error: string): string {
  switch (error) {
    case "account_not_linked":
      return "That account isn't linked to anyone here.";
    case "account_linked_elsewhere":
      return "That account is linked to someone else.";
    case "requirements_not_met":
      return "The identity provider's sign-in wasn't strong enough. Try again.";
    case "provider_error":
      return "The identity provider refused the sign-in.";
    default:
      return "The identity provider sign-in failed. Try again, or sign in another way.";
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
      return signingUp
        ? "There's already an account with that email address. Sign in instead."
        : "You're already a member there through another invite.";
    case "INVALID_CREDENTIALS":
      return signingUp
        ? "This invite has expired or was already used."
        : "That password isn't right, or this invite has expired or was already used.";
    default:
      return signInError(code, fallback);
  }
}

/** A message for a failed password reset, by Konklav's error code. */
export function resetError(code: string | undefined, fallback: string): string {
  switch (code) {
    case "INVALID_CREDENTIALS":
      return "This reset link has expired or was already used. Ask for a new one.";
    case "INVALID_REQUEST":
      return `Konklav didn't accept that password. Use at least ${MIN_PASSWORD_LENGTH} characters.`;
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
  if ([...password].length < MIN_PASSWORD_LENGTH)
    return `Use at least ${MIN_PASSWORD_LENGTH} characters.`;
  if (password !== repeated) return "The passwords don't match.";
  return null;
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

/** A TOTP seed in groups of four, easier to type. */
export function groupedSecret(secret: string): string {
  return secret.match(/.{1,4}/g)?.join(" ") ?? secret;
}
