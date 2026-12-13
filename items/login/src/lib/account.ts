// What a person signed in on the login page, without a login request, can
// do to their own account. Kept apart from the views so it can be tested.

import type { Konklav } from "./api";

/** The part of `Konklav` these calls need. */
export type Caller = Pick<Konklav, "call">;

/**
 * Changes the password. Konklav keeps this session and ends the subject's
 * others, which the page then tells the person.
 */
// r[impl oidc.provider.login-page.password-change]
export async function changePassword(konklav: Caller, current: string, password: string): Promise<string> {
  await konklav.call("POST", "/password/change", { current, new: password });
  return "Your password has been changed, and you've been signed out everywhere else.";
}

/** Ends every other session of the person's, keeping this one. */
// r[impl oidc.provider.login-page.sign-out-others]
export async function signOutOthers(konklav: Caller): Promise<string> {
  await konklav.call("POST", "/sign-out/others");
  return "You've been signed out everywhere else.";
}
