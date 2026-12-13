// Passkeys in the sign-in form's autofill
// (`r[oidc.provider.login-page.passkey-autofill]`). A conditional request
// waits for as long as the form is shown, but the ceremony behind it
// expires after five minutes, so the request is renewed before then.

/** Renew before Konklav's five-minute passkey ceremony expires. */
export const RENEW_AFTER_MS = 4 * 60 * 1000;

/** One conditional request: resolves with what was chosen, or null when aborted. */
export type Ask<T> = (signal: AbortSignal) => Promise<T | null>;

/**
 * Keeps a conditional passkey request open until `signal` aborts: asks,
 * and asks again each time `renewAfter` passes without a passkey chosen.
 * Calls `chosen` with the first passkey chosen and stops. Stops too when the
 * browser ends a request by itself.
 */
// r[impl oidc.provider.login-page.passkey-autofill]
export async function offerPasskeys<T>(
  ask: Ask<T>,
  chosen: (found: T) => void,
  signal: AbortSignal,
  renewAfter: number = RENEW_AFTER_MS,
): Promise<void> {
  while (!signal.aborted) {
    const round = new AbortController();
    const abort = () => round.abort();
    signal.addEventListener("abort", abort, { once: true });
    let renewing = false;
    const timer = setTimeout(() => {
      renewing = true;
      round.abort();
    }, renewAfter);
    try {
      const found = await ask(round.signal);
      if (found !== null && !signal.aborted) {
        chosen(found);
        return;
      }
      // Only a renewal asks again: a browser that refuses at once must not
      // make the page start ceremonies in a loop.
      if (!renewing) return;
    } finally {
      clearTimeout(timer);
      signal.removeEventListener("abort", abort);
    }
  }
}
