// While Konklav refuses attempts as rate-limited, the page counts down the
// wait its `Retry-After` named and offers no retry until it is over
// (`r[oidc.provider.login-page.errors]`). One countdown serves the whole
// page: Konklav limits per identifier and per address, not per view.

import { remainingSeconds } from "./wait";

/** The wait when Konklav names none: its limits' shortest, a minute. */
const DEFAULT_WAIT_SECONDS = 60;

let until: number | null = $state(null);
let now: number = $state(Date.now());
let timer: ReturnType<typeof setInterval> | undefined;

/** The countdown, read reactively by the views. */
export const limit = {
  /** Whole seconds until the person may try again; 0 when they may. */
  get remaining(): number {
    return remainingSeconds(until, now);
  },
  /** Whether the page is waiting out a rate limit. */
  get active(): boolean {
    return remainingSeconds(until, now) > 0;
  },
};

// r[impl oidc.provider.login-page.errors]
/** Starts (or restarts) the countdown after a `RATE_LIMITED` answer. */
export function pause(seconds: number | undefined) {
  now = Date.now();
  until = now + (seconds ?? DEFAULT_WAIT_SECONDS) * 1000;
  if (typeof setInterval === "undefined") return;
  clearInterval(timer);
  timer = setInterval(() => {
    now = Date.now();
    if (until === null || now >= until) {
      until = null;
      clearInterval(timer);
      timer = undefined;
    }
  }, 1000);
}
