// Arithmetic for the rate-limit countdown, kept apart from the reactive
// state in `limit.svelte.ts` so it can be tested.

import { t } from "./i18n";

/** Whole seconds from `now` until `until` (both milliseconds); 0 once past. */
export function remainingSeconds(until: number | null, now: number): number {
  if (until === null) return 0;
  return Math.max(0, Math.ceil((until - now) / 1000));
}

/** A wait as people read it: `0:45`, `1:30`, `12:05`. */
export function formatWait(seconds: number): string {
  const whole = Math.max(0, Math.ceil(seconds));
  const minutes = Math.floor(whole / 60);
  const rest = whole % 60;
  return `${minutes}:${String(rest).padStart(2, "0")}`;
}

/** A wait in words, by the minute: "about a minute", "about 3 minutes". */
export function roughWait(seconds: number): string {
  const minutes = Math.max(1, Math.ceil(seconds / 60));
  return minutes === 1 ? t("limit.aboutMinute") : t("limit.aboutMinutes", { count: minutes });
}
