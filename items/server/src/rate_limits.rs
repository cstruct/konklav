//! Login rate limits: how many failures, codes sent or ceremonies started
//! each window allows. Every window of a limit applies at once.

use chrono::Duration;

/// One window of a limit: at most `limit` in the last `seconds`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub seconds: i64,
    pub limit: i64,
}

impl Window {
    #[must_use]
    pub const fn new(seconds: i64, limit: i64) -> Self {
        Self { seconds, limit }
    }

    #[must_use]
    pub fn duration(self) -> Duration {
        Duration::seconds(self.seconds)
    }
}

const MINUTES_10: i64 = 10 * 60;
const HOUR: i64 = 60 * 60;
const DAY: i64 = 24 * 60 * 60;

/// The longest window a limit may have. Rows are kept as long as the
/// longest window, so this bounds how long login attempts and challenges
/// stay in the database.
pub const MAX_WINDOW_SECONDS: i64 = 30 * DAY;

// r[impl authn.login.rate-limit.config]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateLimits {
    /// Failed sign-ins per login identifier and credential kind.
    pub identifier: Vec<Window>,
    /// Failed sign-ins and invite-token checks per client address, across
    /// identifiers. Looser than per identifier: many people can share an
    /// address.
    pub address: Vec<Window>,
    /// Codes and links sent per recipient and purpose. Each code allows a
    /// few guesses, so this also bounds how many can be guessed against.
    pub codes_sent: Vec<Window>,
    /// Failed TOTP codes per factor.
    pub totp_failures: Vec<Window>,
    /// Passkey logins started per client address. Looser than failures:
    /// logins that then succeed count too.
    pub passkey_login_starts: Vec<Window>,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self {
            identifier: vec![
                Window::new(MINUTES_10, 30),
                Window::new(HOUR, 60),
                Window::new(DAY, 120),
            ],
            address: vec![Window::new(MINUTES_10, 100), Window::new(DAY, 1000)],
            codes_sent: vec![Window::new(MINUTES_10, 5), Window::new(DAY, 20)],
            totp_failures: vec![Window::new(MINUTES_10, 5), Window::new(DAY, 20)],
            passkey_login_starts: vec![Window::new(MINUTES_10, 300), Window::new(DAY, 5000)],
        }
    }
}

impl RateLimits {
    /// Each limit, by its setting's name.
    #[must_use]
    pub fn named(&self) -> [(&'static str, &[Window]); 5] {
        [
            ("identifier", &self.identifier),
            ("address", &self.address),
            ("codes_sent", &self.codes_sent),
            ("totp_failures", &self.totp_failures),
            ("passkey_login_starts", &self.passkey_login_starts),
        ]
    }

    /// Every problem with the limits: an empty limit, or a window or count
    /// out of range.
    // r[impl authn.login.rate-limit.config]
    pub fn check(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        for (name, windows) in self.named() {
            if windows.is_empty() {
                problems.push(format!("rate_limits.{name}: needs at least one window"));
            }
            for window in windows {
                if !(1..=MAX_WINDOW_SECONDS).contains(&window.seconds) {
                    problems.push(format!(
                        "rate_limits.{name}: window_seconds must be between 1 and \
                         {MAX_WINDOW_SECONDS}, not {}",
                        window.seconds
                    ));
                }
                if window.limit < 1 {
                    problems.push(format!(
                        "rate_limits.{name}: limit must be at least 1, not {}",
                        window.limit
                    ));
                }
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("\n"))
        }
    }

    /// How long challenges are kept after they were created: send and
    /// passkey-start limits count them over their windows.
    #[must_use]
    pub fn challenge_window(&self) -> Duration {
        longest(&[&self.codes_sent, &self.passkey_login_starts])
    }

    /// How long login attempts are kept: failure limits count them over
    /// their windows.
    #[must_use]
    pub fn attempt_window(&self) -> Duration {
        longest(&[&self.identifier, &self.address, &self.totp_failures])
    }
}

fn longest(limits: &[&[Window]]) -> Duration {
    Duration::seconds(
        limits
            .iter()
            .flat_map(|windows| windows.iter().map(|window| window.seconds))
            .max()
            .unwrap_or(0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_valid_and_keep_rows_a_day() {
        let limits = RateLimits::default();
        assert_eq!(limits.check(), Ok(()));
        assert_eq!(limits.challenge_window(), Duration::days(1));
        assert_eq!(limits.attempt_window(), Duration::days(1));
    }

    // r[verify authn.login.rate-limit.config]
    #[test]
    fn empty_limits_and_out_of_range_windows_are_refused() {
        let limits = RateLimits {
            identifier: Vec::new(),
            totp_failures: vec![Window::new(0, 5), Window::new(MAX_WINDOW_SECONDS + 1, 0)],
            ..RateLimits::default()
        };
        let error = limits.check().unwrap_err();
        assert!(
            error.contains("rate_limits.identifier: needs at least one window"),
            "{error}"
        );
        assert!(error.contains("not 0\n"), "{error}");
        assert!(
            error.contains(&format!("not {}", MAX_WINDOW_SECONDS + 1)),
            "{error}"
        );
        assert!(error.contains("limit must be at least 1, not 0"), "{error}");
        assert_eq!(error.lines().count(), 4, "{error}");
    }
}
