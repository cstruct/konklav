//! The CLI's errors, and the exit code each one ends the process with.

use std::process::ExitCode;

/// Everything a command can fail with.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The command line or the configuration asks for something impossible.
    #[error("{0}")]
    Usage(String),
    /// Konklav answered with an error. `details` holds the error body's
    /// other fields, such as a failed batch's `operation`, as `name: value`
    /// lines.
    #[error("{status}: {code}: {message}{}", indented(details))]
    Api {
        status: u16,
        code: String,
        message: String,
        details: Vec<String>,
    },
    /// There is no session for the profile, or it has ended.
    #[error("{0}")]
    NotSignedIn(String),
    /// Konklav couldn't be reached.
    #[error("couldn't reach Konklav: {0}")]
    Unreachable(String),
    /// The credential store, the configuration directory or another local
    /// resource failed.
    #[error("{0}")]
    Local(String),
    /// The operator answered no to a confirmation, so nothing was done.
    #[error("{0}: nothing was changed")]
    Declined(String),
}

fn indented(details: &[String]) -> String {
    details.iter().fold(String::new(), |mut text, line| {
        text.push_str("\n  ");
        text.push_str(line);
        text
    })
}

impl Error {
    /// A usage error.
    pub fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }

    /// A local failure.
    pub fn local(message: impl Into<String>) -> Self {
        Self::Local(message.into())
    }

    /// The exit code: 1 for an error Konklav answered or a declined
    /// confirmation, 2 for a usage error, 3 when not signed in, 4 when
    /// Konklav couldn't be reached, and 5 for a local failure.
    // r[impl item.cli.exit-codes]
    #[must_use]
    pub fn exit_code(&self) -> ExitCode {
        ExitCode::from(self.code())
    }

    /// The exit code as a number.
    #[must_use]
    pub fn code(&self) -> u8 {
        match self {
            Self::Api { .. } | Self::Declined(_) => 1,
            Self::Usage(_) => 2,
            Self::NotSignedIn(_) => 3,
            Self::Unreachable(_) => 4,
            Self::Local(_) => 5,
        }
    }
}

impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        // reqwest's messages can name the URL, never a header, and the CLI
        // never puts a token in a URL.
        Self::Unreachable(error.to_string())
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    // r[verify item.cli.exit-codes]
    #[test]
    fn each_kind_of_failure_has_its_exit_code() {
        let api = Error::Api {
            status: 409,
            code: "CONFLICT".into(),
            message: "no".into(),
            details: vec!["operation: 2".into()],
        };
        assert_eq!(api.to_string(), "409: CONFLICT: no\n  operation: 2");
        assert_eq!(
            [
                api.code(),
                Error::Declined("x".into()).code(),
                Error::usage("x").code(),
                Error::NotSignedIn("x".into()).code(),
                Error::Unreachable("x".into()).code(),
                Error::local("x").code(),
            ],
            [1, 1, 2, 3, 4, 5]
        );
    }
}
