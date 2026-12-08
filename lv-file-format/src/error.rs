//! Typed parse errors shared by format readers and writers.

use std::borrow::Cow;
use std::fmt;

/// A format parsing error classified by whether input is malformed, unsupported, or over limit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    Malformed(Cow<'static, str>),
    Unsupported(Cow<'static, str>),
    Limit(Cow<'static, str>),
}

impl Error {
    /// Creates a malformed-input error.
    pub fn malformed(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Malformed(message.into())
    }

    /// Creates an unsupported-format error.
    pub fn unsupported(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Unsupported(message.into())
    }

    /// Creates a limit-exceeded error.
    pub fn limit(message: impl Into<Cow<'static, str>>) -> Self {
        Self::Limit(message.into())
    }
}

/// The result type used by the shared format crate.
pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Malformed(message) | Self::Unsupported(message) | Self::Limit(message) => {
                message.as_ref()
            }
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for Error {}

impl From<Error> for std::io::Error {
    fn from(error: Error) -> Self {
        Self::new(std::io::ErrorKind::InvalidData, error)
    }
}
