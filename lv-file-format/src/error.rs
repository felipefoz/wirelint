//! Typed parse errors shared by format readers and writers.

use std::fmt;

/// A format parsing error classified by whether input is malformed, unsupported, or over limit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    Malformed(&'static str),
    Unsupported(&'static str),
    Limit(&'static str),
}

/// The result type used by the shared format crate.
pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Malformed(message) | Self::Unsupported(message) | Self::Limit(message) => message,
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
