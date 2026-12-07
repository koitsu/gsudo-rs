//! Error type: a message plus the context it was reported in.
//!
//! A small replacement for the `anyhow` crate. Besides avoiding a dependency,
//! it keeps the .exe free of the builder's local paths: a library from
//! crates.io gets its source path (in the user's Cargo download folder, which
//! includes the Windows user name) stored in the program for its panic
//! messages, and no build setting on stable Rust removes that.
//!
//! `{e}` prints the outermost message; `{e:#}` prints the whole chain,
//! "outer: inner: root cause".

use std::fmt;

pub struct Error {
    /// Outermost context first; the root cause last.
    chain: Vec<String>,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn msg(message: impl fmt::Display) -> Error {
        Error { chain: vec![message.to_string()] }
    }

    /// Wraps this error in an outer message.
    pub fn context(mut self, context: impl fmt::Display) -> Error {
        self.chain.insert(0, context.to_string());
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if f.alternate() {
            f.write_str(&self.chain.join(": "))
        } else {
            f.write_str(&self.chain[0])
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.chain.join(": "))
    }
}

/// Any standard error (I/O, number parsing, ...) converts with `?`.
impl<E: std::error::Error> From<E> for Error {
    fn from(e: E) -> Error {
        Error::msg(e)
    }
}

/// `.context("...")` / `.with_context(|| ...)` on a Result or Option.
pub trait Context<T> {
    fn context(self, context: impl fmt::Display) -> Result<T>;
    fn with_context<C: fmt::Display>(self, f: impl FnOnce() -> C) -> Result<T>;
}

impl<T, E: Into<Error>> Context<T> for std::result::Result<T, E> {
    fn context(self, context: impl fmt::Display) -> Result<T> {
        self.map_err(|e| e.into().context(context))
    }
    fn with_context<C: fmt::Display>(self, f: impl FnOnce() -> C) -> Result<T> {
        self.map_err(|e| e.into().context(f()))
    }
}

impl<T> Context<T> for Option<T> {
    fn context(self, context: impl fmt::Display) -> Result<T> {
        self.ok_or_else(|| Error::msg(context))
    }
    fn with_context<C: fmt::Display>(self, f: impl FnOnce() -> C) -> Result<T> {
        self.ok_or_else(|| Error::msg(f()))
    }
}

/// An `Error` from a format string: `err!("{x} failed")`.
#[macro_export]
macro_rules! err {
    ($($arg:tt)*) => {
        $crate::error::Error::msg(format!($($arg)*))
    };
}

/// Returns an `Error` from a format string: `bail!("{x} failed")`.
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::err!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_and_display() {
        let e = Error::msg("root").context("middle").context("outer");
        assert_eq!(e.to_string(), "outer");
        assert_eq!(format!("{e:#}"), "outer: middle: root");
        let r: Result<u32> = "x".parse::<u32>().context("bad number");
        assert_eq!(format!("{:#}", r.unwrap_err()), "bad number: invalid digit found in string");
        let o: Result<u32> = None.context("missing");
        assert_eq!(o.unwrap_err().to_string(), "missing");
    }
}
