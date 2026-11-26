//! Backtick-delimited values in daemon diagnostics.
//! Keep the wrapper on values held solely for reporting. At I/O boundaries
//! borrow a display view, preserving the original path or protocol text.

use std::{fmt, ops::Deref, path::Path};

/// A display value delimited by backticks, with its original contents intact.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Quoted<T>(pub(crate) T);

impl<T> Deref for Quoted<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: fmt::Display> fmt::Display for Quoted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(value) = self;
        write!(f, "`{value}`")
    }
}

/// The fallback for diagnostics that receive a standard path from a filesystem API.
pub(crate) trait LogPathExt {
    fn log_path(&self) -> Quoted<std::path::Display<'_>>;
}

impl LogPathExt for Path {
    #[expect(
        clippy::disallowed_methods,
        reason = "the path formatter owns the delimiters"
    )]
    fn log_path(&self) -> Quoted<std::path::Display<'_>> {
        Quoted(self.display())
    }
}

#[cfg(test)]
mod tests {
    use super::Quoted;

    #[test]
    fn quoting_preserves_the_underlying_value() {
        let name = Quoted(String::from("main Packages.xz"));
        assert_eq!(name.as_str(), "main Packages.xz");
        assert_eq!(name.to_string(), "`main Packages.xz`");
    }
}
