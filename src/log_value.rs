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

/// Raw text that may be a URL, without anything before its last `@`: where
/// userinfo starts is unknown if its password has an unescaped `/`, `?`, `#`
/// or space.
pub(crate) struct WithoutUserinfo<T>(pub(crate) T);

impl<T: fmt::Display> fmt::Display for WithoutUserinfo<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(value) = self;
        let text = value.to_string();
        match text.rsplit_once('@') {
            Some((_, rest)) => write!(f, "<redacted>@{rest}"),
            None => f.write_str(&text),
        }
    }
}

impl<T: fmt::Display> fmt::Debug for WithoutUserinfo<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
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
    use super::{Quoted, WithoutUserinfo};

    #[test]
    fn quoting_preserves_the_underlying_value() {
        let name = Quoted(String::from("main Packages.xz"));
        assert_eq!(name.as_str(), "main Packages.xz");
        assert_eq!(name.to_string(), "`main Packages.xz`");
    }

    #[test]
    fn userinfo_is_redacted() {
        for (text, expected) in [
            ("http://u:p@h:80/a", "<redacted>@h:80/a"),
            ("http://u:p@p@h/", "<redacted>@h/"),
            ("http://u:1/p@h/", "<redacted>@h/"),
            ("http://u:1#p p@h/", "<redacted>@h/"),
            ("//u:p@h/a", "<redacted>@h/a"),
            ("u:p@h:443", "<redacted>@h:443"),
            ("http://h:99999/a b", "http://h:99999/a b"),
        ] {
            assert_eq!(WithoutUserinfo(text).to_string(), expected, "{text}");
        }
    }
}
