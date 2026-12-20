//! The startup configurations that the corpus holds.
//!
//! Two files hold a `keys` table, and the tables differ only in whether the
//! process accepts the committed development key. A test reads them through
//! this module, so it needs no path into another crate and no working
//! directory.

/// Returns the two startup configurations, as a file name and its exact text.
///
/// The entries arrive in the order of the accept and the refusal. Each text is
/// the committed file, read at compile time, so a test asserts on the bytes
/// that an operator would copy into a configuration.
///
/// # Security invariant
///
/// Neither file carries key material: each names a directory, an identifier,
/// and the opt-in. The opt-in is the setting that refuses the committed
/// development key, so a test that reads the pair exercises both the refusal
/// and the acceptance of the same document.
#[must_use]
pub fn key_configurations() -> [(&'static str, &'static str); 2] {
    [
        (
            "accepts-the-development-key.toml",
            include_str!("../corpus/keys/accepts-the-development-key.toml"),
        ),
        (
            "refuses-the-development-key.toml",
            include_str!("../corpus/keys/refuses-the-development-key.toml"),
        ),
    ]
}
