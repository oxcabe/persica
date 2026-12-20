//! Zeroizing PKCS#8 private key PEM document container.

use zeroize::Zeroizing;

/// An unencrypted PKCS#8 private key PEM document that erases its bytes on
/// drop.
///
/// # Security invariant
///
/// This type stores the encoded private key in a buffer that overwrites its
/// memory on drop. It implements no [`core::fmt::Display`] and no `Serialize`,
/// and its [`core::fmt::Debug`] implementation writes a constant placeholder
/// without key bytes.
pub struct PemDocument(Zeroizing<String>);

impl PemDocument {
    /// Wraps a zeroizing PEM string inside this crate.
    pub(crate) fn from_zeroizing(document: Zeroizing<String>) -> Self {
        Self(document)
    }

    /// Returns the PEM document as a borrowed string slice.
    ///
    /// # Security invariant
    ///
    /// The returned slice exposes the private key in plaintext for the lifetime
    /// of this document. Callers must not log this slice, place it in a
    /// diagnostic span, or copy it into an unzeroized buffer.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl AsRef<str> for PemDocument {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for PemDocument {
    fn as_ref(&self) -> &[u8] {
        self.as_str().as_bytes()
    }
}

impl core::fmt::Debug for PemDocument {
    /// Writes a constant placeholder so that debug output contains no key
    /// material.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PemDocument(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_slices_and_redacts_debug_output() {
        let document = PemDocument::from_zeroizing(Zeroizing::new(String::from(
            "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n",
        )));
        assert_eq!(
            document.as_str(),
            "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n"
        );
        assert_eq!(AsRef::<str>::as_ref(&document), document.as_str());
        assert_eq!(
            AsRef::<[u8]>::as_ref(&document),
            document.as_str().as_bytes()
        );
        assert_eq!(format!("{document:?}"), "PemDocument(<redacted>)");
    }
}
