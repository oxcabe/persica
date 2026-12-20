//! A value that cannot be formatted and that erases itself on drop.

use zeroize::Zeroize;

/// A value that must not reach a log line, a trace, an error message, or a
/// serializer.
///
/// The wrapper implements no formatting trait, so it cannot be printed by
/// accident. It erases its contents when it is dropped.
///
/// # Security invariant
///
/// The type implements no [`core::fmt::Debug`], no [`core::fmt::Display`], and
/// no `Serialize`, so a credential cannot reach a log line, a trace, or a
/// response body through a container that derives a formatting trait. The value
/// erases itself on drop, so a secret does not outlive the scope that owns it
/// in the memory that the process still holds. The caller must still avoid
/// copying the value into a buffer that does not erase itself.
///
/// ```compile_fail,E0277
/// # use carozo::Secret;
/// let secret: Secret<[u8; 7]> = Secret::new(*b"hunter2");
/// // `Secret` has no `Debug`, so a derived `Debug` on a container cannot write
/// // the credential into a log line or a panic message.
/// let _ = format!("{secret:?}");
/// ```
///
/// ```compile_fail,E0277
/// # use carozo::Secret;
/// let secret: Secret<[u8; 7]> = Secret::new(*b"hunter2");
/// // `Secret` has no `Display`, so a template cannot render the credential into
/// // a message that a person reads or that a response carries.
/// let _ = format!("{secret}");
/// ```
///
/// ```compile_fail,E0277
/// # use carozo::Secret;
/// let secret: Secret<[u8; 7]> = Secret::new(*b"hunter2");
/// // `Secret` has no `Serialize`, so a serializer cannot write the credential
/// // into a response body, a token, or a stored record.
/// let _ = serde_json::to_string(&secret);
/// ```
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    /// Wraps a value that must not be formatted.
    ///
    /// # Security invariant
    ///
    /// The value moves into the wrapper, so the caller cannot read it again
    /// without calling [`Secret::expose`]. Every call to `expose` is therefore a
    /// place that a reviewer can find.
    #[must_use]
    pub const fn new(value: T) -> Secret<T> {
        Secret(value)
    }

    /// Returns a shared reference to the wrapped value.
    ///
    /// # Security invariant
    ///
    /// The returned reference is the only way to read the value. A caller must
    /// use it for the comparison or the derivation that needs the secret and
    /// must not copy it into a buffer that does not erase itself.
    #[must_use]
    pub fn expose(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A value that counts the erasures that it receives.
    #[derive(Default)]
    struct Watcher {
        erasures: Arc<AtomicUsize>,
    }

    impl Zeroize for Watcher {
        fn zeroize(&mut self) {
            self.erasures.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn expose_returns_the_wrapped_value() {
        let secret = Secret::new(*b"hunter2");
        assert_eq!(secret.expose(), b"hunter2");
    }

    // The test proves that the wrapper calls the erasure when it is dropped. It
    // does not prove that the allocator cleared the bytes, which no safe test
    // can observe.
    #[test]
    fn dropping_the_wrapper_erases_the_value() {
        let erasures = Arc::new(AtomicUsize::new(0));
        {
            let secret = Secret::new(Watcher {
                erasures: Arc::clone(&erasures),
            });
            assert_eq!(erasures.load(Ordering::SeqCst), 0);
            assert_eq!(secret.expose().erasures.load(Ordering::SeqCst), 0);
        }
        assert_eq!(erasures.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_secret_can_hold_the_credential_that_a_comparison_needs() {
        let secret: Secret<Vec<u8>> = Secret::new(b"verifier".to_vec());
        assert_eq!(secret.expose().as_slice(), b"verifier");
    }
}
