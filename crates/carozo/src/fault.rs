//! Internal failures, which never reach a client.
//!
//! A fault is an infrastructure failure or a violated invariant, and it is not
//! a protocol result. The type carries no serialization, so an adapter cannot
//! render it into a response.

use thiserror::Error;

/// The reported capability that a caller could not reach.
///
/// The name identifies the capability, never the component that implements it,
/// so a message can reach an operator log without disclosing an adapter, an
/// engine, or a vendor.
///
/// # Security invariant
///
/// The name is a static string that a developer writes, so a received value can
/// never become part of it. A fault message therefore carries no
/// attacker-controlled text.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
#[error("the {capability} capability is unavailable")]
pub struct Unavailable {
    /// The name of the capability that could not be reached.
    pub capability: &'static str,
}

impl Unavailable {
    /// Creates the report for an unreachable capability.
    ///
    /// # Security invariant
    ///
    /// The argument is a static string, so the value cannot carry text from a
    /// request.
    #[must_use]
    pub const fn new(capability: &'static str) -> Unavailable {
        Unavailable { capability }
    }
}

/// An internal failure.
///
/// The core has two result channels. A protocol denial travels as
/// [`crate::Outcome::Denied`], because the specification defines its rendering.
/// A fault travels here, because it describes this server and not the protocol.
///
/// # Security invariant
///
/// The type has no serialization, so a rendering layer cannot turn a fault into
/// a response and cannot disclose an internal detail to a client. The invariant
/// variant carries a static description that a developer writes, never a
/// received value.
///
/// ```compile_fail,E0277
/// # use carozo::Fault;
/// let fault = Fault::invariant("a decision reached an impossible state");
/// // `Fault` has no `Serialize` implementation, so an adapter cannot render a
/// // server fault into a client response.
/// let _ = serde_json::to_string(&fault);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum Fault {
    /// A capability could not be reached.
    #[error("{0}")]
    Unavailable(Unavailable),
    /// A core invariant was violated, which is always a defect in the core.
    #[error("a core invariant was violated: {0}")]
    Invariant(&'static str),
}

impl Fault {
    /// Creates the fault that reports an unreachable capability.
    ///
    /// # Security invariant
    ///
    /// The argument is a static string, so the fault cannot carry text from a
    /// request.
    #[must_use]
    pub const fn unavailable(capability: &'static str) -> Fault {
        Fault::Unavailable(Unavailable::new(capability))
    }

    /// Creates the fault that reports a violated invariant.
    ///
    /// # Security invariant
    ///
    /// The argument is a static string that a developer writes, so the fault
    /// cannot carry text from a request.
    #[must_use]
    pub const fn invariant(description: &'static str) -> Fault {
        Fault::Invariant(description)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fault_names_the_capability_and_never_the_adapter() {
        let fault = Fault::unavailable("signer");
        assert_eq!(
            fault.to_string(),
            "the signer capability is unavailable",
            "the rendering names the capability"
        );
    }

    #[test]
    fn an_invariant_fault_carries_a_static_description() {
        let fault = Fault::invariant("a decision reached an impossible state");
        assert_eq!(
            fault.to_string(),
            "a core invariant was violated: a decision reached an impossible state"
        );
        assert_eq!(
            fault,
            Fault::Invariant("a decision reached an impossible state")
        );
    }

    #[test]
    fn the_fault_is_an_error_for_the_startup_path() {
        fn assert_error<E: std::error::Error>() {}
        assert_error::<Fault>();
        assert_error::<Unavailable>();
    }
}
