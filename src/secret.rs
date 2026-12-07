//! Secret scalars.

use crate::{Element, Scalar, Suite};
use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Secret scalar: a secret key, a nonce or a blinding factor.
///
/// It is erased on drop and redacted in `Debug`. The temporaries of the
/// backend are not erased. [`Self::expose_secret`] gives the value, for
/// example to encode a key or to reveal a blinding factor.
#[derive(Clone)]
pub struct SecretScalar<S: Suite>(Scalar<S>);

impl<S: Suite> SecretScalar<S> {
    /// Wrap a secret scalar.
    pub fn new(scalar: Scalar<S>) -> Self {
        Self(scalar)
    }

    /// The scalar value.
    pub fn expose_secret(&self) -> &Scalar<S> {
        &self.0
    }

    /// `self * element`. The time depends on the backend: the Bandersnatch
    /// suites use double-and-add, which runs in variable time.
    pub fn mul_element(&self, element: Element<S>) -> Element<S> {
        element * self.0
    }
}

impl<S: Suite> Zeroize for SecretScalar<S> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<S: Suite> Drop for SecretScalar<S> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<S: Suite> ZeroizeOnDrop for SecretScalar<S> {}

impl<S: Suite> fmt::Debug for SecretScalar<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretScalar(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::testing::TestSuite;
    use group::ff::Field;
    use std::format;

    /// One `{:?}` on a key, a nonce or a blinding factor in the log of an
    /// application must not disclose it.
    #[test]
    fn debug_redacts_scalar() {
        let scalar = Scalar::<TestSuite>::from(0x5eed);
        let output = format!("{:?}", SecretScalar::<TestSuite>::new(scalar));
        assert!(!output.contains(&format!("{scalar:?}")));
    }

    /// The secret key follows from a nonce and its proof. Thus a secret must
    /// not stay in memory after use.
    #[test]
    fn zeroize_erases_scalar() {
        let mut secret = SecretScalar::<TestSuite>::new(Scalar::<TestSuite>::ONE);
        secret.zeroize();
        assert_eq!(*secret.expose_secret(), Scalar::<TestSuite>::ZERO);
    }
}
