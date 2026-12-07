//! Public keys.

use crate::{Element, Error, Suite};
use group::{Group, GroupEncoding};

/// Public key: a group element that is not the identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey<S: Suite>(Element<S>);

impl<S: Suite> PublicKey<S> {
    /// Wrap an element. Returns [`Error::InvalidData`] for the identity, the
    /// public key of the zero scalar.
    pub fn from_element(element: Element<S>) -> Result<Self, Error> {
        if bool::from(element.is_identity()) {
            return Err(Error::InvalidData);
        }
        Ok(Self(element))
    }

    /// Decode a public key. Returns [`Error::InvalidData`] if the decoder of
    /// the group rejects `bytes`, or for the identity.
    pub fn from_bytes(bytes: &<Element<S> as GroupEncoding>::Repr) -> Result<Self, Error> {
        Option::from(Element::<S>::from_bytes(bytes))
            .ok_or(Error::InvalidData)
            .and_then(Self::from_element)
    }

    /// The encoding of the element.
    pub fn to_bytes(&self) -> <Element<S> as GroupEncoding>::Repr {
        self.0.to_bytes()
    }

    /// The element.
    pub fn into_element(self) -> Element<S> {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TestSuite, ToyGroup};

    /// The identity is the public key of the zero scalar, and each proof for
    /// it verifies. The type must reject it, so that no scheme must check.
    #[test]
    fn identity_rejected() {
        let identity = ToyGroup::identity();
        assert_eq!(
            PublicKey::<TestSuite>::from_element(identity),
            Err(Error::InvalidData)
        );
        assert_eq!(
            PublicKey::<TestSuite>::from_bytes(&identity.to_bytes()),
            Err(Error::InvalidData)
        );

        let generator = ToyGroup::generator();
        let key = PublicKey::<TestSuite>::from_bytes(&generator.to_bytes()).unwrap();
        assert_eq!(key.into_element(), generator);
    }
}
