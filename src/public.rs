//! Public keys.

use crate::{Element, Error, Suite};
use core::fmt;
use group::{Group, GroupEncoding};

/// Public key: a group element that is not the identity, and its encoding.
#[derive(Clone, Copy)]
pub struct PublicKey<S: Suite> {
    element: Element<S>,
    bytes: <Element<S> as GroupEncoding>::Repr,
}

impl<S: Suite> PublicKey<S> {
    /// Wrap an element. Returns [`Error::InvalidData`] for the identity, the
    /// public key of the zero scalar.
    pub fn from_element(element: Element<S>) -> Result<Self, Error> {
        Self::new(element, element.to_bytes())
    }

    /// Decode a public key. Returns [`Error::InvalidData`] if the decoder of
    /// the group rejects `bytes`, or for the identity.
    pub fn from_bytes(bytes: &<Element<S> as GroupEncoding>::Repr) -> Result<Self, Error> {
        let element = Option::from(Element::<S>::from_bytes(bytes)).ok_or(Error::InvalidData)?;
        Self::new(element, *bytes)
    }

    /// `bytes` must be the encoding of `element`. The bytes that the decoder
    /// of a suite accepts are, because it accepts one encoding for each
    /// element.
    fn new(element: Element<S>, bytes: <Element<S> as GroupEncoding>::Repr) -> Result<Self, Error> {
        if bool::from(element.is_identity()) {
            return Err(Error::InvalidData);
        }
        Ok(Self { element, bytes })
    }

    /// The encoding of the element.
    pub fn to_bytes(&self) -> <Element<S> as GroupEncoding>::Repr {
        self.bytes
    }

    /// The element.
    pub fn into_element(self) -> Element<S> {
        self.element
    }
}

impl<S: Suite> PartialEq for PublicKey<S> {
    fn eq(&self, other: &Self) -> bool {
        self.element == other.element
    }
}

impl<S: Suite> Eq for PublicKey<S> {}

impl<S: Suite> fmt::Debug for PublicKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKey").field(&self.element).finish()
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

    /// The transcript of a proof absorbs `to_bytes`, so it must be the
    /// encoding of the element for each constructor. Keys are equal if
    /// their elements are equal.
    #[test]
    fn bytes_encode_the_element() {
        let element = ToyGroup::from(0x5eed);
        let from_element = PublicKey::<TestSuite>::from_element(element).unwrap();
        assert_eq!(
            from_element.to_bytes().as_ref(),
            element.to_bytes().as_ref()
        );
        let from_bytes = PublicKey::<TestSuite>::from_bytes(&element.to_bytes()).unwrap();
        assert_eq!(from_bytes.to_bytes().as_ref(), element.to_bytes().as_ref());
        assert_eq!(from_bytes, from_element);

        let other = PublicKey::<TestSuite>::from_element(ToyGroup::generator()).unwrap();
        assert_ne!(other, from_element);
    }
}
