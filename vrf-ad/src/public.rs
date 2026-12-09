//! Public keys.

use crate::{Element, Error, Suite};
use group::{Group, GroupEncoding};

/// Public key: an element that is not the identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey<S: Suite>(Element<S>);

impl<S: Suite> PublicKey<S> {
    /// Wrap an element. Returns [`Error::InvalidData`] for the identity, the
    /// public key of the zero scalar.
    pub fn from_element(element: Element<S>) -> Result<Self, Error> {
        if bool::from(element.into_item().is_identity()) {
            return Err(Error::InvalidData);
        }
        Ok(Self(element))
    }

    /// Decode a public key. Returns [`Error::InvalidData`] if the decoder of
    /// the group rejects `bytes`, or for the identity.
    pub fn from_bytes(bytes: &<S::Group as GroupEncoding>::Repr) -> Result<Self, Error> {
        Element::from_bytes(bytes).and_then(Self::from_element)
    }

    /// The encoding of the element.
    pub fn to_bytes(&self) -> <S::Group as GroupEncoding>::Repr {
        self.0.to_bytes()
    }

    /// The element.
    pub fn into_element(self) -> Element<S> {
        self.0
    }

    /// [`Suite::padding`] as a key, for example in place of a removed key.
    pub fn padding() -> Self {
        Self::from_element(Element::new(S::padding())).expect("the padding is not the identity")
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
            PublicKey::<TestSuite>::from_element(Element::new(identity)),
            Err(Error::InvalidData)
        );
        assert_eq!(
            PublicKey::<TestSuite>::from_bytes(&identity.to_bytes()),
            Err(Error::InvalidData)
        );

        let generator = ToyGroup::generator();
        let key = PublicKey::<TestSuite>::from_bytes(&generator.to_bytes()).unwrap();
        assert_eq!(key.into_element().into_item(), generator);
    }

    /// The transcript of a proof absorbs `to_bytes`, so it must be the
    /// encoding of the element for each constructor. Keys are equal if
    /// their elements are equal.
    #[test]
    fn bytes_encode_the_element() {
        let element = ToyGroup::from(0x5eed);
        let from_element = PublicKey::<TestSuite>::from_element(Element::new(element)).unwrap();
        assert_eq!(
            from_element.to_bytes().as_ref(),
            element.to_bytes().as_ref()
        );
        let from_bytes = PublicKey::<TestSuite>::from_bytes(&element.to_bytes()).unwrap();
        assert_eq!(from_bytes.to_bytes().as_ref(), element.to_bytes().as_ref());
        assert_eq!(from_bytes, from_element);

        let other =
            PublicKey::<TestSuite>::from_element(Element::new(ToyGroup::generator())).unwrap();
        assert_ne!(other, from_element);
    }

    /// The statement hash of a proof and the hash of a ring absorb `to_bytes`
    /// of each key, and a ring has many keys. A key with the bytes of another
    /// element shows that `to_bytes` reads the stored bytes and encodes
    /// nothing.
    #[test]
    fn to_bytes_reads_the_stored_bytes() {
        let (item, shown) = (ToyGroup::generator(), ToyGroup::from(0x5eed));
        let key = PublicKey::<TestSuite>(Element::with_bytes(item, shown.to_bytes()));
        assert_eq!(key.to_bytes().as_ref(), shown.to_bytes().as_ref());
    }
}
