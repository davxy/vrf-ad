//! Group elements with their encodings.

use crate::{Error, Suite};
use core::fmt;
use group::GroupEncoding;

/// Group element and its encoding.
///
/// Each hash and each encoder reads the stored bytes, so the element is
/// encoded one time at most.
#[derive(Clone, Copy)]
pub struct Element<S: Suite> {
    item: S::Group,
    bytes: <S::Group as GroupEncoding>::Repr,
}

impl<S: Suite> Element<S> {
    /// Encode `item`.
    pub fn new(item: S::Group) -> Self {
        Self {
            item,
            bytes: item.to_bytes(),
        }
    }

    /// Decode an element. Returns [`Error::InvalidData`] if the decoder of
    /// the group rejects `bytes`.
    ///
    /// It keeps `bytes` as the encoding: the decoder of a suite accepts one
    /// byte string for each element.
    pub fn from_bytes(bytes: &<S::Group as GroupEncoding>::Repr) -> Result<Self, Error> {
        let item = Option::from(S::Group::from_bytes(bytes)).ok_or(Error::InvalidData)?;
        Ok(Self {
            item,
            bytes: *bytes,
        })
    }

    /// An element with other bytes than its encoding. It shows which of the
    /// two a hash reads.
    #[cfg(test)]
    pub(crate) fn with_bytes(item: S::Group, bytes: <S::Group as GroupEncoding>::Repr) -> Self {
        Self { item, bytes }
    }

    /// The encoding.
    pub fn to_bytes(&self) -> <S::Group as GroupEncoding>::Repr {
        self.bytes
    }

    /// The group value.
    pub fn into_item(self) -> S::Group {
        self.item
    }
}

impl<S: Suite> PartialEq for Element<S> {
    fn eq(&self, other: &Self) -> bool {
        self.item == other.item
    }
}

impl<S: Suite> Eq for Element<S> {}

impl<S: Suite> fmt::Debug for Element<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Element").field(&self.item).finish()
    }
}

/// `element + difference`, for the tests that change a part of a proof.
#[cfg(test)]
impl<S: Suite> core::ops::Add<S::Group> for Element<S> {
    type Output = Self;

    fn add(self, difference: S::Group) -> Self {
        Self::new(self.item + difference)
    }
}

#[cfg(test)]
impl<S: Suite> core::ops::AddAssign<S::Group> for Element<S> {
    fn add_assign(&mut self, difference: S::Group) {
        *self = *self + difference;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TestSuite, ToyGroup};
    use group::Group;

    /// Each hash and each encoder reads `to_bytes` and not the item, so each
    /// constructor must store the encoding of its item. Elements are equal
    /// if their items are equal.
    #[test]
    fn bytes_encode_the_item() {
        let item = ToyGroup::from(0x5eed);
        let encoded = Element::<TestSuite>::new(item);
        assert_eq!(encoded.to_bytes().as_ref(), item.to_bytes().as_ref());
        assert_eq!(encoded.into_item(), item);

        let decoded = Element::<TestSuite>::from_bytes(&item.to_bytes()).unwrap();
        assert_eq!(decoded.to_bytes().as_ref(), item.to_bytes().as_ref());
        assert_eq!(decoded.into_item(), item);

        assert_eq!(decoded, encoded);
        assert_ne!(decoded, Element::new(item.double()));
    }

    /// The decoder of the group accepts one byte string for each element,
    /// and this is why `from_bytes` can keep the bytes. So a string that the
    /// decoder rejects must give no element. The identity is an element:
    /// only keys, inputs and outputs exclude it, and each of these types
    /// checks it.
    #[test]
    fn decoder_of_the_group_decides() {
        let mut unreduced = ToyGroup::identity().to_bytes();
        unreduced.as_mut().fill(0xff);
        assert_eq!(
            Element::<TestSuite>::from_bytes(&unreduced),
            Err(Error::InvalidData)
        );

        let identity = ToyGroup::identity();
        assert_eq!(
            Element::<TestSuite>::from_bytes(&identity.to_bytes()),
            Ok(Element::new(identity))
        );
    }
}
