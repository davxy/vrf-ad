//! VRF inputs and outputs.

use crate::common::Tag;
use crate::{Element, Error, Suite};
use digest::{ExtendableOutput, Update};
use group::{Group, GroupEncoding};

/// VRF input: the hash of the input data, not the identity.
///
/// It has no decoder: each side hashes the data, so that nobody knows the
/// discrete log of an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Input<S: Suite>(Element<S>);

impl<S: Suite> Input<S> {
    /// Hash `data` with [`Suite::hash_to_group`]. Returns
    /// [`Error::InvalidData`] for the identity.
    pub fn new(data: &[u8]) -> Result<Self, Error> {
        let element = S::hash_to_group(data);
        if bool::from(element.is_identity()) {
            return Err(Error::InvalidData);
        }
        Ok(Self(element))
    }

    /// The element.
    pub fn into_element(self) -> Element<S> {
        self.0
    }
}

/// VRF output: the input times the secret scalar, not the identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Output<S: Suite>(pub(crate) Element<S>);

impl<S: Suite> Output<S> {
    /// Wrap an element. Returns [`Error::InvalidData`] for the identity.
    pub fn from_element(element: Element<S>) -> Result<Self, Error> {
        if bool::from(element.is_identity()) {
            return Err(Error::InvalidData);
        }
        Ok(Self(element))
    }

    /// Decode an output. Returns [`Error::InvalidData`] if the decoder of the
    /// group rejects `bytes`, or for the identity.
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

    /// The random value of the output: `N` bytes of the XOF of
    /// `SUITE_ID || 0x20 || self.to_bytes()`.
    pub fn hash<const N: usize>(&self) -> [u8; N] {
        let mut hash = [0; N];
        S::Xof::default()
            .chain(S::SUITE_ID)
            .chain([Tag::OutputHash as u8])
            .chain(self.to_bytes())
            .finalize_xof_into(&mut hash);
        hash
    }
}

/// VRF input and output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoPair<S: Suite> {
    /// Input, from [`Input::new`].
    pub input: Input<S>,
    /// Output: the input times the secret scalar.
    pub output: Output<S>,
}

impl<S: Suite> AsRef<[IoPair<S>]> for IoPair<S> {
    fn as_ref(&self) -> &[IoPair<S>] {
        core::slice::from_ref(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TestSuite, ToyGroup};
    use shake::Shake256;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct IdentityHashSuite;

    impl Suite for IdentityHashSuite {
        const SUITE_ID: &'static [u8] = b"Identity-hash";
        const SECURITY_LEN: usize = TestSuite::SECURITY_LEN;
        type Group = ToyGroup;
        type Xof = Shake256;

        fn hash_to_group(_data: &[u8]) -> ToyGroup {
            ToyGroup::identity()
        }
    }

    /// The output of the identity input is the identity for each key, so the
    /// pair verifies for each key. `Input::new` must reject it, so that no
    /// scheme must check.
    #[test]
    fn identity_input_rejected() {
        assert_eq!(
            Input::<IdentityHashSuite>::new(b"data"),
            Err(Error::InvalidData)
        );

        let input = Input::<TestSuite>::new(b"data").unwrap();
        assert_eq!(input.into_element(), TestSuite::hash_to_group(b"data"));
    }

    /// No key gives the identity as an output, and the pair of two identities
    /// verifies for each key. The type must reject it, so that no scheme must
    /// check.
    #[test]
    fn identity_output_rejected() {
        let identity = ToyGroup::identity();
        assert_eq!(
            Output::<TestSuite>::from_element(identity),
            Err(Error::InvalidData)
        );
        assert_eq!(
            Output::<TestSuite>::from_bytes(&identity.to_bytes()),
            Err(Error::InvalidData)
        );

        let generator = ToyGroup::generator();
        let output = Output::<TestSuite>::from_bytes(&generator.to_bytes()).unwrap();
        assert_eq!(output.into_element(), generator);
        assert_eq!(output.to_bytes(), generator.to_bytes());
    }

    /// The application uses the hash as the random value of the output, so
    /// two outputs must give two hashes.
    #[test]
    fn hash_depends_on_output() {
        let hash = |element: ToyGroup| Output::<TestSuite>::from_element(element).unwrap().hash();
        let generator_hash: [u8; 32] = hash(ToyGroup::generator());
        assert_ne!(generator_hash, hash(ToyGroup::generator().double()));
    }

    /// A prover takes `impl AsRef<[IoPair]>`, so one pair must be the
    /// statement with this pair. With an empty slice, the proof and its
    /// verification both leave out the pair, and the proof still verifies.
    #[test]
    fn pair_is_a_slice_of_one_pair() {
        let input = Input::<TestSuite>::new(b"data").unwrap();
        let output = Output::<TestSuite>::from_element(ToyGroup::generator()).unwrap();
        let pair = IoPair { input, output };
        assert_eq!(pair.as_ref(), &[pair]);
    }
}
