//! Secret keys and secret scalars.

use crate::common::{Transcript, nonce, scalar_from_le_bytes};
use crate::{Element, Error, Input, IoPair, Output, PublicKey, Scalar, Suite};
use core::fmt;
use group::Group;
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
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
    pub fn mul_element(&self, element: S::Group) -> S::Group {
        element * self.0
    }

    /// Response of a proof with the nonce `self`: `self + c * secret`.
    pub(crate) fn response(&self, c: Scalar<S>, secret: &Self) -> Scalar<S> {
        let mut product = c * secret.0;
        let response = self.0 + product;
        product.zeroize();
        response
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

/// Secret key: the secret scalar and its public key.
#[derive(Clone, Debug)]
pub struct SecretKey<S: Suite> {
    scalar: SecretScalar<S>,
    public: PublicKey<S>,
}

impl<S: Suite> SecretKey<S> {
    /// Key of a scalar. Returns [`Error::InvalidData`] for zero.
    pub fn from_scalar(scalar: Scalar<S>) -> Result<Self, Error> {
        Self::from_secret(SecretScalar::new(scalar))
    }

    fn from_secret(scalar: SecretScalar<S>) -> Result<Self, Error> {
        let element = Element::new(scalar.mul_element(S::Group::generator()));
        let public = PublicKey::from_element(element)?;
        Ok(Self { scalar, public })
    }

    /// Key of a seed, with the hash of the nonces: the secret is the seed as a
    /// little-endian scalar, and the input is `SUITE_ID || seed`.
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let secret = SecretScalar::new(scalar_from_le_bytes::<S>(&seed));
        // The scalar is zero with a probability of about 1 / order.
        let key = (0..=u8::MAX)
            .find_map(|counter| {
                let mut transcript = Transcript::new();
                transcript.absorb(&seed);
                if counter > 0 {
                    transcript.absorb(&[counter]);
                }
                Self::from_secret(nonce::<S>(&secret, transcript)).ok()
            })
            .expect("one of 256 nonces is not zero");
        seed.zeroize();
        key
    }

    /// Key of a seed of 32 bytes from `rng`.
    pub fn from_rand<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = [0; 32];
        rng.fill_bytes(&mut seed);
        let key = Self::from_seed(seed);
        seed.zeroize();
        key
    }

    /// The secret scalar.
    pub fn scalar(&self) -> &SecretScalar<S> {
        &self.scalar
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey<S> {
        self.public
    }

    /// The VRF output of `input`.
    pub fn output(&self, input: Input<S>) -> Output<S> {
        // Not the identity: the group has prime order, and neither factor is
        // zero or the identity.
        let item = self.scalar.mul_element(input.into_element().into_item());
        Output(Element::new(item))
    }

    /// The VRF input and output of `input`.
    pub fn io_pair(&self, input: Input<S>) -> IoPair<S> {
        IoPair {
            input,
            output: self.output(input),
        }
    }
}

impl<S: Suite> PartialEq for SecretKey<S> {
    /// Compare the scalars with `ConstantTimeEq` of the backend.
    fn eq(&self, other: &Self) -> bool {
        self.scalar
            .expose_secret()
            .ct_eq(other.scalar.expose_secret())
            .into()
    }
}

impl<S: Suite> ZeroizeOnDrop for SecretKey<S> {}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::testing::{TestSuite, ToyGroup};
    use core::convert::Infallible;
    use group::ff::Field;
    use rand_core::{TryCryptoRng, TryRng};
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

    /// The public key of zero is the identity, which `PublicKey` rejects.
    #[test]
    fn zero_scalar_rejected() {
        assert_eq!(
            SecretKey::<TestSuite>::from_scalar(Scalar::<TestSuite>::ZERO),
            Err(Error::InvalidData)
        );

        let scalar = Scalar::<TestSuite>::from(0x5eed);
        let key = SecretKey::<TestSuite>::from_scalar(scalar).unwrap();
        assert_eq!(
            key.public_key().into_element().into_item(),
            ToyGroup::generator() * scalar
        );
    }

    /// A verifier checks a proof against `output = scalar * input`, so a key
    /// must give no other output.
    #[test]
    fn output_is_input_times_scalar() {
        let scalar = Scalar::<TestSuite>::from(0x5eed);
        let key = SecretKey::<TestSuite>::from_scalar(scalar).unwrap();
        let input = Input::<TestSuite>::new(b"data").unwrap();
        assert_eq!(
            key.output(input).into_element().into_item(),
            input.into_element().into_item() * scalar
        );
        assert_eq!(
            key.io_pair(input),
            IoPair {
                input,
                output: key.output(input)
            }
        );
    }

    /// An application that finds a stored key by equality must not get
    /// another key. A comparison in constant time is easy to get wrong.
    #[test]
    fn keys_equal_only_for_equal_scalars() {
        let key = SecretKey::<TestSuite>::from_seed([1; 32]);
        assert_eq!(key, SecretKey::from_seed([1; 32]));
        assert_ne!(key, SecretKey::from_seed([2; 32]));
    }

    /// RNG that gives one seed.
    struct SeedRng([u8; 32]);

    impl TryRng for SeedRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            unimplemented!()
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            unimplemented!()
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            dst.copy_from_slice(&self.0);
            Ok(())
        }
    }

    impl TryCryptoRng for SeedRng {}

    /// A key from an RNG is the key of a seed of 32 bytes from the RNG. Then
    /// one RNG output gives the same key in each implementation of the suite.
    #[test]
    fn from_rand_uses_rng_bytes_as_seed() {
        let seed = core::array::from_fn(|index| index as u8);
        assert_eq!(
            SecretKey::<TestSuite>::from_rand(&mut SeedRng(seed)),
            SecretKey::from_seed(seed)
        );
    }

    /// One `{:?}` on a key in the log of an application must not disclose
    /// the scalar. The output shows the public key, which is the scalar in the
    /// toy group, so the test uses a Bandersnatch suite.
    #[cfg(feature = "bandersnatch")]
    #[test]
    fn key_debug_redacts_scalar() {
        use crate::suites::bandersnatch::BandersnatchSha512Ell2;

        let key = SecretKey::<BandersnatchSha512Ell2>::from_seed([1; 32]);
        let output = format!("{key:?}");
        assert!(!output.contains(&format!("{:?}", key.scalar().expose_secret())));
    }
}
