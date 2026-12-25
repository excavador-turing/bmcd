// Copyright 2026 Oleg Tsarev
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The cryptography ACME needs, on OpenSSL: an ES256 account key, SHA-256 and
//! HMAC-SHA256. instant-acme's own providers are aws-lc-rs and ring, and this
//! daemon has one crypto library.

use instant_acme::{
    CryptoProvider, EcCurve, Error, HmacKey, HmacKeyProvider, Jwk, JwkKeyParameters, Sha256,
    SigningAlgorithm, SigningKey, SigningKeyProvider,
};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sha;
use openssl::sign::Signer;
use rustls_pki_types::PrivatePkcs8KeyDer;

/// Bytes in a P-256 coordinate and in each half of a signature.
const P256_BYTES: i32 = 32;

pub static PROVIDER: CryptoProvider = CryptoProvider {
    key_provider: &Keys,
    sha256: &Sha,
    hmac: &Mac,
};

struct Keys;

struct Es256 {
    key: EcKey<Private>,
    x: Vec<u8>,
    y: Vec<u8>,
}

fn es256(key: EcKey<Private>) -> Result<Box<dyn SigningKey>, Error> {
    let point = || -> Result<(Vec<u8>, Vec<u8>), ErrorStack> {
        let (mut x, mut y) = (BigNum::new()?, BigNum::new()?);
        let mut context = BigNumContext::new()?;
        key.public_key()
            .affine_coordinates(key.group(), &mut x, &mut y, &mut context)?;
        Ok((x.to_vec_padded(P256_BYTES)?, y.to_vec_padded(P256_BYTES)?))
    };
    let (x, y) = point().map_err(|_| Error::Crypto)?;
    Ok(Box::new(Es256 { key, x, y }))
}

impl SigningKeyProvider for Keys {
    fn load_key(&self, der: PrivatePkcs8KeyDer<'static>) -> Result<Box<dyn SigningKey>, Error> {
        let key = PKey::private_key_from_pkcs8(der.secret_pkcs8_der())
            .and_then(|key| key.ec_key())
            .map_err(|_| Error::KeyRejected)?;
        // The stored file says ES256; any other curve would sign nonsense.
        if key.group().curve_name() != Some(Nid::X9_62_PRIME256V1) {
            return Err(Error::KeyRejected);
        }
        es256(key)
    }

    fn generate_key(&self) -> Result<(Box<dyn SigningKey>, PrivatePkcs8KeyDer<'static>), Error> {
        let generate = || -> Result<(EcKey<Private>, Vec<u8>), ErrorStack> {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
            let key = EcKey::generate(&group)?;
            let der = PKey::from_ec_key(key.clone())?.private_key_to_pkcs8()?;
            Ok((key, der))
        };
        let (key, der) = generate().map_err(|_| Error::Crypto)?;
        Ok((es256(key)?, PrivatePkcs8KeyDer::from(der)))
    }
}

impl SigningKey for Es256 {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let fixed = || -> Result<Vec<u8>, ErrorStack> {
            let signature = EcdsaSig::sign(&sha::sha256(data), &self.key)?;
            // JWS wants r and s side by side, not DER.
            let mut out = signature.r().to_vec_padded(P256_BYTES)?;
            out.extend(signature.s().to_vec_padded(P256_BYTES)?);
            Ok(out)
        };
        fixed().map_err(|_| Error::Crypto)
    }

    fn as_jwk(&self) -> Jwk<'_> {
        Jwk {
            alg: SigningAlgorithm::Es256,
            key: JwkKeyParameters::Ec {
                crv: EcCurve::P256,
                x: &self.x,
                y: &self.y,
            },
            r#use: "sig",
        }
    }

    fn algorithm(&self) -> SigningAlgorithm {
        SigningAlgorithm::Es256
    }
}

struct Sha;

impl Sha256 for Sha {
    fn hash(&self, data: &[u8]) -> [u8; 32] {
        sha::sha256(data)
    }
}

struct Mac;

/// The trait cannot report a failure here, so a key OpenSSL refused signs
/// nothing, and the CA refuses the empty signature.
struct MacKey(Option<PKey<Private>>);

impl HmacKeyProvider for Mac {
    fn load_key(&self, key: &[u8]) -> Box<dyn HmacKey> {
        Box::new(MacKey(PKey::hmac(key).ok()))
    }
}

impl HmacKey for MacKey {
    fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.0
            .as_ref()
            .and_then(|key| {
                Signer::new(MessageDigest::sha256(), key)
                    .and_then(|mut signer| signer.sign_oneshot_to_vec(data))
                    .ok()
            })
            .unwrap_or_default()
    }

    fn algorithm(&self) -> SigningAlgorithm {
        SigningAlgorithm::Hs256
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_account_key_signs_again() {
        let (first, der) = PROVIDER.key_provider.generate_key().expect("generate");
        let again = PROVIDER.key_provider.load_key(der).expect("load");
        let signature = again.sign(b"payload").expect("sign");
        assert_eq!(signature.len(), 64);
        let (a, b) = (first.as_jwk(), again.as_jwk());
        assert_eq!(
            serde_json::to_string(&a).expect("json"),
            serde_json::to_string(&b).expect("json")
        );
    }

    #[test]
    fn a_key_on_another_curve_is_refused() {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("curve");
        let key = PKey::from_ec_key(EcKey::generate(&group).expect("key")).expect("pkey");
        let der = key.private_key_to_pkcs8().expect("der");
        assert!(PROVIDER
            .key_provider
            .load_key(PrivatePkcs8KeyDer::from(der))
            .is_err());
    }

    /// RFC 4231, test case 2.
    #[test]
    fn hmac_sha256_matches_the_rfc() {
        let key = PROVIDER.hmac.load_key(b"Jefe");
        assert_eq!(
            hex::encode(key.sign(b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
