//! Pure ML-DSA verification with the empty context used by TLS and X.509.
use ml_dsa::Verifier;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};

macro_rules! algorithm {
    ($name:ident, $params:ident) => {
        #[derive(Debug)]
        pub(crate) struct $name;

        impl SignatureVerificationAlgorithm for $name {
            fn public_key_alg_id(&self) -> AlgorithmIdentifier {
                alg_id::$name
            }
            fn signature_alg_id(&self) -> AlgorithmIdentifier {
                alg_id::$name
            }

            fn verify_signature(
                &self,
                public_key: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), InvalidSignature> {
                let encoded = public_key.try_into().map_err(|_| InvalidSignature)?;
                let public = ml_dsa::VerifyingKey::<ml_dsa::$params>::decode(&encoded);
                let signature =
                    ml_dsa::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
                public
                    .verify(message, &signature)
                    .map_err(|_| InvalidSignature)
            }
        }
    };
}

#[allow(non_camel_case_types)]
mod algorithms {
    use super::*;
    algorithm!(ML_DSA_44, MlDsa44);
    algorithm!(ML_DSA_65, MlDsa65);
    algorithm!(ML_DSA_87, MlDsa87);
}
pub(super) use algorithms::*;

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Keypair, Signer};

    #[test]
    fn all_levels_verify_and_reject_corruption_and_wrong_parameters() {
        macro_rules! check {
            ($params:ident, $verifier:ident) => {{
                let key = ml_dsa::SigningKey::<ml_dsa::$params>::from_seed(&[7; 32].into());
                let public = key.verifying_key().encode();
                let signature = key.sign(b"TLS CertificateVerify").encode();
                $verifier
                    .verify_signature(&public, b"TLS CertificateVerify", &signature)
                    .unwrap();
                assert!(
                    $verifier
                        .verify_signature(&public, b"modified", &signature)
                        .is_err()
                );
                assert!(
                    $verifier
                        .verify_signature(
                            &public[..public.len() - 1],
                            b"TLS CertificateVerify",
                            &signature
                        )
                        .is_err()
                );
                for verifier in [
                    &ML_DSA_44 as &dyn SignatureVerificationAlgorithm,
                    &ML_DSA_65,
                    &ML_DSA_87,
                ] {
                    if verifier.signature_alg_id() != $verifier.signature_alg_id() {
                        assert!(
                            verifier
                                .verify_signature(&public, b"TLS CertificateVerify", &signature)
                                .is_err()
                        );
                    }
                }
            }};
        }
        check!(MlDsa44, ML_DSA_44);
        check!(MlDsa65, ML_DSA_65);
        check!(MlDsa87, ML_DSA_87);
    }
}
