//! Controlled ClientHello construction before transcript hashing.
use super::{ApplicationSettingsCodepoint, ClientConfig, alps, hs::ClientContext};
use crate::crypto::SecureRandom;
use crate::msgs::base::{PayloadU8, PayloadU16};
use crate::msgs::enums::{ExtensionType, HpkeAead, HpkeKdf};
use crate::msgs::handshake::{
    ClientHelloPayload, ClientSessionTicket, EncryptedClientHello, EncryptedClientHelloOuter,
    HpkeSymmetricCipherSuite, KeyShareEntry,
};
use crate::{CipherSuite, Error, NamedGroup, ProtocolVersion, SignatureScheme};
use alloc::{vec, vec::Vec};

/// A wire construction policy, separate from certificate authentication.
///
/// This is not an application-level browser compatibility promise. TLS 1.2
/// renegotiation requires separate validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientHelloLayout {
    /// The initial Chrome 155 ClientHello structure pinned by AeroBox.
    /// Requires all listed cryptographic capabilities, TLS 1.2/1.3, Brotli,
    /// ALPS 17613 for h2 and independent hybrid/X25519 initial shares.
    /// ECH keeps this outer layout and uses a TLS 1.3 inner hello. This does
    /// not prescribe the browser's private inner-hello encoding. REALITY
    /// authenticates with the independent X25519 share. QUIC is rejected.
    Chrome155,
    /// Fixed Naive/Chromium150 TCP TLS layout, including ML-DSA verification
    /// offers and BoringSSL's complete extension permutation. `aes_hardware`
    /// is the caller's actual CPU capability decision and also selects the
    /// GREASE ECH AEAD. Requires independent hybrid/X25519 shares, Brotli and
    /// h2 ALPS. Actual ECH uses the existing authenticated inner-hello path;
    /// its private inner encoding is not claimed byte-identical to BoringSSL.
    /// This Android fingerprint does not enable QUIC, REALITY or early data.
    Naive150 {
        /// Whether the host provides accelerated AES-GCM instructions.
        aes_hardware: bool,
    },
    /// Naive/Chromium150 QUIC TLS: TLS1.3 only, no TLS GREASE slots,
    /// nine signatures, independent hybrid/X25519 shares, Brotli and h3 ALPS.
    /// Transport parameters remain supplied by the QUIC implementation.
    Naive150Quic {
        /// Whether the host provides accelerated AES-GCM instructions.
        aes_hardware: bool,
    },
}

pub(super) const CIPHERS: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
const NAIVE150_SOFTWARE_CIPHERS: &[u16] = &[
    0x1303, 0x1301, 0x1302, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
const NAIVE150_SIGNATURES: &[u16] = &[
    0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
// BoringSSL 3a9254f16eda7a4c5d2260039ff23456a0a34de4 extensions.cc kExtensions.
// Shuffle all31 registrations, including extensions not emitted in this mode.
// Cookie retains its original slot on HRR; PSK is outside this table and last.
const NAIVE150_EXTENSION_REGISTRY: &[u16] = &[
    0, 65037, 23, 65281, 10, 11, 35, 16, 5, 13, 13172, 18, 30032, 14, 51, 45, 42, 43, 44, 57,
    65445, 27, 34, 17613, 17513, 47, 35387, 51764, 19, 20, 4832,
];
const NAIVE150_QUIC_SIGNATURES: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
];
const SIGNATURES: &[u16] = &[
    0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
const GROUPS: &[u16] = &[4588, 29, 23, 24];
const EXTENSIONS: &[u16] = &[
    0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17613, 0xca34, 65037,
];

fn invalid() -> Error {
    Error::General("Chrome155 ClientHello layout conflicts with configured TLS capabilities".into())
}
impl ClientHelloLayout {
    pub(super) fn permits_group(self, group: NamedGroup) -> bool {
        GROUPS.contains(&u16::from(group))
    }

    pub(super) fn permits_signature(self, scheme: SignatureScheme) -> bool {
        let schemes = match self {
            Self::Chrome155 => SIGNATURES,
            Self::Naive150 { .. } => NAIVE150_SIGNATURES,
            Self::Naive150Quic { .. } => NAIVE150_QUIC_SIGNATURES,
        };
        schemes.contains(&u16::from(scheme))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct WireEncoding {
    pub(crate) grease: [u16; 6],
    pub(crate) has_grease: bool,
    pub(crate) boring_padding: bool,
    pub(crate) padding_len: Option<u16>,
    pub(crate) extensions: Vec<ExtensionType>,
}

pub(super) struct LayoutState {
    profile: ClientHelloLayout,
    encoding: WireEncoding,
    ech: Option<EncryptedClientHello>,
}
impl LayoutState {
    pub(super) fn new(
        config: &ClientConfig,
        cx: &ClientContext<'_>,
    ) -> Result<Option<Self>, Error> {
        let Some(profile) = config.client_hello_layout else {
            return Ok(None);
        };
        if config.client_hello_profile.is_some() {
            return Err(invalid());
        }
        if let ClientHelloLayout::Naive150 { aes_hardware }
        | ClientHelloLayout::Naive150Quic { aes_hardware } = profile
        {
            #[cfg(feature = "tls12")]
            return Self::naive150(
                config,
                cx,
                aes_hardware,
                matches!(profile, ClientHelloLayout::Naive150Quic { .. }),
            )
            .map(Some);
            #[cfg(not(feature = "tls12"))]
            return Err(naive150_invalid());
        }
        let signatures = config
            .verifier
            .supported_verify_schemes();
        let initial_groups = [NamedGroup::X25519MLKEM768, NamedGroup::X25519];
        if cx.common.is_quic()
            || matches!(config.ech_mode, Some(super::EchMode::Grease(_)))
            || !config
                .versions
                .contains(ProtocolVersion::TLSv1_3)
            || config.initial_key_share_groups != initial_groups
            || CIPHERS.iter().any(|suite| {
                !config
                    .provider
                    .cipher_suites
                    .iter()
                    .any(|s| u16::from(s.suite()) == *suite)
            })
            || SIGNATURES
                .iter()
                .any(|scheme| !signatures.contains(&SignatureScheme::from(*scheme)))
            || GROUPS.iter().any(|group| {
                config
                    .find_kx_group(NamedGroup::from(*group), ProtocolVersion::TLSv1_3)
                    .is_none()
            })
            || config.cert_decompressors.len() != 1
            || u16::from(config.cert_decompressors[0].algorithm()) != 2
            || !config
                .application_settings
                .as_ref()
                .is_some_and(|s| {
                    s.codepoint == ApplicationSettingsCodepoint::Chrome
                        && s.settings(b"h2").is_some()
                })
            || config.alpn_protocols.is_empty()
            || config.send_ticket_request.is_some()
        {
            return Err(invalid());
        }
        let rng = config.provider.secure_random;
        let mut random = [0; 8];
        rng.fill(&mut random)?;
        let mut grease = [0; 6];
        for (value, byte) in grease.iter_mut().zip(&random) {
            let byte = u16::from((byte & 0xf0) | 0x0a);
            *value = byte | (byte << 8);
        }
        if grease[2] == grease[3] {
            grease[3] ^= 0x1010;
        }
        let mut extensions: Vec<_> = EXTENSIONS
            .iter()
            .map(|v| ExtensionType::from(*v))
            .collect();
        // Match the pinned uTLS shuffle's fixed first/last GREASE slots: a
        // sampled swap involving slot zero is skipped. Entropy errors fail.
        for slot in (1..=extensions.len()).rev() {
            let next = choose(rng, slot + 1)?;
            if next != 0 {
                extensions.swap(slot - 1, next - 1);
            }
        }
        let ech = if config.ech_mode.is_none() {
            let group = config
                .find_kx_group(NamedGroup::X25519, ProtocolVersion::TLSv1_3)
                .ok_or_else(invalid)?;
            let encapsulated = group.start()?.pub_key().to_vec();
            let mut payload = vec![0; 144 + usize::from(random[6] & 3) * 32];
            rng.fill(&mut payload)?;
            Some(EncryptedClientHello::Outer(EncryptedClientHelloOuter {
                cipher_suite: HpkeSymmetricCipherSuite {
                    kdf_id: HpkeKdf::from(1),
                    aead_id: HpkeAead::from(1),
                },
                config_id: random[7],
                enc: PayloadU16::new(encapsulated),
                payload: PayloadU16::new(payload),
            }))
        } else {
            None
        };
        Ok(Some(Self {
            profile,
            encoding: WireEncoding {
                grease,
                extensions,
                has_grease: true,
                boring_padding: false,
                padding_len: None,
            },
            ech,
        }))
    }

    #[cfg(feature = "tls12")]
    fn naive150(
        config: &ClientConfig,
        cx: &ClientContext<'_>,
        aes_hardware: bool,
        quic: bool,
    ) -> Result<Self, Error> {
        let real_ech = matches!(config.ech_mode, Some(super::EchMode::Enable(_)));
        let signatures = config
            .verifier
            .supported_verify_schemes();
        let ciphers = if quic { &CIPHERS[..3] } else { CIPHERS };
        let signature_ids = if quic {
            NAIVE150_QUIC_SIGNATURES
        } else {
            NAIVE150_SIGNATURES
        };
        let alps = if quic { b"h3" } else { b"h2" };
        if cx.common.is_quic() != quic
            || cx.data.reality.is_some()
            || config.legacy_enabled()
            || matches!(config.ech_mode, Some(super::EchMode::Grease(_)))
            || !config.supports_version(ProtocolVersion::TLSv1_3, cx.common.protocol)
            || (!quic
                && !real_ech
                && !config.supports_version(ProtocolVersion::TLSv1_2, cx.common.protocol))
            || (quic
                && (config
                    .versions
                    .contains(ProtocolVersion::TLSv1_2)
                    || config.alpn_protocols != [b"h3".to_vec()]))
            || config.initial_key_share_groups != [NamedGroup::X25519MLKEM768, NamedGroup::X25519]
            || ciphers.iter().any(|id| {
                !config
                    .provider
                    .cipher_suites
                    .iter()
                    .any(|s| u16::from(s.suite()) == *id)
            })
            || signature_ids
                .iter()
                .any(|id| !signatures.contains(&SignatureScheme::from(*id)))
            || GROUPS.iter().any(|id| {
                config
                    .find_kx_group(NamedGroup::from(*id), ProtocolVersion::TLSv1_3)
                    .is_none()
            })
            || config.cert_decompressors.len() != 1
            || u16::from(config.cert_decompressors[0].algorithm()) != 2
            || !config
                .application_settings
                .as_ref()
                .is_some_and(|s| {
                    s.codepoint == ApplicationSettingsCodepoint::Chrome
                        && s.settings(alps)
                            .is_some_and(|settings| settings.is_empty())
                })
            || config.alpn_protocols.is_empty()
            || config.send_ticket_request.is_some()
            || config.enable_early_data
            || config.enable_delegated_credentials
            || config.advertise_record_size_limit
            || config
                .verifier
                .requires_raw_public_keys()
            || config
                .client_auth_cert_resolver
                .only_raw_public_keys()
        {
            return Err(naive150_invalid());
        }
        let rng = config.provider.secure_random;
        let mut seed = [0u8; 7];
        rng.fill(&mut seed)?;
        let mut grease = [0u16; 6];
        for (value, byte) in grease.iter_mut().zip(seed) {
            let byte = u16::from((byte & 0xf0) | 0x0a);
            *value = byte | (byte << 8);
        }
        if grease[2] == grease[3] {
            grease[3] ^= 0x1010;
        }
        // Fixed Android ABIs and the independent linux_amd64 reference are LE.
        // BoringSSL draws30 native uint32 values and uses modulo (not rejection).
        let mut entropy = [0u8; 30 * 4];
        rng.fill(&mut entropy)?;
        let mut extensions: Vec<_> = NAIVE150_EXTENSION_REGISTRY
            .iter()
            .copied()
            .map(ExtensionType::from)
            .collect();
        for slot in (1..extensions.len()).rev() {
            let start = (slot - 1) * 4;
            let value = u32::from_le_bytes(
                entropy[start..start + 4]
                    .try_into()
                    .unwrap(),
            );
            extensions.swap(slot, (value % (slot as u32 + 1)) as usize);
        }
        let ech = if real_ech {
            None
        } else {
            let group = config
                .find_kx_group(NamedGroup::X25519, ProtocolVersion::TLSv1_3)
                .ok_or_else(naive150_invalid)?;
            let encapsulated = group.start()?.pub_key().to_vec();
            if encapsulated.len() != 32 {
                return Err(naive150_invalid());
            }
            let mut size_seed = [0u8; size_of::<usize>()];
            rng.fill(&mut size_seed)?;
            let mut payload = vec![0; 144 + (usize::from_ne_bytes(size_seed) % 4) * 32];
            rng.fill(&mut payload)?;
            Some(EncryptedClientHello::Outer(EncryptedClientHelloOuter {
                cipher_suite: HpkeSymmetricCipherSuite {
                    kdf_id: HpkeKdf::from(1),
                    aead_id: HpkeAead::from(if aes_hardware { 1 } else { 3 }),
                },
                config_id: seed[6],
                enc: PayloadU16::new(encapsulated),
                payload: PayloadU16::new(payload),
            }))
        };
        Ok(Self {
            profile: if quic {
                ClientHelloLayout::Naive150Quic { aes_hardware }
            } else {
                ClientHelloLayout::Naive150 { aes_hardware }
            },
            encoding: WireEncoding {
                grease,
                has_grease: !quic,
                boring_padding: !quic,
                padding_len: None,
                extensions,
            },
            ech,
        })
    }

    fn apply_naive150(
        &self,
        hello: &mut ClientHelloPayload,
        changed_group: bool,
        aes_hardware: bool,
    ) -> Result<(), Error> {
        let ciphers = if aes_hardware {
            CIPHERS
        } else {
            NAIVE150_SOFTWARE_CIPHERS
        };
        hello.cipher_suites = core::iter::once(CipherSuite::from(self.encoding.grease[0]))
            .chain(
                ciphers
                    .iter()
                    .copied()
                    .map(CipherSuite::from),
            )
            .collect();
        hello.named_groups = Some(
            core::iter::once(NamedGroup::from(self.encoding.grease[1]))
                .chain(
                    GROUPS
                        .iter()
                        .copied()
                        .map(NamedGroup::from),
                )
                .collect(),
        );
        hello.signature_schemes = Some(
            NAIVE150_SIGNATURES
                .iter()
                .copied()
                .map(SignatureScheme::from)
                .collect(),
        );
        hello.renegotiation_info = Some(PayloadU8::new(vec![]));
        hello.sct_request = Some(());
        if hello.session_ticket.is_none() {
            hello.session_ticket = Some(ClientSessionTicket::Request);
        }
        if !alps::matches_alpn(hello, ApplicationSettingsCodepoint::Chrome, b"h2") {
            return Err(naive150_invalid());
        }
        let shares = hello
            .key_shares
            .as_mut()
            .ok_or_else(naive150_invalid)?;
        if changed_group {
            if shares.len() != 1
                || !self
                    .profile
                    .permits_group(shares[0].group)
            {
                return Err(naive150_invalid());
            }
        } else {
            if !shares
                .iter()
                .map(|s| s.group)
                .eq([NamedGroup::X25519MLKEM768, NamedGroup::X25519])
            {
                return Err(naive150_invalid());
            }
            // Cookie-only HRR reuses all original shares, including GREASE.
            shares.insert(
                0,
                KeyShareEntry::new(NamedGroup::from(self.encoding.grease[1]), &[0]),
            );
        }
        let versions = hello
            .supported_versions
            .as_mut()
            .ok_or_else(naive150_invalid)?;
        versions.tls13 = true;
        versions.tls12 = true;
        versions.tls11 = false;
        versions.tls10 = false;
        if let Some(ech) = &self.ech {
            hello.encrypted_client_hello = Some(ech.clone());
        }
        if hello.collect_used().iter().any(|typ| {
            ![
                0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17613, 65037,
            ]
            .contains(&u16::from(*typ))
                && !matches!(typ, ExtensionType::Cookie | ExtensionType::PreSharedKey)
        }) {
            return Err(naive150_invalid());
        }
        let mut encoding = self.encoding.clone();
        // BoringSSL applies F5 padding only before HRR. A legal HRR changes
        // the group or supplies a cookie; cookie-only retries keep key shares.
        encoding.boring_padding = !changed_group && hello.cookie.is_none();
        hello.wire_encoding = Some(encoding);
        hello.update_boring_padding()
    }

    fn apply_naive150_quic(
        &self,
        hello: &mut ClientHelloPayload,
        changed_group: bool,
        aes_hardware: bool,
    ) -> Result<(), Error> {
        let ciphers = if aes_hardware {
            &CIPHERS[..3]
        } else {
            &NAIVE150_SOFTWARE_CIPHERS[..3]
        };
        hello.cipher_suites = ciphers
            .iter()
            .copied()
            .map(CipherSuite::from)
            .collect();
        hello.named_groups = Some(
            GROUPS
                .iter()
                .copied()
                .map(NamedGroup::from)
                .collect(),
        );
        hello.signature_schemes = Some(
            NAIVE150_QUIC_SIGNATURES
                .iter()
                .copied()
                .map(SignatureScheme::from)
                .collect(),
        );
        hello.renegotiation_info = None;
        hello.extended_master_secret_request = None;
        hello.ec_point_formats = None;
        hello.session_ticket = None;
        hello.sct_request = None;
        hello.certificate_status_request = None;
        if !hello.session_id.as_ref().is_empty()
            || !hello
                .application_settings
                .as_ref()
                .is_some_and(|names| names.len() == 1 && names[0].as_ref() == b"h3")
        {
            return Err(naive150_invalid());
        }
        let shares = hello
            .key_shares
            .as_ref()
            .ok_or_else(naive150_invalid)?;
        if changed_group {
            if shares.len() != 1
                || !self
                    .profile
                    .permits_group(shares[0].group)
            {
                return Err(naive150_invalid());
            }
        } else if !shares
            .iter()
            .map(|s| s.group)
            .eq([NamedGroup::X25519MLKEM768, NamedGroup::X25519])
        {
            return Err(naive150_invalid());
        }
        let versions = hello
            .supported_versions
            .as_mut()
            .ok_or_else(naive150_invalid)?;
        versions.tls13 = true;
        versions.tls12 = false;
        versions.tls11 = false;
        versions.tls10 = false;
        if let Some(ech) = &self.ech {
            hello.encrypted_client_hello = Some(ech.clone());
        }
        if hello.collect_used().iter().any(|typ| {
            ![0, 10, 13, 16, 27, 43, 45, 51, 57, 17613, 65037].contains(&u16::from(*typ))
                && !matches!(typ, ExtensionType::Cookie | ExtensionType::PreSharedKey)
        }) {
            return Err(naive150_invalid());
        }
        hello.wire_encoding = Some(self.encoding.clone());
        Ok(())
    }

    pub(super) fn apply(
        &self,
        hello: &mut ClientHelloPayload,
        changed_group: bool,
    ) -> Result<(), Error> {
        if let ClientHelloLayout::Naive150 { aes_hardware } = self.profile {
            return self.apply_naive150(hello, changed_group, aes_hardware);
        }
        if let ClientHelloLayout::Naive150Quic { aes_hardware } = self.profile {
            return self.apply_naive150_quic(hello, changed_group, aes_hardware);
        }
        hello.cipher_suites = core::iter::once(CipherSuite::from(self.encoding.grease[0]))
            .chain(
                CIPHERS
                    .iter()
                    .map(|v| CipherSuite::from(*v)),
            )
            .collect();
        hello.named_groups = Some(
            core::iter::once(NamedGroup::from(self.encoding.grease[1]))
                .chain(
                    GROUPS
                        .iter()
                        .map(|v| NamedGroup::from(*v)),
                )
                .collect(),
        );
        hello.signature_schemes = Some(
            core::iter::once(SignatureScheme::from(self.encoding.grease[5]))
                .chain(
                    SIGNATURES
                        .iter()
                        .map(|v| SignatureScheme::from(*v)),
                )
                .collect(),
        );
        hello.renegotiation_info = Some(PayloadU8::new(vec![]));
        hello.sct_request = Some(());
        if !alps::matches_alpn(hello, ApplicationSettingsCodepoint::Chrome, b"h2") {
            return Err(invalid());
        }
        // Chrome requests TLS 1.2 tickets even without a client-side cache.
        if hello.session_ticket.is_none() {
            hello.session_ticket = Some(ClientSessionTicket::Request);
        }
        if !changed_group {
            hello
                .key_shares
                .as_mut()
                .ok_or_else(invalid)?
                .insert(
                    0,
                    KeyShareEntry::new(NamedGroup::from(self.encoding.grease[1]), &[0]),
                );
        }
        // The cover hello retains the pinned TLS 1.2/1.3 offer. ECH's inner
        // hello and the actual version policy remain TLS 1.3 only.
        if let Some(versions) = &mut hello.supported_versions {
            versions.tls12 = true;
        }
        if let Some(ech) = &self.ech {
            hello.encrypted_client_hello = Some(ech.clone());
        }
        // Never discard a caller's non-template extension silently.
        if hello.collect_used().iter().any(|typ| {
            !self.encoding.extensions.contains(typ)
                && !matches!(
                    typ,
                    ExtensionType::Cookie | ExtensionType::PreSharedKey | ExtensionType::EarlyData
                )
        }) {
            return Err(invalid());
        }
        hello.wire_encoding = Some(self.encoding.clone());
        Ok(())
    }
}
fn naive150_invalid() -> Error {
    Error::General("Naive150 ClientHello layout conflicts with configured TLS capabilities".into())
}

fn choose(rng: &dyn SecureRandom, upper: usize) -> Result<usize, Error> {
    let limit = 256 - (256 % upper);
    loop {
        let mut byte = [0];
        rng.fill(&mut byte)?;
        let value = usize::from(byte[0]);
        if value < limit {
            return Ok(value % upper);
        }
    }
}

// Chrome 155.0.8059.40 root-store IDs, pinned by uTLS a13c59ffe98b.
// An offer for certificate selection; certificate verification still uses configured roots.
pub(crate) const TRUST_ANCHORS: &[u8] = &[
    0x0, 0xb8, 0x5, 0x82, 0xdf, 0x13, 0x2, 0x1, 0x5, 0x82, 0xdf, 0x13, 0x2, 0x6, 0x5, 0x82, 0xdf,
    0x13, 0x2, 0xd, 0x5, 0x82, 0xdf, 0x13, 0x2, 0xe, 0x5, 0x82, 0xdf, 0x13, 0x2, 0xf, 0x5, 0x82,
    0xdf, 0x13, 0x2, 0x12, 0x5, 0x82, 0xdf, 0x13, 0x2, 0x13, 0x5, 0x82, 0xdf, 0x13, 0x2, 0x14, 0x8,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x1, 0x7, 0x8, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x1,
    0x8, 0x8, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x1, 0x9, 0x8, 0x83, 0x9a, 0x64, 0x8c, 0x9b,
    0x2d, 0x1, 0xa, 0x8, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x1, 0xb, 0x8, 0x83, 0x9a, 0x64, 0x8c,
    0x9b, 0x2d, 0x1, 0xc, 0x8, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x1, 0xd, 0x8, 0x83, 0x9a, 0x64,
    0x8c, 0x9b, 0x2d, 0x1, 0x12, 0x8, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x1, 0x13, 0x4, 0xd6,
    0x79, 0x9, 0x1, 0x4, 0xd6, 0x79, 0x9, 0x4, 0x4, 0xd6, 0x79, 0x9, 0x5, 0x4, 0xd6, 0x79, 0x9,
    0x6, 0x4, 0xd6, 0x79, 0x9, 0x7, 0x4, 0xd6, 0x79, 0x9, 0x8, 0x4, 0xd6, 0x79, 0x9, 0xa, 0x4,
    0xd6, 0x79, 0x9, 0xb, 0x4, 0xd6, 0x79, 0x9, 0xc, 0x4, 0xd6, 0x79, 0x9, 0xd, 0x4, 0xd6, 0x79,
    0x9, 0xf,
];
