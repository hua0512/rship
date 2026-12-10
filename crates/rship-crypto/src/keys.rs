//! Key derivation (Argon2id + domain-separated HKDF-SHA256) with `zeroize` memory scrubbing.
//!
//! Passphrase vaults derive their 256-bit [`MasterKey`] with Argon2id. Two derivations exist:
//!
//! - [`MasterKey::from_passphrase_argon2id`]: the current scheme. The caller supplies a random
//!   per-vault salt (see [`generate_salt`]) of at least [`MIN_SALT_LEN`] bytes and explicit
//!   [`Argon2idParams`] ([`Argon2idParams::DEFAULT`] for new vaults); both are recorded next to
//!   the vault (in rship's remote config) so the parameters can be raised for new vaults
//!   without breaking old ones.
//! - [`MasterKey::from_passphrase_legacy`]: the rship 0.1.x scheme, kept so existing vaults keep
//!   opening. It uses [`Argon2idParams::LEGACY_V0_1`] and, unless the user configured a salt, one
//!   fixed salt shared by every such vault, so a single precomputed dictionary attacks all of them.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rship_core::{Error, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::filename::NAME_AAD;

/// Salt used by rship 0.1.x passphrase vaults that configured no salt of their own.
const LEGACY_DEFAULT_SALT: &[u8] = b"rship-crypto-v1-default-salt";
const INFO_DATA_KEY: &[u8] = b"rship-stream-oae2-v1-data";
const INFO_NAME_ENC_KEY: &[u8] = b"rship-stream-oae2-v1-name-enc";
const INFO_NAME_MAC_KEY: &[u8] = b"rship-stream-oae2-v1-name-mac";

/// Minimum salt length accepted by [`MasterKey::from_passphrase_argon2id`] (128 bits, RFC 9106 §3.1).
pub const MIN_SALT_LEN: usize = 16;
/// Length of salts produced by [`generate_salt`].
pub const GENERATED_SALT_LEN: usize = 16;
/// Minimum user-supplied salt length for the legacy derivation (the Argon2 minimum).
///
/// rship 0.1.x silently replaced shorter salts with the built-in salt; they are now rejected.
pub const LEGACY_MIN_SALT_LEN: usize = 8;

/// Fill `buf` from the operating system's CSPRNG (`getrandom`).
fn fill_os_random(buf: &mut [u8]) -> Result<()> {
    use rand::TryRng as _;
    rand::rngs::SysRng.try_fill_bytes(buf).map_err(|e| {
        Error::protocol(format!(
            "operating system random number generator failed: {e}"
        ))
    })
}

/// Generate a fresh random Argon2id salt ([`GENERATED_SALT_LEN`] bytes) from the OS CSPRNG.
pub fn generate_salt() -> Result<[u8; GENERATED_SALT_LEN]> {
    let mut salt = [0u8; GENERATED_SALT_LEN];
    fill_os_random(&mut salt)?;
    Ok(salt)
}

/// Argon2id (version 0x13) cost parameters for passphrase key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2idParams {
    /// Memory cost in KiB (`m`).
    pub memory_kib: u32,
    /// Number of passes over memory (`t`).
    pub iterations: u32,
    /// Number of lanes (`p`).
    pub parallelism: u32,
}

impl Argon2idParams {
    /// Parameters of rship 0.1.x passphrase vaults: 19 MiB, `t = 2`, `p = 1` (the OWASP minimum).
    pub const LEGACY_V0_1: Self = Self {
        memory_kib: 19 * 1024,
        iterations: 2,
        parallelism: 1,
    };

    /// Default parameters for new passphrase vaults: 32 MiB, `t = 3`, `p = 1`.
    ///
    /// About 2.5 times the work of [`Argon2idParams::LEGACY_V0_1`] and above the OWASP
    /// minimum (19 MiB, `t = 2`). The memory cost is sized so that deriving the key, which
    /// happens once when the remote is opened, stays within rship's 64 MiB peak-RSS budget.
    /// `p = 1` because this implementation computes lanes one after another on one thread:
    /// extra lanes would not raise the work done per second of unlock time, while an attacker
    /// could still compute them in parallel. Vaults may record stronger
    /// parameters (for example RFC 9106's 64 MiB / `t = 3` or 2 GiB / `t = 1` options).
    pub const DEFAULT: Self = Self {
        memory_kib: 32 * 1024,
        iterations: 3,
        parallelism: 1,
    };

    /// Largest accepted memory cost (4 GiB), so a corrupted config cannot exhaust memory.
    pub const MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024;
    /// Largest accepted pass count, so a corrupted config cannot hang the process.
    pub const MAX_ITERATIONS: u32 = 64;
    /// Largest accepted lane count.
    pub const MAX_PARALLELISM: u32 = 64;

    /// Check that the parameters are valid for Argon2id and within rship's safety bounds.
    pub fn validate(&self) -> Result<()> {
        if self.parallelism == 0 || self.parallelism > Self::MAX_PARALLELISM {
            return Err(Error::config(format!(
                "argon2id parallelism must be between 1 and {} (got {})",
                Self::MAX_PARALLELISM,
                self.parallelism
            )));
        }
        if self.iterations == 0 || self.iterations > Self::MAX_ITERATIONS {
            return Err(Error::config(format!(
                "argon2id iterations must be between 1 and {} (got {})",
                Self::MAX_ITERATIONS,
                self.iterations
            )));
        }
        let min_memory = 8 * self.parallelism;
        if self.memory_kib < min_memory || self.memory_kib > Self::MAX_MEMORY_KIB {
            return Err(Error::config(format!(
                "argon2id memory_kib must be between {min_memory} and {} (got {})",
                Self::MAX_MEMORY_KIB,
                self.memory_kib
            )));
        }
        Ok(())
    }

    fn to_argon2(self) -> Result<Params> {
        self.validate()?;
        Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|e| Error::config(format!("argon2id params: {e}")))
    }
}

fn argon2id_derive(passphrase: &str, salt: &[u8], params: Argon2idParams) -> Result<MasterKey> {
    if passphrase.is_empty() {
        return Err(Error::protocol("encryption passphrase cannot be empty"));
    }
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.to_argon2()?);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|e| Error::protocol(format!("argon2id key derivation failed: {e}")))?;
    Ok(MasterKey { bytes: out })
}

/// 256-bit master key zeroized on drop.
#[derive(Clone)]
pub struct MasterKey {
    bytes: [u8; 32],
}

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Generate a random 256-bit master key from the operating system's CSPRNG (`getrandom`).
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot supply random bytes; use
    /// [`MasterKey::try_generate`] to handle that case.
    pub fn generate() -> Self {
        Self::try_generate().expect("operating system random number generator unavailable")
    }

    /// Generate a random 256-bit master key from the operating system's CSPRNG (`getrandom`).
    pub fn try_generate() -> Result<Self> {
        let mut bytes = [0u8; 32];
        fill_os_random(&mut bytes)?;
        Ok(Self { bytes })
    }

    /// Encode this 256-bit master key as a lowercase 64-character hex string.
    pub fn to_hex(&self) -> String {
        hex::encode(self.bytes)
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let mut raw = hex::decode(hex_str.trim())
            .map_err(|e| Error::protocol(format!("invalid hex master key: {e}")))?;
        if raw.len() != 32 {
            let len = raw.len();
            raw.zeroize();
            return Err(Error::protocol(format!(
                "master key must be 32 bytes (64 hex chars), got {len} bytes",
            )));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw);
        raw.zeroize();
        Ok(Self { bytes })
    }

    /// Derive a master key with Argon2id from `passphrase`, a per-vault random `salt` of at
    /// least [`MIN_SALT_LEN`] bytes, and explicit cost `params`.
    ///
    /// Use [`generate_salt`] and [`Argon2idParams::DEFAULT`] for a new vault, and store
    /// both: the passphrase alone cannot reproduce the key.
    pub fn from_passphrase_argon2id(
        passphrase: &str,
        salt: &[u8],
        params: Argon2idParams,
    ) -> Result<Self> {
        if salt.len() < MIN_SALT_LEN {
            return Err(Error::config(format!(
                "argon2id salt must be at least {MIN_SALT_LEN} bytes (got {} bytes)",
                salt.len()
            )));
        }
        argon2id_derive(passphrase, salt, params)
    }

    /// Derive a master key the way rship 0.1.x did, to open vaults created by those versions.
    ///
    /// Uses [`Argon2idParams::LEGACY_V0_1`] and either the user's `salt` or, when `None`, a
    /// fixed salt shared by every such vault. Do not use it for new vaults.
    ///
    /// # Errors
    ///
    /// A `salt` shorter than [`LEGACY_MIN_SALT_LEN`] bytes is an error. (rship 0.1.x silently
    /// used the built-in salt instead; a vault written that way opens with `salt: None`.)
    pub fn from_passphrase_legacy(passphrase: &str, salt: Option<&[u8]>) -> Result<Self> {
        let salt_bytes = match salt {
            None => LEGACY_DEFAULT_SALT,
            Some(s) if s.len() < LEGACY_MIN_SALT_LEN => {
                return Err(Error::config(format!(
                    "argon2id salt must be at least {LEGACY_MIN_SALT_LEN} bytes (got {} bytes)",
                    s.len()
                )));
            }
            Some(s) => s,
        };
        argon2id_derive(passphrase, salt_bytes, Argon2idParams::LEGACY_V0_1)
    }

    /// Derive a master key with the rship 0.1.x scheme.
    #[deprecated(
        note = "uses the rship 0.1 fixed-salt derivation; use `from_passphrase_argon2id` with \
                `generate_salt()` for new vaults, or `from_passphrase_legacy` to open 0.1 vaults"
    )]
    pub fn from_passphrase(passphrase: &str, salt: Option<&[u8]>) -> Result<Self> {
        Self::from_passphrase_legacy(passphrase, salt)
    }

    pub fn derive_subkeys(&self) -> CryptoKeys {
        let hk = Hkdf::<Sha256>::new(None, &self.bytes);
        // Expand straight into the zeroize-on-drop struct so no stack copy of a subkey remains.
        let mut keys = CryptoKeys {
            data_key: [0u8; 32],
            name_enc_key: [0u8; 32],
            name_mac_key: [0u8; 32],
            name_mac_inner: Sha256::new(),
            name_mac_outer: Sha256::new(),
        };
        hk.expand(INFO_DATA_KEY, &mut keys.data_key)
            .expect("32-byte HKDF expand");
        hk.expand(INFO_NAME_ENC_KEY, &mut keys.name_enc_key)
            .expect("32-byte HKDF expand");
        hk.expand(INFO_NAME_MAC_KEY, &mut keys.name_mac_key)
            .expect("32-byte HKDF expand");
        // Precompute RFC 2104 HMAC-SHA256 inner/outer block midstates once so each
        // `encrypt_segment` clones the midstate instead of re-hashing 64-byte pads.
        const HMAC_BLOCK: usize = 64;
        let mut ipad = [0x36u8; HMAC_BLOCK];
        let mut opad = [0x5cu8; HMAC_BLOCK];
        for i in 0..32 {
            ipad[i] ^= keys.name_mac_key[i];
            opad[i] ^= keys.name_mac_key[i];
        }
        keys.name_mac_inner.update(ipad);
        keys.name_mac_inner.update(NAME_AAD);
        keys.name_mac_inner.update([0u8]);
        keys.name_mac_outer.update(opad);
        ipad.zeroize();
        opad.zeroize();
        keys
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Domain-separated subkeys derived from [`MasterKey`].
#[derive(Clone)]
pub struct CryptoKeys {
    pub(crate) data_key: [u8; 32],
    pub(crate) name_enc_key: [u8; 32],
    pub(crate) name_mac_key: [u8; 32],
    pub(crate) name_mac_inner: Sha256,
    pub(crate) name_mac_outer: Sha256,
}

impl std::fmt::Debug for CryptoKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CryptoKeys([REDACTED])")
    }
}

impl Drop for CryptoKeys {
    fn drop(&mut self) {
        self.data_key.zeroize();
        self.name_enc_key.zeroize();
        self.name_mac_key.zeroize();
        self.name_mac_inner = Sha256::new();
        self.name_mac_outer = Sha256::new();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known-answer vectors for the legacy scheme, cross-checked against the Argon2 reference
    /// implementation (`argon2 <salt> -id -t 2 -k 19456 -p 1 -l 32 -r`). Any change here would
    /// lock users out of vaults created by rship 0.1.x.
    #[test]
    fn legacy_derivation_matches_rship_0_1_known_answers() {
        let k = MasterKey::from_passphrase_legacy("rship-legacy-fixture-passphrase", None).unwrap();
        assert_eq!(k.to_hex(), LEGACY_DEFAULT_SALT_KAT);
        let k = MasterKey::from_passphrase_legacy(
            "rship-legacy-fixture-passphrase",
            Some(b"legacy-salt-0001"),
        )
        .unwrap();
        assert_eq!(k.to_hex(), LEGACY_CUSTOM_SALT_KAT);
        #[allow(deprecated)]
        let k = MasterKey::from_passphrase("rship-legacy-fixture-passphrase", None).unwrap();
        assert_eq!(k.to_hex(), LEGACY_DEFAULT_SALT_KAT);
    }

    const LEGACY_DEFAULT_SALT_KAT: &str =
        "bcc2e2ab0ee0ffd71ed142e4473ac3ec655395042f62f5500f4e4ea458713f92";
    const LEGACY_CUSTOM_SALT_KAT: &str =
        "bbab654b8915d871013912066821682d9cb4c0bdbe292d1dc87942fa4846f352";

    /// Known-answer vector for new vaults with [`Argon2idParams::DEFAULT`], cross-checked
    /// against the reference implementation (`argon2 0123456789abcdef -id -t 3 -k 32768 -p 1`).
    #[test]
    fn argon2id_default_params_match_reference_implementation() {
        assert_eq!(
            Argon2idParams::DEFAULT,
            Argon2idParams {
                memory_kib: 32 * 1024,
                iterations: 3,
                parallelism: 1,
            }
        );
        let started = std::time::Instant::now();
        let k = MasterKey::from_passphrase_argon2id(
            "rship-kdf-kat-passphrase",
            b"0123456789abcdef",
            Argon2idParams::DEFAULT,
        )
        .unwrap();
        eprintln!("DEFAULT derivation took {:?}", started.elapsed());
        assert_eq!(
            k.to_hex(),
            "e97d4cf35c1a92f51b7e5740eab88990683283d6ee7bb4e69c2b1cc494d1474d"
        );
    }

    #[test]
    fn legacy_derivation_rejects_short_salt_instead_of_falling_back() {
        for short in [&b""[..], b"a", b"1234567"] {
            let err = MasterKey::from_passphrase_legacy("pw", Some(short)).unwrap_err();
            assert!(err.to_string().contains("at least 8 bytes"), "{err}");
        }
        #[allow(deprecated)]
        let res = MasterKey::from_passphrase("pw", Some(b"short"));
        assert!(
            res.is_err(),
            "a short salt must not silently fall back to the built-in salt"
        );
        assert!(MasterKey::from_passphrase_legacy("pw", Some(b"12345678")).is_ok());
    }

    #[test]
    fn argon2id_derivation_requires_random_length_salt_and_valid_params() {
        let small = Argon2idParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        };
        let err = MasterKey::from_passphrase_argon2id("pw", &[7u8; 15], small).unwrap_err();
        assert!(err.to_string().contains("at least 16 bytes"), "{err}");
        assert!(MasterKey::from_passphrase_argon2id("", &[7u8; 16], small).is_err());

        for bad in [
            Argon2idParams {
                parallelism: 0,
                ..small
            },
            Argon2idParams {
                iterations: 0,
                ..small
            },
            Argon2idParams {
                memory_kib: 7,
                ..small
            },
            Argon2idParams {
                memory_kib: Argon2idParams::MAX_MEMORY_KIB + 1,
                ..small
            },
            Argon2idParams {
                iterations: Argon2idParams::MAX_ITERATIONS + 1,
                ..small
            },
            Argon2idParams {
                parallelism: Argon2idParams::MAX_PARALLELISM + 1,
                memory_kib: 8 * 1024,
                ..small
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
            assert!(MasterKey::from_passphrase_argon2id("pw", &[7u8; 16], bad).is_err());
        }
        Argon2idParams::DEFAULT.validate().unwrap();
        Argon2idParams::LEGACY_V0_1.validate().unwrap();

        // Salt and every parameter are inputs to the key.
        let base = MasterKey::from_passphrase_argon2id("pw", &[7u8; 16], small).unwrap();
        let other_salt = MasterKey::from_passphrase_argon2id("pw", &[8u8; 16], small).unwrap();
        let other_t = MasterKey::from_passphrase_argon2id(
            "pw",
            &[7u8; 16],
            Argon2idParams {
                iterations: 2,
                ..small
            },
        )
        .unwrap();
        let other_p = MasterKey::from_passphrase_argon2id(
            "pw",
            &[7u8; 16],
            Argon2idParams {
                parallelism: 2,
                ..small
            },
        )
        .unwrap();
        let again = MasterKey::from_passphrase_argon2id("pw", &[7u8; 16], small).unwrap();
        assert_eq!(base.to_hex(), again.to_hex());
        assert_ne!(base.to_hex(), other_salt.to_hex());
        assert_ne!(base.to_hex(), other_t.to_hex());
        assert_ne!(base.to_hex(), other_p.to_hex());
    }

    #[test]
    fn generated_salts_are_random_and_long_enough() {
        let a = generate_salt().unwrap();
        let b = generate_salt().unwrap();
        assert!(a.len() >= MIN_SALT_LEN);
        assert_ne!(a, b);
    }

    #[test]
    fn generate_random_master_key_round_trips_hex() {
        let k1 = MasterKey::generate();
        let k2 = MasterKey::generate();
        let h1 = k1.to_hex();
        let h2 = k2.to_hex();
        assert_eq!(h1.len(), 64);
        assert_eq!(h2.len(), 64);
        assert_ne!(h1, h2);
        let parsed = MasterKey::from_hex(&h1).unwrap();
        assert_eq!(parsed.to_hex(), h1);
    }

    #[test]
    fn prop_master_key_hex_bijection_and_subkey_domain_separation() {
        use crate::prop_test::{SeedGuard, rng_for, seeds_for};
        use rand::{Rng, RngExt};

        let seeds = seeds_for(0x5253_4849_4B45_5901, 256);
        let total = seeds.len();
        for (case_idx, seed) in seeds {
            let _guard = SeedGuard::new(
                "master_key_hex_bijection_and_subkey_domain_separation",
                case_idx,
                total,
                seed,
            );
            let mut rng = rng_for(seed);

            let mut raw = [0u8; 32];
            rng.fill_bytes(&mut raw);
            let key = MasterKey::from_bytes(raw);

            // Debug formatting must never leak key material.
            let dbg_master = format!("{key:?}");
            assert!(dbg_master.contains("REDACTED"), "seed={seed:#018x}");

            // Hex roundtrip (lowercase, uppercase, surrounding whitespace).
            let hex_str = key.to_hex();
            assert_eq!(hex_str.len(), 64, "seed={seed:#018x}");
            assert_eq!(
                MasterKey::from_hex(&hex_str).unwrap().to_hex(),
                hex_str,
                "seed={seed:#018x}"
            );
            let padded_upper = format!("  {}\n", hex_str.to_ascii_uppercase());
            assert_eq!(
                MasterKey::from_hex(&padded_upper).unwrap().to_hex(),
                hex_str,
                "seed={seed:#018x}"
            );

            // Deterministic HKDF subkeys with pairwise domain separation.
            let sub1 = key.derive_subkeys();
            let sub2 = key.derive_subkeys();
            assert_eq!(sub1.data_key, sub2.data_key, "seed={seed:#018x}");
            assert_eq!(sub1.name_enc_key, sub2.name_enc_key, "seed={seed:#018x}");
            assert_eq!(sub1.name_mac_key, sub2.name_mac_key, "seed={seed:#018x}");
            assert_ne!(sub1.data_key, raw, "seed={seed:#018x}");
            assert_ne!(sub1.name_enc_key, raw, "seed={seed:#018x}");
            assert_ne!(sub1.name_mac_key, raw, "seed={seed:#018x}");
            assert_ne!(sub1.data_key, sub1.name_enc_key, "seed={seed:#018x}");
            assert_ne!(sub1.data_key, sub1.name_mac_key, "seed={seed:#018x}");
            assert_ne!(sub1.name_enc_key, sub1.name_mac_key, "seed={seed:#018x}");
            assert!(
                format!("{sub1:?}").contains("REDACTED"),
                "seed={seed:#018x}"
            );

            // Single-bit difference in master key changes all derived subkeys.
            let mut raw2 = raw;
            let bit_idx = rng.random_range(0usize..256);
            raw2[bit_idx / 8] ^= 1u8 << (bit_idx % 8);
            let sub_other = MasterKey::from_bytes(raw2).derive_subkeys();
            assert_ne!(sub1.data_key, sub_other.data_key, "seed={seed:#018x}");
            assert_ne!(
                sub1.name_enc_key, sub_other.name_enc_key,
                "seed={seed:#018x}"
            );
            assert_ne!(
                sub1.name_mac_key, sub_other.name_mac_key,
                "seed={seed:#018x}"
            );

            // Malformed hex (truncated, oversized, invalid char) must cleanly return Err.
            let cut = rng.random_range(0usize..64);
            assert!(
                MasterKey::from_hex(&hex_str[..cut]).is_err(),
                "seed={seed:#018x}"
            );
            let extra = format!("{hex_str}00");
            assert!(MasterKey::from_hex(&extra).is_err(), "seed={seed:#018x}");
            let mut bad_hex = hex_str.into_bytes();
            let pos = rng.random_range(0usize..64);
            bad_hex[pos] = b'z';
            assert!(
                MasterKey::from_hex(std::str::from_utf8(&bad_hex).unwrap()).is_err(),
                "seed={seed:#018x}"
            );
        }
    }
}
