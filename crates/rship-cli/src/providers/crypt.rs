//! Client-side STREAM OAE2 encryption overlay [`ProviderAdapter`] and interactive
//! `rship auth crypt` handler.
//!
//! A new passphrase vault always gets a random salt and explicit Argon2id parameters,
//! recorded in the remote's `kdf` config entry. Existing vaults keep the derivation they
//! were created with: re-running `auth crypt` never changes the salt or parameters of a
//! passphrase vault, since that would make its files unreadable.

use anyhow::{Result, bail};
use async_trait::async_trait;
use rship_core::path::RelPath;
use rship_core::state::OperationRecord;
use rship_crypto::keys::LEGACY_MIN_SALT_LEN;
use rship_crypto::{Argon2idParams, MasterKey};

use crate::cli::CryptAuthArgs;
use rship::config::parse_byte_size;
use crate::errors::config_err;
use crate::ops::config_ops::remote_summary;
use crate::prompt::{self, SecretOutcome, SelectItem};
use rship::config::{AppPaths, CryptKdfConfig, CryptRemoteConfig, RemoteConfig};
use rship::secrets::resolve_opt_secret;

use super::wizard::PromptWizard;
use super::{
    AuthContext, AuthOutcome, BuildContext, PortableBundle, ProviderAdapter, abort_gc_for_remotes,
    apply_secret_outcome, clear_secret_opt, merge_flag_secret,
};

pub struct CryptAdapter;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FilenameEncMode {
    Standard,
    Off,
}

impl FilenameEncMode {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "standard" | "std" => Some(Self::Standard),
            "off" | "none" => Some(Self::Off),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Off => "off",
        }
    }
}

const FILENAME_ENC_ITEMS: &[(FilenameEncMode, &str, &str)] = &[
    (
        FilenameEncMode::Standard,
        "standard",
        "Recommended — encrypt both file contents and file/folder names",
    ),
    (
        FilenameEncMode::Off,
        "off",
        "Encrypt file contents only, keep plaintext filenames",
    ),
];

pub(super) fn handle_auth(args: CryptAuthArgs, ctx: &mut AuthContext<'_>) -> Result<AuthOutcome> {
    let any_config_flag = args.target.is_some()
        || args.password.is_some()
        || args.key_hex.is_some()
        || args.salt.is_some()
        || args.legacy_kdf
        || args.kdf_memory.is_some()
        || args.kdf_iterations.is_some()
        || args.filename_encryption.is_some();

    let mut wiz = PromptWizard::begin(args.remote, "vault", "crypt", any_config_flag, ctx)?;

    let existing = match wiz.ctx.app_cfg.remotes.get(&wiz.remote) {
        Some(RemoteConfig::Crypt(c)) => Some((**c).clone()),
        _ => None,
    };

    wiz.section(
        &format!("Configure encrypted vault `{}`", wiz.remote),
        existing.is_some(),
        "Editing existing encrypted vault — press Enter to keep current values",
        "Wrap any configured remote or local directory with client-side XChaCha20-Poly1305 encryption",
    );

    // 1. Underlying target (`remote:path` or local path)
    let existing_target = existing
        .as_ref()
        .map(|c| c.remote.as_str())
        .filter(|t| !t.is_empty());
    let target = if let Some(t) = args.target {
        t
    } else if wiz.full_wizard || (wiz.ctx.interactive && existing_target.is_none()) {
        wiz.did_prompt = true;
        let candidates: Vec<(String, String)> = wiz
            .ctx
            .app_cfg
            .remotes
            .iter()
            .filter(|(name, _)| *name != &wiz.remote)
            .map(|(name, cfg)| {
                (
                    name.clone(),
                    format!("{} · {}", cfg.kind_str(), remote_summary(cfg)),
                )
            })
            .collect();

        if !candidates.is_empty() && existing_target.is_none() {
            let mut items: Vec<SelectItem> = candidates
                .iter()
                .map(|(n, desc)| SelectItem::new(format!("{n}:")).with_desc(desc))
                .collect();
            let custom_idx = items.len();
            items.push(
                SelectItem::new("Custom target or local directory")
                    .with_desc("Enter any `remote:subpath` or local filesystem path"),
            );
            let idx = prompt::select("Underlying storage remote to encrypt", &items, 0)?;
            if idx < custom_idx {
                let base_remote = &candidates[idx].0;
                let subpath = prompt::text(
                    &format!("Subpath inside `{base_remote}:`"),
                    Some("vault"),
                    Some("Encrypted files will be stored under this prefix (leave empty for root)"),
                    false,
                )?;
                match subpath {
                    Some(p) => format!("{base_remote}:{}", p.trim_start_matches('/')),
                    None => format!("{base_remote}:"),
                }
            } else {
                prompt::text_required(
                    "Underlying target (`remote:subpath` or local path)",
                    None,
                    Some("Examples: my-r2:encrypted-vault, gdrive:vault, ~/vault"),
                )?
            }
        } else {
            prompt::text_required(
                "Underlying target (`remote:subpath` or local path)",
                existing_target,
                Some("Examples: my-r2:encrypted-vault, gdrive:vault, ~/vault"),
            )?
        }
    } else if let Some(prev) = existing_target {
        prev.to_string()
    } else {
        return Err(config_err(format!(
            "missing `--target <REMOTE:PATH|DIR>` for crypt remote `{}` (run interactively in a terminal or pass `--target`)",
            wiz.remote
        )));
    };

    // 2. Encryption key (Argon2id passphrase or 256-bit hex MasterKey)
    if let Some(ref hk) = args.key_hex {
        let _ = MasterKey::from_hex(hk)?;
    }
    let legacy_requested = args.legacy_kdf || args.salt.is_some();
    if let Some(ref s) = args.salt
        && s.len() < LEGACY_MIN_SALT_LEN
    {
        return Err(config_err(format!(
            "legacy `--salt` must be at least {LEGACY_MIN_SALT_LEN} bytes (got {} bytes)",
            s.len()
        )));
    }
    if legacy_requested && args.key_hex.is_some() {
        return Err(config_err(
            "`--salt` and `--legacy-kdf` apply only to passphrase vaults, not `--key-hex`",
        ));
    }
    if legacy_requested && existing.as_ref().is_some_and(|c| c.kdf.is_some()) {
        return Err(config_err(format!(
            "crypt remote `{}` already records a random salt (`kdf`); `--salt` and `--legacy-kdf` \
             only re-attach vaults created by rship 0.1. Use a new remote name instead",
            wiz.remote
        )));
    }
    // An existing remote without `key_hex` is a passphrase vault (its passphrase may also come
    // from `RSHIP_CRYPT_PASSWORD`); its salt and KDF parameters must never change.
    let existing_passphrase_vault = existing
        .as_ref()
        .filter(|c| c.key_hex.as_deref().is_none_or(|k| k.trim().is_empty()));
    let kdf_flags = args.kdf_memory.is_some() || args.kdf_iterations.is_some();
    let new_vault_params = new_vault_kdf_params(args.kdf_memory.as_deref(), args.kdf_iterations)?;
    if kdf_flags && existing_passphrase_vault.is_some() && args.key_hex.is_none() {
        return Err(config_err(format!(
            "crypt remote `{}` already exists as a passphrase vault and its key derivation \
             cannot change; `--kdf-memory` and `--kdf-iterations` apply only when creating a \
             new vault (use a new remote name)",
            wiz.remote
        )));
    }

    let mut password = merge_flag_secret(
        args.password.clone(),
        existing.as_ref().and_then(|c| c.password.as_deref()),
    )?;
    let mut key_hex = merge_flag_secret(
        args.key_hex.clone(),
        existing.as_ref().and_then(|c| c.key_hex.as_deref()),
    )?;

    let has_key_material = password.as_deref().is_some_and(|s| !s.is_empty())
        || key_hex.as_deref().is_some_and(|s| !s.is_empty());

    if wiz.full_wizard || (wiz.ctx.interactive && !has_key_material) {
        wiz.did_prompt = true;
        let def_mode = if key_hex.is_some() && password.is_none() {
            2
        } else {
            0
        };
        let key_items = [
            SelectItem::new("Passphrase (Argon2id key derivation)")
                .with_desc("Recommended — enter & confirm a memorable passphrase"),
            SelectItem::new("Generate random 256-bit master key")
                .with_desc("Maximum entropy (64-char hex key generated by OS CSPRNG)"),
            SelectItem::new("Enter existing 64-character hex master key")
                .with_desc("Reuse a previously generated 256-bit hex key"),
        ];
        match prompt::select("Vault encryption key", &key_items, def_mode)? {
            0 => {
                key_hex = clear_secret_opt(key_hex.as_deref());
                let has_pw = password.as_deref().is_some_and(|s| !s.is_empty());
                let pw_out = prompt::password_confirmed(
                    "Vault passphrase",
                    "Confirm vault passphrase",
                    has_pw,
                    true,
                    Some("Store a backup copy safely — forgotten passphrases cannot be recovered!"),
                )?;
                password = apply_secret_outcome(pw_out, password.as_deref())?;
            }
            1 => {
                password = clear_secret_opt(password.as_deref());
                let generated = MasterKey::generate();
                let hex_key = generated.to_hex();
                prompt::warn(
                    "Generated a new 256-bit master key. Save a backup copy — losing it permanently locks your vault!",
                );
                prompt::note(&format!("Master key (hex): {hex_key}"));
                key_hex = apply_secret_outcome(SecretOutcome::Value(hex_key), key_hex.as_deref())?;
            }
            _ => {
                password = clear_secret_opt(password.as_deref());
                let has_hk = key_hex.as_deref().is_some_and(|s| !s.is_empty());
                loop {
                    let hk_out =
                        prompt::password("64-character hex master key", has_hk, true, None)?;
                    match &hk_out {
                        SecretOutcome::Value(v) => {
                            if let Err(e) = MasterKey::from_hex(v) {
                                prompt::validation_err(&e.to_string());
                                continue;
                            }
                        }
                        SecretOutcome::KeepExisting | SecretOutcome::Empty => {}
                    }
                    key_hex = apply_secret_outcome(hk_out, key_hex.as_deref())?;
                    break;
                }
            }
        }
    } else if !has_key_material {
        return Err(config_err(
            "either `--password` or `--key-hex` is required for `rship auth crypt` (run interactively in a terminal or pass flags)",
        ));
    } else if args.key_hex.is_some() && args.password.is_none() {
        password = clear_secret_opt(password.as_deref());
    } else if args.password.is_some() && args.key_hex.is_none() {
        key_hex = clear_secret_opt(key_hex.as_deref());
    }

    // 3. Filename encryption mode
    let cur_mode = existing
        .as_ref()
        .and_then(|c| c.filename_encryption.as_deref())
        .and_then(FilenameEncMode::parse)
        .unwrap_or(FilenameEncMode::Standard);
    let mode = wiz
        .select_flag_or_menu(
            "Filename encryption mode",
            args.filename_encryption.as_deref(),
            FilenameEncMode::parse,
            |other| {
                config_err(format!(
                    "invalid --filename-encryption `{other}` (expected `standard` or `off`)"
                ))
            },
            FILENAME_ENC_ITEMS,
            cur_mode,
            cur_mode,
        )?
        .as_str()
        .to_string();

    // 4. Key derivation record for passphrase vaults.
    let uses_passphrase = key_hex.as_deref().is_none_or(|k| k.trim().is_empty());
    let (salt, kdf, kdf_kind) = if !uses_passphrase {
        (None, None, KdfKind::NotPassphrase)
    } else if legacy_requested {
        let salt = args.salt.clone().or_else(|| {
            existing_passphrase_vault.and_then(|c| c.salt.clone())
        });
        (salt, None, KdfKind::Legacy)
    } else if let Some(prev) = existing_passphrase_vault {
        let kind = if prev.kdf.is_some() {
            KdfKind::Recorded
        } else {
            KdfKind::Legacy
        };
        (prev.salt.clone(), prev.kdf.clone(), kind)
    } else {
        let p = new_vault_params;
        let kdf = CryptKdfConfig::generate_with(p.memory_kib, p.iterations, p.parallelism)?;
        (None, Some(kdf), KdfKind::Generated)
    };
    if kdf_flags && kdf_kind != KdfKind::Generated {
        return Err(config_err(
            "`--kdf-memory` and `--kdf-iterations` apply only to a new passphrase vault",
        ));
    }

    let mut ccfg = CryptRemoteConfig::new(target.clone()).with_filename_encryption(mode.clone());
    ccfg.password = password;
    ccfg.key_hex = key_hex;
    ccfg.salt = salt;
    ccfg.kdf = kdf;

    let remote = wiz.remote.clone();
    let config_path = wiz.ctx.paths.config_file.display().to_string();
    let msg = format!(
        "configured STREAM OAE2 crypt remote `{remote}` -> `{target}` (filename_encryption={mode}) in {config_path}"
    );
    let outcome = wiz.finish(ccfg.into(), &msg)?;
    match kdf_kind {
        KdfKind::Generated | KdfKind::Recorded => prompt::warn(&format!(
            "Back up the `[remotes.{remote}]` entry of {config_path}, including its `kdf` salt \
             (or run `rship auth export {remote} --output <FILE>`). The passphrase alone cannot \
             decrypt this vault: without that entry its files are unrecoverable."
        )),
        KdfKind::Legacy => prompt::warn(&format!(
            "`{remote}` uses the legacy rship 0.1 key derivation (shared or user-chosen salt, \
             19 MiB Argon2id). Keep it only to read existing data: create a new vault with \
             `rship auth crypt <NEW> --target <NEW-LOCATION>` and copy the data across."
        )),
        KdfKind::NotPassphrase => {}
    }
    Ok(outcome)
}

/// Argon2id parameters for a new passphrase vault: the default, or what `--kdf-memory` and
/// `--kdf-iterations` ask for. Choices weaker than the default are refused.
fn new_vault_kdf_params(
    kdf_memory: Option<&str>,
    kdf_iterations: Option<u32>,
) -> Result<Argon2idParams> {
    let default = Argon2idParams::DEFAULT;
    let memory_kib = match kdf_memory {
        None => default.memory_kib,
        Some(raw) => {
            let bytes = parse_byte_size(raw)?;
            if bytes % 1024 != 0 {
                return Err(config_err(format!(
                    "`--kdf-memory {raw}` must be a whole number of KiB"
                )));
            }
            u32::try_from(bytes / 1024).map_err(|_| {
                config_err(format!(
                    "`--kdf-memory {raw}` is above the {} GiB limit",
                    Argon2idParams::MAX_MEMORY_KIB / (1024 * 1024)
                ))
            })?
        }
    };
    let params = Argon2idParams {
        memory_kib,
        iterations: kdf_iterations.unwrap_or(default.iterations),
        parallelism: default.parallelism,
    };
    params.validate()?;
    let cost = u64::from(params.memory_kib) * u64::from(params.iterations);
    let default_cost = u64::from(default.memory_kib) * u64::from(default.iterations);
    if params.memory_kib < Argon2idParams::LEGACY_V0_1.memory_kib || cost < default_cost {
        return Err(config_err(format!(
            "Argon2id parameters weaker than the default are refused: memory must be at least \
             19 MiB and memory x iterations at least {} MiB x {} (got {} KiB x {})",
            default.memory_kib / 1024,
            default.iterations,
            params.memory_kib,
            params.iterations
        )));
    }
    Ok(params)
}

/// How a saved crypt remote derives its key from a passphrase.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum KdfKind {
    /// `key_hex` vault: no passphrase derivation.
    NotPassphrase,
    /// New passphrase vault: a random salt and parameters were just generated.
    Generated,
    /// Existing passphrase vault whose recorded `kdf` was kept.
    Recorded,
    /// rship 0.1 derivation (existing legacy vault, or `--salt` / `--legacy-kdf`).
    Legacy,
}

#[async_trait]
impl ProviderAdapter for CryptAdapter {
    fn kind(&self) -> &'static str {
        "crypt"
    }

    async fn abort_gc_operation(
        &self,
        ctx: &BuildContext<'_>,
        op: &OperationRecord,
    ) -> rship_core::Result<()> {
        abort_gc_for_remotes(ctx, op, |rcfg| {
            matches!(rcfg, RemoteConfig::Crypt(_)).then(RelPath::root)
        })
        .await
    }

    fn export_bundle(
        &self,
        remote: &str,
        cfg: &RemoteConfig,
        _paths: &AppPaths,
        as_json: bool,
    ) -> Result<String> {
        let RemoteConfig::Crypt(ccfg) = cfg else {
            bail!("internal mismatch: expected Crypt remote config");
        };
        let mut resolved = (**ccfg).clone();
        resolved.password = resolve_opt_secret(resolved.password.as_deref())?;
        resolved.key_hex = resolve_opt_secret(resolved.key_hex.as_deref())?;
        PortableBundle::export_config(remote, "crypt", &resolved, as_json)
    }

    fn import_bundle(
        &self,
        _remote_name: &str,
        bundle: &PortableBundle,
        _paths: &AppPaths,
    ) -> Result<RemoteConfig> {
        let ccfg: CryptRemoteConfig = bundle.deserialize_config("crypt")?;
        Ok(RemoteConfig::Crypt(Box::new(ccfg)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{test_paths, test_transport_overrides};
    use rship::config::AppConfig;
    use tempfile::TempDir;

    #[test]
    fn handle_auth_accepts_std_alias_for_filename_encryption() {
        let tmp = TempDir::new().unwrap();
        let paths = test_paths(tmp.path());
        let mut cfg = AppConfig::default();
        let t_opts = test_transport_overrides();
        let mut ctx = AuthContext::new(&paths, &mut cfg, &t_opts, false);

        handle_auth(
            CryptAuthArgs {
                remote: Some("vault".to_string()),
                target: Some(tmp.path().to_string_lossy().into_owned()),
                password: Some("strong-pw".to_string()),
                filename_encryption: Some("std".to_string()),
                ..Default::default()
            },
            &mut ctx,
        )
        .unwrap();

        let RemoteConfig::Crypt(saved) = cfg.remotes.get("vault").unwrap() else {
            panic!("expected Crypt");
        };
        assert_eq!(saved.filename_encryption.as_deref(), Some("standard"));
    }

    fn run(cfg: &mut AppConfig, tmp: &TempDir, args: CryptAuthArgs) -> Result<CryptRemoteConfig> {
        let paths = test_paths(tmp.path());
        let t_opts = test_transport_overrides();
        let mut ctx = AuthContext::new(&paths, cfg, &t_opts, false);
        let remote = args.remote.clone().unwrap();
        handle_auth(args, &mut ctx)?;
        match cfg.remotes.get(&remote) {
            Some(RemoteConfig::Crypt(c)) => Ok((**c).clone()),
            other => panic!("expected Crypt, got {other:?}"),
        }
    }

    fn pw_args(remote: &str, tmp: &TempDir) -> CryptAuthArgs {
        CryptAuthArgs {
            remote: Some(remote.to_string()),
            target: Some(tmp.path().to_string_lossy().into_owned()),
            password: Some("strong-pw".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn new_passphrase_vault_records_random_salt_and_explicit_params() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = AppConfig::default();
        let a = run(&mut cfg, &tmp, pw_args("vault_a", &tmp)).unwrap();
        let b = run(&mut cfg, &tmp, pw_args("vault_b", &tmp)).unwrap();
        let (ka, kb) = (a.kdf.clone().unwrap(), b.kdf.clone().unwrap());
        assert_eq!(a.salt, None);
        assert_eq!(ka.algorithm, "argon2id");
        assert_eq!(ka.salt.len(), 32, "16-byte salt as hex");
        assert_ne!(ka.salt, kb.salt, "every vault gets its own salt");
        let rec = rship_crypto::Argon2idParams::DEFAULT;
        assert_eq!(
            (ka.memory_kib, ka.iterations, ka.parallelism),
            (rec.memory_kib, rec.iterations, rec.parallelism)
        );
        // The record is persisted to config.toml.
        let saved = std::fs::read_to_string(test_paths(tmp.path()).config_file).unwrap();
        assert!(saved.contains(&ka.salt), "{saved}");
    }

    #[test]
    fn rerunning_auth_never_changes_an_existing_vaults_derivation() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = AppConfig::default();
        let first = run(&mut cfg, &tmp, pw_args("vault", &tmp)).unwrap();
        let again = run(
            &mut cfg,
            &tmp,
            CryptAuthArgs {
                remote: Some("vault".into()),
                filename_encryption: Some("off".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(again.kdf, first.kdf);
        let new_pw = run(
            &mut cfg,
            &tmp,
            CryptAuthArgs {
                password: Some("other-pw".into()),
                ..pw_args("vault", &tmp)
            },
        )
        .unwrap();
        assert_eq!(new_pw.kdf, first.kdf);

        // A legacy 0.1 vault (passphrase, no kdf) stays legacy, keeping its salt.
        cfg.remotes.insert(
            "old".into(),
            CryptRemoteConfig::new(tmp.path().to_string_lossy().into_owned())
                .with_password("pw")
                .with_salt("legacy-salt-0001")
                .into(),
        );
        let old = run(&mut cfg, &tmp, pw_args("old", &tmp)).unwrap();
        assert_eq!(old.kdf, None);
        assert_eq!(old.salt.as_deref(), Some("legacy-salt-0001"));

        // So does an env-only legacy vault (no stored passphrase).
        cfg.remotes.insert(
            "envonly".into(),
            CryptRemoteConfig::new(tmp.path().to_string_lossy().into_owned()).into(),
        );
        let env_only = run(&mut cfg, &tmp, pw_args("envonly", &tmp)).unwrap();
        assert_eq!((env_only.kdf, env_only.salt), (None, None));
    }

    #[test]
    fn switching_between_key_hex_and_passphrase_resets_the_kdf_record() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = AppConfig::default();
        let first = run(&mut cfg, &tmp, pw_args("vault", &tmp)).unwrap();
        let hex = run(
            &mut cfg,
            &tmp,
            CryptAuthArgs {
                remote: Some("vault".into()),
                key_hex: Some("5a".repeat(32)),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!((hex.kdf.clone(), hex.salt.clone(), hex.password.clone()), (None, None, None));
        let back = run(&mut cfg, &tmp, pw_args("vault", &tmp)).unwrap();
        assert!(back.kdf.is_some());
        assert_ne!(back.kdf, first.kdf, "a new passphrase vault gets a new salt");
    }

    #[test]
    fn kdf_flags_choose_stronger_params_for_new_vaults_only() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = AppConfig::default();
        let strong = run(
            &mut cfg,
            &tmp,
            CryptAuthArgs {
                kdf_memory: Some("64M".into()),
                kdf_iterations: Some(4),
                ..pw_args("strong", &tmp)
            },
        )
        .unwrap();
        let k = strong.kdf.unwrap();
        assert_eq!((k.memory_kib, k.iterations, k.parallelism), (64 * 1024, 4, 1));

        // Only one of the two: the other keeps its default.
        let more_passes = run(
            &mut cfg,
            &tmp,
            CryptAuthArgs {
                kdf_iterations: Some(8),
                ..pw_args("passes", &tmp)
            },
        )
        .unwrap()
        .kdf
        .unwrap();
        assert_eq!((more_passes.memory_kib, more_passes.iterations), (32 * 1024, 8));
        // RFC 9106's first option (2 GiB, one pass) is stronger than the default.
        let wide = new_vault_kdf_params(Some("2G"), Some(1)).unwrap();
        assert_eq!((wide.memory_kib, wide.iterations), (2 * 1024 * 1024, 1));

        for (memory, iterations, needle) in [
            (Some("16M"), None, "weaker than the default"),
            (Some("32M"), Some(2), "weaker than the default"),
            (Some("8M"), Some(64), "weaker than the default"),
            (Some("33000K1"), None, "size unit"),
            (Some("1000"), None, "whole number of KiB"),
            (Some("5G"), None, "memory_kib"),
            (None, Some(0), "iterations"),
        ] {
            let err = run(
                &mut cfg,
                &tmp,
                CryptAuthArgs {
                    kdf_memory: memory.map(str::to_string),
                    kdf_iterations: iterations,
                    ..pw_args("weak", &tmp)
                },
            )
            .unwrap_err();
            assert!(err.to_string().contains(needle), "{memory:?} {iterations:?}: {err}");
        }

        // An existing vault's derivation never changes.
        let err = run(
            &mut cfg,
            &tmp,
            CryptAuthArgs {
                kdf_memory: Some("128M".into()),
                ..pw_args("strong", &tmp)
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("cannot change"), "{err}");

        // Legacy and key-hex modes refuse the flags at parse time.
        use clap::Parser;
        for extra in [&["--legacy-kdf"][..], &["--salt", "legacy-salt-0001"], &["--key-hex", "aa"]] {
            let mut argv = vec!["rship", "auth", "crypt", "v", "--kdf-memory", "64M"];
            argv.extend_from_slice(extra);
            assert!(crate::cli::Cli::try_parse_from(argv).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn legacy_flags_reattach_0_1_vaults_and_reject_misuse() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = AppConfig::default();
        let legacy = run(
            &mut cfg,
            &tmp,
            CryptAuthArgs {
                legacy_kdf: true,
                ..pw_args("legacy", &tmp)
            },
        )
        .unwrap();
        assert_eq!((legacy.kdf, legacy.salt), (None, None));
        let salted = run(
            &mut cfg,
            &tmp,
            CryptAuthArgs {
                salt: Some("legacy-salt-0001".into()),
                ..pw_args("salted", &tmp)
            },
        )
        .unwrap();
        assert_eq!(salted.kdf, None);
        assert_eq!(salted.salt.as_deref(), Some("legacy-salt-0001"));

        let short = run(
            &mut cfg,
            &tmp,
            CryptAuthArgs {
                salt: Some("short".into()),
                ..pw_args("short", &tmp)
            },
        )
        .unwrap_err();
        assert!(short.to_string().contains("at least 8 bytes"), "{short}");

        let _ = run(&mut cfg, &tmp, pw_args("modern", &tmp)).unwrap();
        let on_modern = run(
            &mut cfg,
            &tmp,
            CryptAuthArgs {
                legacy_kdf: true,
                ..pw_args("modern", &tmp)
            },
        )
        .unwrap_err();
        assert!(on_modern.to_string().contains("already records a random salt"));

        let with_hex = run(
            &mut cfg,
            &tmp,
            CryptAuthArgs {
                remote: Some("hexsalt".into()),
                target: Some(tmp.path().to_string_lossy().into_owned()),
                key_hex: Some("5a".repeat(32)),
                salt: Some("legacy-salt-0001".into()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(with_hex.to_string().contains("only to passphrase vaults"));
    }
}
