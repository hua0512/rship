//! `--<secret>-file` sources for the secret flags of `rship auth <provider>`.
//!
//! Every secret flag also accepts an `RSHIP_AUTH_<PROVIDER>_<FLAG>` environment variable
//! (declared with clap `env`, values hidden from `--help`) and a `--<flag>-file <PATH>`
//! option whose file, or stdin for `-`, holds the value. Files are read here, before the
//! provider handler runs, so handlers only ever see the resolved value.

use anyhow::{Context, Result, bail};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::cli::{
    AzureblobAuthArgs, CryptAuthArgs, DropboxAuthArgs, GcsAuthArgs, GdriveAuthArgs, LocalAuthArgs,
    OnedriveAuthArgs, S3AuthArgs, SftpAuthArgs, WebdavAuthArgs,
};
use crate::errors::config_err;

/// Largest secret file accepted (secrets are short; this guards against pointing the
/// option at the wrong file).
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// Secret flags of one `auth` subcommand paired with their `--<flag>-file` sources.
pub(super) trait SecretSources {
    /// `(flag name, value slot, file source)` for every secret flag.
    fn secret_sources(&mut self) -> Vec<(&'static str, &mut Option<String>, Option<PathBuf>)>;
}

/// Fill every secret flag that came with a `--<flag>-file` source from that file or stdin.
pub(super) fn resolve_secret_files(args: &mut impl SecretSources) -> Result<()> {
    resolve_secret_files_with(args, &mut std::io::stdin().lock())
}

pub(super) fn resolve_secret_files_with(
    args: &mut impl SecretSources,
    stdin: &mut impl Read,
) -> Result<()> {
    let mut stdin_used = false;
    for (flag, slot, file) in args.secret_sources() {
        let Some(path) = file else { continue };
        let raw = if path == Path::new("-") {
            if stdin_used {
                bail!(config_err(format!(
                    "only one secret can be read from stdin; `{flag}-file -` is the second"
                )));
            }
            stdin_used = true;
            read_bounded(&mut *stdin, flag, "stdin")?
        } else {
            let file = std::fs::File::open(&path)
                .with_context(|| format!("open `{flag}-file` `{}`", path.display()))?;
            read_bounded(file, flag, &path.display().to_string())?
        };
        *slot = Some(raw);
    }
    Ok(())
}

fn read_bounded(reader: impl Read, flag: &str, source: &str) -> Result<String> {
    let mut buf = Vec::new();
    reader
        .take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("read `{flag}-file` from {source}"))?;
    if buf.len() as u64 > MAX_SECRET_FILE_BYTES {
        bail!(config_err(format!(
            "`{flag}-file` {source} is larger than {MAX_SECRET_FILE_BYTES} bytes"
        )));
    }
    let mut text = String::from_utf8(buf)
        .map_err(|_| config_err(format!("`{flag}-file` {source} is not valid UTF-8")))?;
    // One trailing newline is file formatting, not part of the secret.
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    if text.is_empty() {
        bail!(config_err(format!("`{flag}-file` {source} is empty")));
    }
    Ok(text)
}

macro_rules! secret_sources {
    ($ty:ty $(, $flag:literal => $field:ident / $file:ident)* $(,)?) => {
        impl SecretSources for $ty {
            fn secret_sources(
                &mut self,
            ) -> Vec<(&'static str, &mut Option<String>, Option<PathBuf>)> {
                vec![$(($flag, &mut self.$field, self.$file.take())),*]
            }
        }
    };
}

secret_sources!(LocalAuthArgs);
secret_sources!(GdriveAuthArgs, "--client-secret" => client_secret / client_secret_file);
secret_sources!(
    OnedriveAuthArgs,
    "--client-secret" => client_secret / client_secret_file,
    "--access-token" => access_token / access_token_file,
);
secret_sources!(
    WebdavAuthArgs,
    "--password" => password / password_file,
    "--bearer-token" => bearer_token / bearer_token_file,
);
secret_sources!(
    SftpAuthArgs,
    "--password" => password / password_file,
    "--key-passphrase" => key_passphrase / key_passphrase_file,
);
secret_sources!(
    S3AuthArgs,
    "--secret-access-key" => secret_access_key / secret_access_key_file,
    "--session-token" => session_token / session_token_file,
);
secret_sources!(
    DropboxAuthArgs,
    "--client-secret" => client_secret / client_secret_file,
    "--access-token" => access_token / access_token_file,
);
secret_sources!(
    GcsAuthArgs,
    "--client-secret" => client_secret / client_secret_file,
    "--access-token" => access_token / access_token_file,
);
secret_sources!(
    AzureblobAuthArgs,
    "--key" => key / key_file,
    "--sas-url" => sas_url / sas_url_file,
);
secret_sources!(
    CryptAuthArgs,
    "--password" => password / password_file,
    "--key-hex" => key_hex / key_hex_file,
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{AuthAction, Cli, Command};
    use clap::Parser;

    fn crypt_args(argv: &[&str]) -> CryptAuthArgs {
        let mut full = vec!["rship", "auth", "crypt", "vault"];
        full.extend_from_slice(argv);
        let cli = Cli::try_parse_from(full).unwrap();
        match cli.command {
            Command::Auth {
                action: Some(AuthAction::Crypt(a)),
            } => a,
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn secret_file_and_stdin_sources_fill_the_flag_value() {
        let tmp = tempfile::TempDir::new().unwrap();
        let pw = tmp.path().join("pw");
        std::fs::write(&pw, "from-file\r\n").unwrap();

        let mut args = crypt_args(&["--password-file", pw.to_str().unwrap()]);
        resolve_secret_files_with(&mut args, &mut std::io::empty()).unwrap();
        assert_eq!(args.password.as_deref(), Some("from-file"));
        assert_eq!(args.password_file, None);

        let mut args = crypt_args(&["--key-hex-file", "-"]);
        resolve_secret_files_with(&mut args, &mut "ab".repeat(32).as_bytes()).unwrap();
        assert_eq!(args.key_hex, Some("ab".repeat(32)));
    }

    #[test]
    fn secret_file_sources_reject_ambiguous_or_bad_input() {
        let tmp = tempfile::TempDir::new().unwrap();
        let empty = tmp.path().join("empty");
        std::fs::write(&empty, "\n").unwrap();
        let mut args = crypt_args(&["--password-file", empty.to_str().unwrap()]);
        let err = resolve_secret_files_with(&mut args, &mut std::io::empty()).unwrap_err();
        assert!(err.to_string().contains("is empty"), "{err}");

        let mut args = crypt_args(&["--password-file", "-", "--key-hex-file", "-"]);
        let err = resolve_secret_files_with(&mut args, &mut "pw".as_bytes()).unwrap_err();
        assert!(err.to_string().contains("only one secret"), "{err}");

        let big = tmp.path().join("big");
        std::fs::write(&big, vec![b'x'; 70_000]).unwrap();
        let mut args = crypt_args(&["--password-file", big.to_str().unwrap()]);
        assert!(resolve_secret_files_with(&mut args, &mut std::io::empty()).is_err());

        let both = Cli::try_parse_from([
            "rship",
            "auth",
            "crypt",
            "vault",
            "--password",
            "x",
            "--password-file",
            "-",
        ]);
        assert!(both.is_err(), "a secret flag and its file source conflict");
    }

    #[test]
    fn every_secret_flag_has_a_hidden_env_source_and_a_file_source() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let auth = cmd.find_subcommand("auth").unwrap();
        let expected = [
            ("gdrive", &["client-secret"][..]),
            ("onedrive", &["client-secret", "access-token"]),
            ("webdav", &["password", "bearer-token"]),
            ("sftp", &["password", "key-passphrase"]),
            ("s3", &["secret-access-key", "session-token"]),
            ("dropbox", &["client-secret", "access-token"]),
            ("gcs", &["client-secret", "access-token"]),
            ("azureblob", &["key", "sas-url"]),
            ("crypt", &["password", "key-hex"]),
        ];
        for (sub, flags) in expected {
            let sc = auth.find_subcommand(sub).unwrap();
            for flag in flags {
                let arg = sc
                    .get_arguments()
                    .find(|a| a.get_long() == Some(flag))
                    .unwrap_or_else(|| panic!("{sub} --{flag}"));
                let env = arg
                    .get_env()
                    .unwrap_or_else(|| panic!("{sub} --{flag} env"));
                let want = format!(
                    "RSHIP_AUTH_{}_{}",
                    sub.to_ascii_uppercase(),
                    flag.replace('-', "_").to_ascii_uppercase()
                );
                assert_eq!(env.to_str(), Some(want.as_str()));
                assert!(arg.is_hide_env_values_set(), "{sub} --{flag}");
                assert!(
                    sc.get_arguments()
                        .any(|a| a.get_long() == Some(&format!("{flag}-file"))),
                    "{sub} --{flag}-file"
                );
            }
        }
    }
}
