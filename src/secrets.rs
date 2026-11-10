//! Secret detection: name patterns (case-insensitive) and content sniffing.

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

/// Default secret name patterns. Patterns without `/` match the file name;
/// patterns with `/` match the end of the path relative to the target.
pub const DEFAULT_PATTERNS: &[&str] = &[
    // SSH
    "id_rsa",
    "id_rsa_*",
    "id_dsa",
    "id_ecdsa",
    "id_ecdsa_*",
    "id_ed25519",
    "id_ed25519_*",
    "*.ppk",
    // TLS / keystores
    "*.key",
    "*.pem",
    "*.p12",
    "*.pfx",
    "*.pkcs12",
    "*.keystore",
    "*.jks",
    // GPG
    "*.gpg",
    "*.pgp",
    "secring.*",
    "private-keys-v1.d/*",
    // environment / secrets files
    ".env",
    ".env.*",
    "*.env",
    ".secret",
    ".secrets",
    "*.secret",
    "*.secrets",
    "secrets.yml",
    "secrets.yaml",
    // password databases
    "*.kdbx",
    "*.kdb",
    "*.psafe3",
    "*.1pif",
    "*.agilekeychain",
    "*.opvault",
    // cloud credentials
    "credentials",
    "credentials.json",
    "credentials.yaml",
    "credentials.yml",
    "service-account*.json",
    "application_default_credentials.json",
    ".boto",
    ".s3cfg",
    "aws-credentials",
    "gcloud-credentials.json",
    ".kube/config",
    "*.kubeconfig",
    ".vault-token",
    // tokens / auth files
    ".htpasswd",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".pgpass",
    ".my.cnf",
    ".docker/config.json",
    "*.dockercfg",
    // application configs with secrets
    "wp-config.php",
    "database.yml",
    "config/master.key",
    "config/credentials.yml.enc",
    "terraform.tfstate",
    "terraform.tfstate.backup",
    "*.tfvars",
    // wallets
    "wallet.dat",
    "*.wallet",
    "*.keyfile",
    // browser credential stores
    "cookies.sqlite",
    "key4.db",
    "logins.json",
    "Login Data",
    // catch-alls
    "*private*key*",
    "*_secret*",
];

/// Byte markers that identify secret content. Checked in the first 4 KiB.
const MARKERS: &[(&str, &[u8])] = &[
    ("PEM private key", b"PRIVATE KEY-----"),
    ("PGP private key", b"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
    ("PuTTY private key", b"PuTTY-User-Key-File-"),
    ("AWS secret key", b"aws_secret_access_key"),
    ("GitHub token", b"ghp_"),
    ("GitHub token", b"github_pat_"),
    ("GitLab token", b"glpat-"),
    ("Slack token", b"xoxb-"),
    ("Slack token", b"xoxp-"),
];

/// Only files up to this size are sniffed.
pub const SNIFF_MAX_SIZE: u64 = 64 * 1024;
/// Bytes read from the start of a file.
pub const SNIFF_LEN: usize = 4096;

/// Extensions that never contain the text markers (binary / compressed).
const NO_SNIFF_EXT: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "tif", "tiff", "svgz", "pdf", "zip", "gz",
    "tgz", "bz2", "xz", "zst", "7z", "rar", "jar", "war", "class", "o", "obj", "a", "so", "dll",
    "exe", "lib", "pyc", "wasm", "mp3", "mp4", "mov", "avi", "mkv", "ogg", "flac", "wav", "woff",
    "woff2", "ttf", "otf", "eot", "idx", "pack", "rlib", "rmeta",
];

pub struct SecretMatcher {
    names: GlobSet,
    name_src: Vec<String>,
    paths: GlobSet,
    path_src: Vec<String>,
}

impl SecretMatcher {
    /// `extra` are added to the defaults; `use_defaults = false` drops them.
    pub fn new(extra: &[String], use_defaults: bool) -> Result<Self, globset::Error> {
        let mut names = GlobSetBuilder::new();
        let mut paths = GlobSetBuilder::new();
        let (mut name_src, mut path_src) = (Vec::new(), Vec::new());
        let defaults = if use_defaults { DEFAULT_PATTERNS } else { &[] };
        for p in defaults
            .iter()
            .map(|s| s.to_string())
            .chain(extra.iter().cloned())
        {
            if p.contains('/') {
                let g = GlobBuilder::new(&format!("**/{}", p.trim_start_matches('/')))
                    .case_insensitive(true)
                    .literal_separator(true)
                    .build()?;
                paths.add(g);
                path_src.push(p);
            } else {
                names.add(
                    GlobBuilder::new(&p)
                        .case_insensitive(true)
                        .literal_separator(true)
                        .build()?,
                );
                name_src.push(p);
            }
        }
        Ok(SecretMatcher {
            names: names.build()?,
            name_src,
            paths: paths.build()?,
            path_src,
        })
    }

    /// Returns the matching pattern. `rel` uses `/` separators.
    pub fn match_name(&self, rel: &str, name: &str) -> Option<&str> {
        if let Some(i) = self.names.matches(name).first() {
            return Some(&self.name_src[*i]);
        }
        self.paths
            .matches(rel)
            .first()
            .map(|i| self.path_src[*i].as_str())
    }
}

/// Should the content of this file be sniffed? Cheap heuristics to keep the
/// analysis fast on large trees (design §3.5).
pub fn should_sniff(rel: &str, name: &str, size: u64) -> bool {
    if size == 0 || size > SNIFF_MAX_SIZE {
        return false;
    }
    if rel.contains("/.git/objects/")
        || rel.starts_with(".git/objects/")
        || rel.contains("/node_modules/")
        || rel.starts_with("node_modules/")
    {
        return false;
    }
    match name.rsplit_once('.') {
        Some((_, ext)) => !NO_SNIFF_EXT.iter().any(|e| e.eq_ignore_ascii_case(ext)),
        None => true,
    }
}

/// Returns a description of the secret marker found, if any.
pub fn sniff(head: &[u8]) -> Option<&'static str> {
    MARKERS
        .iter()
        .find(|(_, m)| head.windows(m.len()).any(|w| w == *m))
        .map(|(d, _)| *d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m() -> SecretMatcher {
        SecretMatcher::new(&[], true).unwrap()
    }

    #[test]
    fn matches_names_case_insensitively() {
        let m = m();
        assert_eq!(m.match_name("p/.env", ".env"), Some(".env"));
        assert_eq!(m.match_name("p/ID_RSA", "ID_RSA"), Some("id_rsa"));
        assert_eq!(m.match_name("p/server.KEY", "server.KEY"), Some("*.key"));
        assert_eq!(
            m.match_name("p/wallet.dat", "wallet.dat"),
            Some("wallet.dat")
        );
        assert_eq!(m.match_name("p/main.rs", "main.rs"), None);
    }

    #[test]
    fn path_patterns_match_the_suffix_only() {
        let m = m();
        assert_eq!(
            m.match_name("home/u/.docker/config.json", "config.json"),
            Some(".docker/config.json")
        );
        assert_eq!(m.match_name("app/config.json", "config.json"), None);
        assert_eq!(
            m.match_name("x/config/master.key", "master.key"),
            Some("*.key")
        );
    }

    #[test]
    fn extra_patterns_and_disabled_defaults() {
        let m = SecretMatcher::new(&["*.db".into()], false).unwrap();
        assert_eq!(m.match_name("a/x.DB", "x.DB"), Some("*.db"));
        assert_eq!(m.match_name("a/.env", ".env"), None);
    }

    #[test]
    fn sniffs_private_keys_and_tokens() {
        assert_eq!(
            sniff(b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"),
            Some("PEM private key")
        );
        assert_eq!(sniff(b"token = ghp_abcdef"), Some("GitHub token"));
        assert_eq!(sniff(b"-----BEGIN CERTIFICATE-----"), None);
        assert_eq!(sniff(b"fn main() {}"), None);
    }

    #[test]
    fn sniff_heuristics_skip_large_binary_and_vendored() {
        assert!(should_sniff("p/notes", "notes", 100));
        assert!(!should_sniff("p/big", "big", SNIFF_MAX_SIZE + 1));
        assert!(!should_sniff("p/a.png", "a.png", 100));
        assert!(!should_sniff("p/.git/objects/ab/cd", "cd", 100));
        assert!(!should_sniff("p/node_modules/x/index.js", "index.js", 100));
        assert!(!should_sniff("p/empty", "empty", 0));
    }
}
