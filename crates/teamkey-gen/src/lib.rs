use std::ffi::OsString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use chrono::{SecondsFormat, Utc};
use clap::{Args, Parser, Subcommand};
use shared_types::{
    decode_signing_key, decode_verifying_key, encode_signing_key, encode_verifying_key,
    generate_keypair, merge_claude_domains, open_teamkey_from_json_with_policy,
    redact_probe_url_host, seal_teamkey_to_json_with_policy, DnsProfile, RelayConfig,
    TeamConstraints, TeamKey, TeamKeyError, TeamKeySummary, ValidationPolicy,
    DEFAULT_CLAUDE_DOMAINS, TEAMKEY_SCHEMA_VERSION,
};
use tempfile::Builder;
use thiserror::Error;
use zeroize::Zeroizing;

/// Offline administrator CLI for issuing and verifying Claude Guard `.teamkey` credentials
/// bound to the Singapore fixed exit.
#[derive(Debug, Parser)]
#[command(
    name = "teamkey-gen",
    version,
    about = "Offline Claude Guard .teamkey issuer & verifier"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Generate a new Ed25519 keypair (writes private key to disk, prints base64 public key).
    Keygen(KeygenArgs),
    /// Issue a signed and encrypted `.teamkey` credential file.
    Issue(Box<IssueArgs>),
    /// Verify a `.teamkey` signature and print redacted metadata (never prints UUID, Reality keys, or probe query tokens).
    Verify(VerifyArgs),
}

#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// Output path for the Ed25519 private key (base64, written with 0600 permissions on Unix).
    #[arg(long)]
    pub private_out: PathBuf,

    /// Optional output path for the Ed25519 public key (base64).
    #[arg(long)]
    pub public_out: Option<PathBuf>,

    /// Overwrite existing output files if they already exist (atomic restricted replace).
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

#[derive(Args)]
pub struct IssueArgs {
    /// Path to the admin Ed25519 private key file created by `keygen`.
    #[arg(long)]
    pub private_key: PathBuf,

    /// Optional JSON template file matching the TeamKey schema; CLI flags below override/merge template fields.
    #[arg(long)]
    pub template: Option<PathBuf>,

    /// Output path for the encrypted and signed `.teamkey` file.
    #[arg(long)]
    pub output: PathBuf,

    /// Overwrite output `.teamkey` if it already exists.
    #[arg(long, default_value_t = false)]
    pub force: bool,

    /// Allow RFC 5737 documentation IPv4 addresses (for offline tests/fixtures only; off by default).
    #[arg(long, default_value_t = false)]
    pub allow_doc_ips: bool,

    #[arg(long)]
    pub member_name: Option<String>,

    #[arg(long)]
    pub issued_at: Option<String>,

    /// DNS profile: `cn` or `global`.
    #[arg(long)]
    pub dns_profile: Option<DnsProfile>,

    #[arg(long)]
    pub relay_server: Option<String>,

    #[arg(long)]
    pub relay_port: Option<u16>,

    #[arg(long)]
    pub uuid: Option<String>,

    #[arg(long)]
    pub flow: Option<String>,

    #[arg(long)]
    pub sni: Option<String>,

    #[arg(long)]
    pub fingerprint: Option<String>,

    #[arg(long)]
    pub reality_public_key: Option<String>,

    #[arg(long)]
    pub short_id: Option<String>,

    #[arg(long)]
    pub expected_exit_ip: Option<String>,

    /// Repeatable HTTPS exit-IP probe URLs (ordered primary -> fallback).
    #[arg(long = "probe-url")]
    pub probe_urls: Vec<String>,

    /// Repeatable extra Claude domains merged with the mandatory default/template domains.
    #[arg(long = "claude-domain")]
    pub claude_domains: Vec<String>,
}

impl fmt::Debug for IssueArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let probe_hosts: Vec<String> = self
            .probe_urls
            .iter()
            .map(|u| redact_probe_url_host(u))
            .collect();
        f.debug_struct("IssueArgs")
            .field("private_key", &self.private_key)
            .field("template", &self.template)
            .field("output", &self.output)
            .field("force", &self.force)
            .field("allow_doc_ips", &self.allow_doc_ips)
            .field("member_name", &self.member_name)
            .field("issued_at", &self.issued_at)
            .field("dns_profile", &self.dns_profile)
            .field(
                "relay_server",
                &self.relay_server.as_ref().map(|_| "<redacted>"),
            )
            .field("relay_port", &self.relay_port)
            .field("uuid", &self.uuid.as_ref().map(|_| "<redacted>"))
            .field("flow", &self.flow)
            .field("sni", &self.sni)
            .field("fingerprint", &self.fingerprint)
            .field(
                "reality_public_key",
                &self.reality_public_key.as_ref().map(|_| "<redacted>"),
            )
            .field("short_id", &self.short_id.as_ref().map(|_| "<redacted>"))
            .field("expected_exit_ip", &self.expected_exit_ip)
            .field("probe_hosts", &probe_hosts)
            .field("claude_domains", &self.claude_domains)
            .finish()
    }
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Base64-encoded Ed25519 public key.
    #[arg(long, conflicts_with = "public_key_file")]
    pub public_key: Option<String>,

    /// Path to a file containing the base64-encoded Ed25519 public key.
    #[arg(long, conflicts_with = "public_key")]
    pub public_key_file: Option<PathBuf>,

    /// Path to the `.teamkey` file to verify.
    #[arg(long)]
    pub input: PathBuf,

    /// Allow RFC 5737 documentation IPv4 addresses (for offline tests/fixtures only; off by default).
    #[arg(long, default_value_t = false)]
    pub allow_doc_ips: bool,
}

#[derive(Debug, Error)]
pub enum CliError {
    #[error("file already exists (pass --force to overwrite): {0}")]
    FileExists(PathBuf),

    #[error("private key output `{private_out}` and public key output `{public_out}` refer to the same file")]
    ConflictingOutputPaths {
        private_out: PathBuf,
        public_out: PathBuf,
    },

    #[error("output path `{output}` conflicts with input {role} `{input}`")]
    ConflictingInputOutputPath {
        role: &'static str,
        input: PathBuf,
        output: PathBuf,
    },

    #[error("security boundary violation on `{path}`: {reason}")]
    SecurityBoundary { path: PathBuf, reason: String },

    #[error("missing required argument: {0}")]
    MissingArg(&'static str),

    #[error("I/O error on `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),

    #[error(transparent)]
    TeamKey(#[from] TeamKeyError),
}

/// Output produced by `run_keygen`.
#[derive(Debug, Clone)]
pub struct KeygenOutput {
    pub public_key_b64: String,
    pub private_key_path: PathBuf,
    pub public_key_path: Option<PathBuf>,
}

pub fn run_keygen(args: &KeygenArgs) -> Result<KeygenOutput, CliError> {
    if let Some(ref pub_out) = args.public_out {
        if paths_refer_to_same_file(&args.private_out, pub_out)? {
            return Err(CliError::ConflictingOutputPaths {
                private_out: args.private_out.clone(),
                public_out: pub_out.clone(),
            });
        }
    }

    // Preflight both target paths before writing anything to minimize partial failure windows.
    preflight_output_target(&args.private_out, args.force)?;
    if let Some(ref pub_out) = args.public_out {
        preflight_output_target(pub_out, args.force)?;
    }

    let priv_existed_before = fs::symlink_metadata(&args.private_out).is_ok();

    let (signing_key, verifying_key) = generate_keypair()?;
    let priv_b64 = encode_signing_key(&signing_key);
    let pub_b64 = encode_verifying_key(&verifying_key);

    let priv_content = Zeroizing::new(format!("{}\n", priv_b64.as_str()));
    write_file_atomic(&args.private_out, priv_content.as_bytes(), args.force, true)?;

    if let Some(ref pub_out) = args.public_out {
        if let Err(err) = write_file_atomic(
            pub_out,
            format!("{pub_b64}\n").as_bytes(),
            args.force,
            false,
        ) {
            // Roll back newly created private key if step 2 (writing public key) fails.
            if !priv_existed_before {
                let _ = fs::remove_file(&args.private_out);
            }
            return Err(err);
        }
    }

    Ok(KeygenOutput {
        public_key_b64: pub_b64,
        private_key_path: args.private_out.clone(),
        public_key_path: args.public_out.clone(),
    })
}

pub fn run_issue(args: &IssueArgs) -> Result<TeamKeySummary, CliError> {
    if paths_refer_to_same_file(&args.output, &args.private_key)? {
        return Err(CliError::ConflictingInputOutputPath {
            role: "private key",
            input: args.private_key.clone(),
            output: args.output.clone(),
        });
    }
    if let Some(ref template_path) = args.template {
        if paths_refer_to_same_file(&args.output, template_path)? {
            return Err(CliError::ConflictingInputOutputPath {
                role: "template",
                input: template_path.clone(),
                output: args.output.clone(),
            });
        }
    }

    let policy = if args.allow_doc_ips {
        ValidationPolicy::allow_documentation()
    } else {
        ValidationPolicy::strict()
    };

    let priv_raw =
        Zeroizing::new(
            fs::read_to_string(&args.private_key).map_err(|source| CliError::Io {
                path: args.private_key.clone(),
                source,
            })?,
        );
    let signing_key = decode_signing_key(&priv_raw)?;

    let teamkey = build_teamkey_from_args(args, policy)?;
    let sealed_json = seal_teamkey_to_json_with_policy(&teamkey, &signing_key, policy)?;
    write_file_atomic(
        &args.output,
        format!("{sealed_json}\n").as_bytes(),
        args.force,
        true,
    )?;

    Ok(teamkey.redacted_summary())
}

pub fn run_verify(args: &VerifyArgs) -> Result<TeamKeySummary, CliError> {
    let policy = if args.allow_doc_ips {
        ValidationPolicy::allow_documentation()
    } else {
        ValidationPolicy::strict()
    };

    let pub_b64 = match (&args.public_key, &args.public_key_file) {
        (Some(inline), None) => inline.clone(),
        (None, Some(path)) => fs::read_to_string(path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })?,
        _ => return Err(CliError::MissingArg("--public-key or --public-key-file")),
    };

    let verifying_key = decode_verifying_key(&pub_b64)?;
    let raw_teamkey = fs::read_to_string(&args.input).map_err(|source| CliError::Io {
        path: args.input.clone(),
        source,
    })?;

    let verified = open_teamkey_from_json_with_policy(&raw_teamkey, &verifying_key, policy)?;
    Ok(verified.redacted_summary())
}

fn build_teamkey_from_args(
    args: &IssueArgs,
    policy: ValidationPolicy,
) -> Result<TeamKey, CliError> {
    let default_domains: Vec<String> = DEFAULT_CLAUDE_DOMAINS
        .iter()
        .map(|d| (*d).to_string())
        .collect();

    let mut teamkey = if let Some(ref template_path) = args.template {
        let raw =
            Zeroizing::new(
                fs::read_to_string(template_path).map_err(|source| CliError::Io {
                    path: template_path.clone(),
                    source,
                })?,
            );
        serde_json::from_str::<TeamKey>(&raw)?
    } else {
        let claude_domains = if args.claude_domains.is_empty() {
            default_domains
        } else {
            // Merge custom domains onto the default/core protected domain set instead of replacing it.
            merge_claude_domains(&default_domains, &args.claude_domains)
        };

        TeamKey {
            schema_version: TEAMKEY_SCHEMA_VERSION,
            member_name: args
                .member_name
                .clone()
                .ok_or(CliError::MissingArg("--member-name"))?,
            issued_at: args
                .issued_at
                .clone()
                .unwrap_or_else(|| Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)),
            dns_profile: args
                .dns_profile
                .ok_or(CliError::MissingArg("--dns-profile"))?,
            relay: RelayConfig {
                server: args
                    .relay_server
                    .clone()
                    .ok_or(CliError::MissingArg("--relay-server"))?,
                port: args.relay_port.unwrap_or(443),
                uuid: args.uuid.clone().ok_or(CliError::MissingArg("--uuid"))?,
                flow: args
                    .flow
                    .clone()
                    .unwrap_or_else(|| "xtls-rprx-vision".to_string()),
                sni: args
                    .sni
                    .clone()
                    .unwrap_or_else(|| "www.icloud.com".to_string()),
                fingerprint: args
                    .fingerprint
                    .clone()
                    .unwrap_or_else(|| "chrome".to_string()),
                public_key: args
                    .reality_public_key
                    .clone()
                    .ok_or(CliError::MissingArg("--reality-public-key"))?,
                short_id: args
                    .short_id
                    .clone()
                    .ok_or(CliError::MissingArg("--short-id"))?,
            },
            constraints: TeamConstraints {
                expected_exit_ip: args
                    .expected_exit_ip
                    .clone()
                    .ok_or(CliError::MissingArg("--expected-exit-ip"))?,
                probe_urls: args.probe_urls.clone(),
                claude_domains,
            },
        }
    };

    // Apply CLI overrides when using a template (extra `--claude-domain` entries are merged, not replacing).
    if args.template.is_some() {
        if let Some(ref v) = args.member_name {
            teamkey.member_name = v.clone();
        }
        if let Some(ref v) = args.issued_at {
            teamkey.issued_at = v.clone();
        }
        if let Some(v) = args.dns_profile {
            teamkey.dns_profile = v;
        }
        if let Some(ref v) = args.relay_server {
            teamkey.relay.server = v.clone();
        }
        if let Some(v) = args.relay_port {
            teamkey.relay.port = v;
        }
        if let Some(ref v) = args.uuid {
            teamkey.relay.uuid = v.clone();
        }
        if let Some(ref v) = args.flow {
            teamkey.relay.flow = v.clone();
        }
        if let Some(ref v) = args.sni {
            teamkey.relay.sni = v.clone();
        }
        if let Some(ref v) = args.fingerprint {
            teamkey.relay.fingerprint = v.clone();
        }
        if let Some(ref v) = args.reality_public_key {
            teamkey.relay.public_key = v.clone();
        }
        if let Some(ref v) = args.short_id {
            teamkey.relay.short_id = v.clone();
        }
        if let Some(ref v) = args.expected_exit_ip {
            teamkey.constraints.expected_exit_ip = v.clone();
        }
        if !args.probe_urls.is_empty() {
            teamkey.constraints.probe_urls = args.probe_urls.clone();
        }
        if !args.claude_domains.is_empty() {
            teamkey.constraints.claude_domains =
                merge_claude_domains(&teamkey.constraints.claude_domains, &args.claude_domains);
        }
    }

    teamkey.validate_with_policy(policy)?;
    Ok(teamkey)
}

fn resolve_parent_dir(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn find_deepest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    loop {
        if fs::symlink_metadata(cur).is_ok() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
        if cur.as_os_str().is_empty() {
            return None;
        }
    }
}

fn reject_symlink_or_reparse_point(path: &Path, label: &str) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::SecurityBoundary {
                    path: path.to_path_buf(),
                    reason: format!("{label} must not be a symlink"),
                });
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(CliError::SecurityBoundary {
                        path: path.to_path_buf(),
                        reason: format!("{label} must not be a Windows reparse point/junction"),
                    });
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Verify target output directory is a real, non-symlink directory that is not group/world-writable
/// and is owned by the current user or root on Unix (checking the target directory itself to stay
/// compatible with macOS `/var/folders` TempDirs while blocking untrusted `0777`/`0775` or symlink dirs).
fn verify_directory_trust_boundary(dir: &Path, label: &str) -> Result<(), CliError> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(CliError::Io {
                path: dir.to_path_buf(),
                source,
            })
        }
    };

    if meta.file_type().is_symlink() {
        return Err(CliError::SecurityBoundary {
            path: dir.to_path_buf(),
            reason: format!("{label} must not be a symlink"),
        });
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CliError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!("{label} must not be a Windows reparse point/junction"),
            });
        }
    }

    if !meta.is_dir() {
        return Err(CliError::SecurityBoundary {
            path: dir.to_path_buf(),
            reason: format!("{label} must be a directory"),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o022) != 0 {
            return Err(CliError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!(
                    "{label} must not be group- or world-writable (got mode {mode:04o})"
                ),
            });
        }
        let owner = meta.uid();
        let euid = unix_geteuid();
        if owner != euid && owner != 0 {
            return Err(CliError::SecurityBoundary {
                path: dir.to_path_buf(),
                reason: format!(
                    "{label} must be owned by current user (uid {euid}) or root, got uid {owner}"
                ),
            });
        }
    }

    Ok(())
}

#[cfg(unix)]
fn unix_geteuid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: POSIX `geteuid()` is always safe to call and has no preconditions.
    unsafe { geteuid() }
}

fn preflight_output_target(path: &Path, force: bool) -> Result<(), CliError> {
    let parent = resolve_parent_dir(path);
    if let Some(deepest) = find_deepest_existing_ancestor(&parent) {
        verify_directory_trust_boundary(&deepest, "output parent directory")?;
    }
    reject_symlink_or_reparse_point(path, "output target")?;
    if !force && fs::symlink_metadata(path).is_ok() {
        return Err(CliError::FileExists(path.to_path_buf()));
    }
    Ok(())
}

fn ensure_secure_parent_dir(path: &Path, restricted: bool) -> Result<PathBuf, CliError> {
    let parent = resolve_parent_dir(path);
    if let Some(deepest) = find_deepest_existing_ancestor(&parent) {
        verify_directory_trust_boundary(&deepest, "output parent directory")?;
    }

    let parent_existed = fs::symlink_metadata(&parent).is_ok();
    if !parent_existed {
        fs::create_dir_all(&parent).map_err(|source| CliError::Io {
            path: parent.clone(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if restricted { 0o700 } else { 0o755 };
            fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).map_err(|source| {
                CliError::Io {
                    path: parent.clone(),
                    source,
                }
            })?;
        }
        #[cfg(windows)]
        if restricted {
            windows_acl::apply_protected_dacl_to_path(&parent, true)?;
        }
    }

    verify_directory_trust_boundary(&parent, "output parent directory")?;
    reject_symlink_or_reparse_point(path, "output target")?;
    Ok(parent)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve a path to a canonical identity key for aliasing checks (P1-3):
/// - Handles non-existent paths with multiple missing subdirectories by walking up to the
///   deepest existing ancestor, canonicalizing it (resolving symlinks), and re-attaching the tail.
/// - Follows broken symlinks via `read_link` (bounded to 16 hops) so symlink aliases are detected
///   even before the target file exists.
/// - Applies case-insensitive normalization on macOS and Windows volumes to catch case aliases
///   like `Admin.key` vs `admin.key`.
fn canonical_path_key(path: &Path) -> Result<PathBuf, CliError> {
    let mut current = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| CliError::Io {
                path: path.to_path_buf(),
                source,
            })?
            .join(path)
    };
    current = lexical_normalize(&current);

    for _ in 0..16 {
        let mut ancestor = current.as_path();
        let mut suffix: Vec<OsString> = Vec::new();
        while fs::symlink_metadata(ancestor).is_err() {
            match (ancestor.parent(), ancestor.file_name()) {
                (Some(parent), Some(name)) => {
                    suffix.push(name.to_os_string());
                    ancestor = parent;
                }
                _ => break,
            }
        }

        // If the deepest existing entry is a symlink whose target doesn't exist (broken symlink),
        // resolve it manually and re-normalize.
        if let Ok(meta) = fs::symlink_metadata(ancestor) {
            if meta.file_type().is_symlink() && !ancestor.exists() {
                if let Ok(link_target) = fs::read_link(ancestor) {
                    let mut rebuilt = if link_target.is_absolute() {
                        link_target
                    } else {
                        ancestor
                            .parent()
                            .unwrap_or_else(|| Path::new("/"))
                            .join(link_target)
                    };
                    for comp in suffix.into_iter().rev() {
                        rebuilt.push(comp);
                    }
                    current = lexical_normalize(&rebuilt);
                    continue;
                }
            }
        }

        let mut resolved = fs::canonicalize(ancestor).unwrap_or_else(|_| ancestor.to_path_buf());
        for comp in suffix.into_iter().rev() {
            resolved.push(comp);
        }
        return Ok(normalize_case_for_volume(&resolved));
    }

    Ok(normalize_case_for_volume(&current))
}

fn normalize_case_for_volume(path: &Path) -> PathBuf {
    #[cfg(any(target_os = "macos", windows))]
    {
        PathBuf::from(path.to_string_lossy().to_lowercase())
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        path.to_path_buf()
    }
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> Result<bool, CliError> {
    let key_a = canonical_path_key(a)?;
    let key_b = canonical_path_key(b)?;
    if key_a == key_b {
        return Ok(true);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(meta_a), Ok(meta_b)) = (fs::metadata(a), fs::metadata(b)) {
            if meta_a.dev() == meta_b.dev() && meta_a.ino() == meta_b.ino() {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

/// Atomically write a file with safe overwrite semantics and strict OS permission enforcement:
/// - Verifies parent directory trust boundary (no symlinks, no group/world write on Unix, no reparse points).
/// - Rejects symlink/reparse-point target paths.
/// - Without `force`: atomic exclusive creation (`create_new(true)`), `0o600` on Unix and protected DACL on Windows.
/// - With `force`: restricted temp file in same directory, tightens permissions on open descriptor/handle BEFORE writing,
///   `sync_all()`s, re-checks target symlink, and atomically replaces via `persist`.
fn write_file_atomic(
    path: &Path,
    content: &[u8],
    force: bool,
    restricted: bool,
) -> Result<(), CliError> {
    let parent = ensure_secure_parent_dir(path, restricted)?;

    if !force {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);

        #[cfg(unix)]
        if restricted {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        #[cfg(windows)]
        if restricted {
            use std::os::windows::fs::OpenOptionsExt;
            const GENERIC_WRITE: u32 = 0x4000_0000;
            const WRITE_DAC: u32 = 0x0004_0000;
            opts.access_mode(GENERIC_WRITE | WRITE_DAC);
        }

        let mut file = opts.open(path).map_err(|source| {
            if source.kind() == io::ErrorKind::AlreadyExists {
                CliError::FileExists(path.to_path_buf())
            } else {
                CliError::Io {
                    path: path.to_path_buf(),
                    source,
                }
            }
        })?;

        #[cfg(windows)]
        if restricted {
            if let Err(err) = windows_acl::apply_protected_dacl_to_file_handle(&file, path) {
                drop(file);
                let _ = fs::remove_file(path);
                return Err(err);
            }
        }

        let write_res = file.write_all(content).and_then(|_| file.sync_all());
        if let Err(source) = write_res {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }

        #[cfg(unix)]
        if restricted {
            verify_unix_file_mode_0600(path)?;
        }
        return Ok(());
    }

    let mut tmp = Builder::new()
        .prefix(".teamkey-tmp.")
        .tempfile_in(&parent)
        .map_err(|source| CliError::Io {
            path: parent.clone(),
            source,
        })?;

    #[cfg(unix)]
    if restricted {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| CliError::Io {
                path: tmp.path().to_path_buf(),
                source,
            })?;
    }

    #[cfg(windows)]
    if restricted {
        // `tempfile::Builder` opens handles without `WRITE_DAC`, so tighten the empty temp file's
        // protected DACL via `SetNamedSecurityInfoW` BEFORE writing any secret bytes.
        windows_acl::apply_protected_dacl_to_path(tmp.path(), false)?;
    }

    tmp.write_all(content).map_err(|source| CliError::Io {
        path: tmp.path().to_path_buf(),
        source,
    })?;
    tmp.as_file().sync_all().map_err(|source| CliError::Io {
        path: tmp.path().to_path_buf(),
        source,
    })?;

    reject_symlink_or_reparse_point(path, "output target")?;

    tmp.persist(path).map_err(|err| CliError::Io {
        path: path.to_path_buf(),
        source: err.error,
    })?;

    #[cfg(unix)]
    if restricted {
        verify_unix_file_mode_0600(path)?;
    }
    #[cfg(windows)]
    if restricted {
        windows_acl::apply_protected_dacl_to_path(path, false)?;
    }

    Ok(())
}

#[cfg(unix)]
fn verify_unix_file_mode_0600(path: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(CliError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: "persisted secret file must not be a symlink".into(),
        });
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(CliError::SecurityBoundary {
            path: path.to_path_buf(),
            reason: format!("expected mode 0600 on secret file, got {mode:04o}"),
        });
    }
    Ok(())
}

/// Explicit Windows protected DACL enforcement for `teamkey-gen` restricted outputs (`D:P`,
/// inheritance disabled, granting access only to `SYSTEM`, `Administrators`, and current user SID).
#[cfg(windows)]
mod windows_acl {
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;

    use crate::CliError;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const ERROR_SUCCESS: u32 = 0;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        fn SetNamedSecurityInfoW(
            p_object_name: *mut u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
    }

    struct LocalMemGuard(*mut c_void);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn current_user_sid_string(path: &Path) -> Result<String, CliError> {
        let mut token: *mut c_void = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return Err(CliError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to open Windows process token for ACL enforcement".into(),
            });
        }
        let _token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err(CliError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to query Windows TokenUser buffer size".into(),
            });
        }

        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(CliError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to read Windows TokenUser SID".into(),
            });
        }

        let token_user = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
        let mut wide_sid: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(token_user.user.sid, &mut wide_sid) };
        if ok == 0 || wide_sid.is_null() {
            return Err(CliError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to convert Windows user SID to string".into(),
            });
        }
        let _sid_guard = LocalMemGuard(wide_sid.cast::<c_void>());

        let mut len = 0usize;
        unsafe {
            while *wide_sid.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_sid, len);
            Ok(String::from_utf16_lossy(slice))
        }
    }

    fn build_protected_sddl(path: &Path, is_dir: bool) -> Result<String, CliError> {
        let user_sid = current_user_sid_string(path)?;
        let flags = if is_dir { "OICI" } else { "" };
        let mut sddl = format!("D:P(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)");
        if user_sid != "S-1-5-18" && user_sid != "S-1-5-32-544" {
            sddl.push_str(&format!("(A;{flags};FA;;;{user_sid})"));
        }
        Ok(sddl)
    }

    fn with_protected_dacl<F>(path: &Path, is_dir: bool, apply: F) -> Result<(), CliError>
    where
        F: FnOnce(*mut c_void) -> u32,
    {
        let sddl = build_protected_sddl(path, is_dir)?;
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

        let mut sd: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(CliError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to build Windows protected security descriptor".into(),
            });
        }
        let _sd_guard = LocalMemGuard(sd);

        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut dacl: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if ok == 0 || dacl_present == 0 || dacl.is_null() {
            return Err(CliError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: "failed to extract Windows DACL from security descriptor".into(),
            });
        }

        let rc = apply(dacl);
        if rc != ERROR_SUCCESS {
            return Err(CliError::SecurityBoundary {
                path: path.to_path_buf(),
                reason: format!("failed to apply Windows protected DACL (win32 error {rc})"),
            });
        }
        Ok(())
    }

    pub(super) fn apply_protected_dacl_to_file_handle(
        file: &File,
        path: &Path,
    ) -> Result<(), CliError> {
        let handle = file.as_raw_handle();
        with_protected_dacl(path, false, |dacl| unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        })
    }

    pub(super) fn apply_protected_dacl_to_path(path: &Path, is_dir: bool) -> Result<(), CliError> {
        let mut wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        with_protected_dacl(path, is_dir, |dacl| unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
    use base64::Engine;
    use shared_types::{TeamKeyEnvelope, REQUIRED_CORE_CLAUDE_DOMAINS};
    use tempfile::TempDir;
    use uuid::Uuid;

    fn synthetic_reality_pubkey() -> String {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(5);
        }
        URL_SAFE_NO_PAD.encode(bytes)
    }

    #[test]
    fn cli_keygen_issue_verify_roundtrip_and_redaction() {
        let dir = TempDir::new().unwrap();
        let priv_path = dir.path().join("admin.key");
        let pub_path = dir.path().join("admin.pub");
        let out_path = dir.path().join("member-01.teamkey");

        let kg = run_keygen(&KeygenArgs {
            private_out: priv_path.clone(),
            public_out: Some(pub_path.clone()),
            force: false,
        })
        .unwrap();
        assert!(priv_path.exists());
        assert!(pub_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let synthetic_uuid = Uuid::new_v4().to_string();
        let synthetic_pubkey = synthetic_reality_pubkey();
        let synthetic_short_id = "deadbeef";
        let synthetic_relay_ip = "203.0.113.10";

        let summary = run_issue(&IssueArgs {
            private_key: priv_path.clone(),
            template: None,
            output: out_path.clone(),
            force: false,
            allow_doc_ips: true,
            member_name: Some("member-jp-01".into()),
            issued_at: Some("2026-12-01T09:00:00Z".into()),
            dns_profile: Some(DnsProfile::Global),
            relay_server: Some(synthetic_relay_ip.into()),
            relay_port: Some(443),
            uuid: Some(synthetic_uuid.clone()),
            flow: None,
            sni: None,
            fingerprint: None,
            reality_public_key: Some(synthetic_pubkey.clone()),
            short_id: Some(synthetic_short_id.into()),
            expected_exit_ip: Some("198.51.100.95".into()),
            probe_urls: vec![
                "https://probe-1.example.test/ip?token=secret-token-1".into(),
                "https://probe-2.example.test/ip?token=secret-token-2".into(),
            ],
            claude_domains: vec!["extra.example.com".into()],
        })
        .unwrap();

        assert_eq!(summary.member_name, "member-jp-01");
        assert_eq!(summary.dns_profile, DnsProfile::Global);
        assert_eq!(
            summary.probe_hosts,
            vec![
                "probe-1.example.test".to_string(),
                "probe-2.example.test".to_string()
            ]
        );
        // Custom --claude-domain merges with mandatory core/default domains instead of replacing them.
        assert!(summary
            .claude_domains
            .contains(&"extra.example.com".to_string()));
        for required in REQUIRED_CORE_CLAUDE_DOMAINS {
            assert!(
                summary.claude_domains.contains(&(*required).to_string()),
                "merged domains must preserve core domain `{required}`"
            );
        }

        let verified = run_verify(&VerifyArgs {
            public_key: Some(kg.public_key_b64.clone()),
            public_key_file: None,
            input: out_path.clone(),
            allow_doc_ips: true,
        })
        .unwrap();
        assert_eq!(verified, summary);

        let verified_json = serde_json::to_string(&verified).unwrap();
        assert!(!verified_json.contains(&synthetic_uuid));
        assert!(!verified_json.contains(&synthetic_pubkey));
        assert!(!verified_json.contains(synthetic_short_id));
        assert!(!verified_json.contains(synthetic_relay_ip));
        assert!(!verified_json.contains("secret-token-1"));
        assert!(!verified_json.contains("secret-token-2"));
    }

    #[test]
    fn keygen_rejects_same_private_and_public_path_and_tightens_permissions_on_force() {
        let dir = TempDir::new().unwrap();
        let same_path = dir.path().join("same.key");

        let err = run_keygen(&KeygenArgs {
            private_out: same_path.clone(),
            public_out: Some(same_path.clone()),
            force: false,
        })
        .unwrap_err();
        assert!(matches!(err, CliError::ConflictingOutputPaths { .. }));

        // Also catch non-lexical equivalent paths like `./same.key` vs `sub/../same.key`.
        let sub_parent = dir.path().join("sub");
        fs::create_dir_all(&sub_parent).unwrap();
        let alias_path = sub_parent.join("..").join("same.key");
        let err2 = run_keygen(&KeygenArgs {
            private_out: same_path.clone(),
            public_out: Some(alias_path),
            force: false,
        })
        .unwrap_err();
        assert!(matches!(err2, CliError::ConflictingOutputPaths { .. }));

        // Pre-create wide-permission file (0644 on Unix).
        let priv_path = dir.path().join("existing-wide.key");
        fs::write(&priv_path, "old-content").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o644)).unwrap();
        }

        // Without --force: must fail with FileExists and preserve old content.
        let exists_err = run_keygen(&KeygenArgs {
            private_out: priv_path.clone(),
            public_out: None,
            force: false,
        })
        .unwrap_err();
        assert!(matches!(exists_err, CliError::FileExists(_)));
        assert_eq!(fs::read_to_string(&priv_path).unwrap(), "old-content");

        // With --force: atomically replaces with 0600 permissions and leaves no temp files.
        run_keygen(&KeygenArgs {
            private_out: priv_path.clone(),
            public_out: None,
            force: true,
        })
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let entries: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!entries.iter().any(|n| n.starts_with(".teamkey-tmp.")));
    }

    #[test]
    fn cli_issue_from_template_with_override_and_tamper_detection() {
        let dir = TempDir::new().unwrap();
        let priv_path = dir.path().join("admin.key");
        let other_priv_path = dir.path().join("other.key");
        let template_path = dir.path().join("template.json");
        let out_path = dir.path().join("member-cn.teamkey");

        let kg1 = run_keygen(&KeygenArgs {
            private_out: priv_path.clone(),
            public_out: None,
            force: false,
        })
        .unwrap();
        let kg2 = run_keygen(&KeygenArgs {
            private_out: other_priv_path,
            public_out: None,
            force: false,
        })
        .unwrap();

        let template_tk = TeamKey {
            schema_version: TEAMKEY_SCHEMA_VERSION,
            member_name: "template-placeholder".into(),
            issued_at: "2026-12-01T08:00:00Z".into(),
            dns_profile: DnsProfile::Cn,
            relay: RelayConfig {
                server: "203.0.113.20".into(),
                port: 443,
                uuid: Uuid::new_v4().to_string(),
                flow: "xtls-rprx-vision".into(),
                sni: "www.icloud.com".into(),
                fingerprint: "chrome".into(),
                public_key: synthetic_reality_pubkey(),
                short_id: "11223344".into(),
            },
            constraints: TeamConstraints {
                expected_exit_ip: "198.51.100.95".into(),
                probe_urls: vec!["https://probe.example.test/ip".into()],
                claude_domains: DEFAULT_CLAUDE_DOMAINS
                    .iter()
                    .map(|d| (*d).to_string())
                    .collect(),
            },
        };
        fs::write(
            &template_path,
            serde_json::to_string_pretty(&template_tk).unwrap(),
        )
        .unwrap();

        let summary = run_issue(&IssueArgs {
            private_key: priv_path,
            template: Some(template_path),
            output: out_path.clone(),
            force: false,
            allow_doc_ips: true,
            member_name: Some("member-cn-02".into()),
            issued_at: None,
            dns_profile: None,
            relay_server: None,
            relay_port: None,
            uuid: None,
            flow: None,
            sni: None,
            fingerprint: None,
            reality_public_key: None,
            short_id: None,
            expected_exit_ip: None,
            probe_urls: vec![],
            claude_domains: vec![],
        })
        .unwrap();
        assert_eq!(summary.member_name, "member-cn-02");
        assert_eq!(summary.dns_profile, DnsProfile::Cn);

        // Wrong public key must fail.
        let wrong_key_err = run_verify(&VerifyArgs {
            public_key: Some(kg2.public_key_b64),
            public_key_file: None,
            input: out_path.clone(),
            allow_doc_ips: true,
        })
        .unwrap_err();
        assert!(matches!(
            wrong_key_err,
            CliError::TeamKey(TeamKeyError::InvalidSignature)
        ));

        // Tampered ciphertext on disk must fail.
        let raw = fs::read_to_string(&out_path).unwrap();
        let mut env: TeamKeyEnvelope = serde_json::from_str(&raw).unwrap();
        let mut ct = BASE64.decode(&env.ciphertext).unwrap();
        ct[0] ^= 0x55;
        env.ciphertext = BASE64.encode(ct);
        fs::write(&out_path, serde_json::to_string_pretty(&env).unwrap()).unwrap();

        let tamper_err = run_verify(&VerifyArgs {
            public_key: Some(kg1.public_key_b64),
            public_key_file: None,
            input: out_path,
            allow_doc_ips: true,
        })
        .unwrap_err();
        assert!(matches!(
            tamper_err,
            CliError::TeamKey(TeamKeyError::InvalidSignature)
        ));
    }

    #[test]
    fn cli_issue_rejects_empty_probe_urls() {
        let dir = TempDir::new().unwrap();
        let priv_path = dir.path().join("admin.key");
        let out_path = dir.path().join("bad.teamkey");

        run_keygen(&KeygenArgs {
            private_out: priv_path.clone(),
            public_out: None,
            force: false,
        })
        .unwrap();

        let err = run_issue(&IssueArgs {
            private_key: priv_path,
            template: None,
            output: out_path,
            force: false,
            allow_doc_ips: true,
            member_name: Some("member-bad".into()),
            issued_at: Some("2026-12-01T08:00:00Z".into()),
            dns_profile: Some(DnsProfile::Cn),
            relay_server: Some("203.0.113.10".into()),
            relay_port: Some(443),
            uuid: Some(Uuid::new_v4().to_string()),
            flow: None,
            sni: None,
            fingerprint: None,
            reality_public_key: Some(synthetic_reality_pubkey()),
            short_id: Some("abcd".into()),
            expected_exit_ip: Some("198.51.100.95".into()),
            probe_urls: vec![],
            claude_domains: vec![],
        })
        .unwrap_err();

        assert!(matches!(
            err,
            CliError::TeamKey(TeamKeyError::Validation {
                field: "constraints.probe_urls",
                ..
            })
        ));
    }

    #[test]
    fn p1_3_path_aliasing_missing_subdirs_case_and_issue_input_output_conflicts() {
        let dir = TempDir::new().unwrap();

        // 1. Missing nested subdirectories behind a symlink alias MUST be caught by keygen.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real_dir = dir.path().join("real");
            fs::create_dir_all(&real_dir).unwrap();
            let link_dir = dir.path().join("link");
            symlink(&real_dir, &link_dir).unwrap();

            let p1 = real_dir
                .join("missing_a")
                .join("missing_b")
                .join("admin.key");
            let p2 = link_dir
                .join("missing_a")
                .join("missing_b")
                .join("admin.key");
            let err = run_keygen(&KeygenArgs {
                private_out: p1,
                public_out: Some(p2),
                force: true,
            })
            .unwrap_err();
            assert!(matches!(err, CliError::ConflictingOutputPaths { .. }));
        }

        // 2. Case-insensitive path alias on macOS/Windows MUST be caught even when neither file exists yet.
        #[cfg(any(target_os = "macos", windows))]
        {
            let lower = dir.path().join("admin.key");
            let upper = dir.path().join("Admin.KEY");
            let err = run_keygen(&KeygenArgs {
                private_out: lower,
                public_out: Some(upper),
                force: true,
            })
            .unwrap_err();
            assert!(matches!(err, CliError::ConflictingOutputPaths { .. }));
        }

        // 3. `issue` MUST reject output colliding with `--private-key` or `--template`.
        let priv_path = dir.path().join("signer.key");
        run_keygen(&KeygenArgs {
            private_out: priv_path.clone(),
            public_out: None,
            force: false,
        })
        .unwrap();

        let template_path = dir.path().join("template.json");
        fs::write(&template_path, "{}").unwrap();

        let err_priv = run_issue(&IssueArgs {
            private_key: priv_path.clone(),
            template: None,
            output: priv_path.clone(),
            force: true,
            allow_doc_ips: true,
            member_name: Some("m1".into()),
            issued_at: Some("2026-12-01T08:00:00Z".into()),
            dns_profile: Some(DnsProfile::Cn),
            relay_server: Some("203.0.113.10".into()),
            relay_port: Some(443),
            uuid: Some(Uuid::new_v4().to_string()),
            flow: None,
            sni: None,
            fingerprint: None,
            reality_public_key: Some(synthetic_reality_pubkey()),
            short_id: Some("abcd".into()),
            expected_exit_ip: Some("198.51.100.95".into()),
            probe_urls: vec!["https://probe.example.test/ip".into()],
            claude_domains: vec![],
        })
        .unwrap_err();
        assert!(matches!(
            err_priv,
            CliError::ConflictingInputOutputPath {
                role: "private key",
                ..
            }
        ));

        let err_tmpl = run_issue(&IssueArgs {
            private_key: priv_path.clone(),
            template: Some(template_path.clone()),
            output: template_path.clone(),
            force: true,
            allow_doc_ips: true,
            member_name: Some("m1".into()),
            issued_at: None,
            dns_profile: None,
            relay_server: None,
            relay_port: None,
            uuid: None,
            flow: None,
            sni: None,
            fingerprint: None,
            reality_public_key: None,
            short_id: None,
            expected_exit_ip: None,
            probe_urls: vec![],
            claude_domains: vec![],
        })
        .unwrap_err();
        assert!(matches!(
            err_tmpl,
            CliError::ConflictingInputOutputPath {
                role: "template",
                ..
            }
        ));
        // Signer key and template MUST remain untouched.
        assert!(priv_path.exists());
        assert_eq!(fs::read_to_string(&template_path).unwrap(), "{}");
    }

    #[cfg(unix)]
    #[test]
    fn p1_2_and_p1_3_unix_dir_trust_boundary_and_keygen_rollback() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = TempDir::new().unwrap();

        // 1. Reject world-writable (0777) and group-writable (0775) parent directories.
        for bad_mode in [0o777, 0o775] {
            let bad_dir = dir.path().join(format!("bad_{bad_mode:o}"));
            fs::create_dir_all(&bad_dir).unwrap();
            fs::set_permissions(&bad_dir, fs::Permissions::from_mode(bad_mode)).unwrap();

            let err = run_keygen(&KeygenArgs {
                private_out: bad_dir.join("admin.key"),
                public_out: None,
                force: false,
            })
            .unwrap_err();
            assert!(
                matches!(err, CliError::SecurityBoundary { .. }),
                "expected SecurityBoundary for mode {bad_mode:o}, got {err:?}"
            );
            assert!(!bad_dir.join("admin.key").exists());
        }

        // 2. Reject symlink parent directory.
        let real_sub = dir.path().join("real_sub");
        fs::create_dir_all(&real_sub).unwrap();
        let sym_sub = dir.path().join("sym_sub");
        symlink(&real_sub, &sym_sub).unwrap();
        let sym_err = run_keygen(&KeygenArgs {
            private_out: sym_sub.join("admin.key"),
            public_out: None,
            force: false,
        })
        .unwrap_err();
        assert!(matches!(sym_err, CliError::SecurityBoundary { .. }));

        // 3. Keygen rollback: when writing public key fails at step 2 (read-only 0500 dir),
        //    the newly written private key MUST be automatically deleted!
        let ro_dir = dir.path().join("readonly_pub_dir");
        fs::create_dir_all(&ro_dir).unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).unwrap();

        let new_priv = dir.path().join("rolled-back.key");
        let pub_in_ro = ro_dir.join("admin.pub");
        let rollback_res = run_keygen(&KeygenArgs {
            private_out: new_priv.clone(),
            public_out: Some(pub_in_ro),
            force: false,
        });
        // Restore permissions for TempDir cleanup.
        let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700));

        // Note: if running as root (uid 0), 0500 may still be writable; assert rollback for non-root.
        if unix_geteuid() != 0 {
            assert!(rollback_res.is_err());
            assert!(
                !new_priv.exists(),
                "newly created private key must be rolled back when public key write fails"
            );
        }
    }
}
