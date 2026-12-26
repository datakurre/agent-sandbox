#![forbid(unsafe_code)]

use agent_sandbox_cli::agents::{self, format_proxy_policy, parse_policy_file, parse_proxy};
use agent_sandbox_cli::ctl;
use agent_sandbox_cli::gpg::{scan_gnupg_home, GpgScanStatus};
use agent_sandbox_cli::host_bridge;
use agent_sandbox_cli::host_dns::HostDnsRelay;
use agent_sandbox_cli::launch;
use agent_sandbox_cli::net_summary;
use agent_sandbox_cli::secrets::{
    create_private_dir, resolve_secrets_with_policies, write_private_file,
};
use agent_sandbox_cli::trusted;
use anyhow::Result;
use clap::{Parser, Subcommand};
use rand::Rng;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::thread;
use tempfile::Builder;

// Set from `--json`/`--no-json`. `--prompt` (agent input sourcing) is orthogonal and does
// not touch this: a piped prompt with human-readable output is a legitimate combination,
// so only the output-format flag suppresses status/warning chatter and switches `fail`
// and `refuse` to the JSON envelope.
static JSON_OUTPUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static NIX_SERVE_PROCESS_GROUP: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
/// The first SIGINT/SIGTERM/SIGHUP a launch received, or 0.  Decides the exit
/// status (128 + signal) once `run` has unwound through its cleanup guard.
static SHUTDOWN_SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
/// The sandbox container's name, once `podman run` has been spawned for it.
/// Set under this lock together with a last look at `SHUTDOWN_SIGNAL`, so a
/// signal either finds the name here or is seen before the spawn -- never
/// neither, which is how a container used to start after its launcher was gone.
static SANDBOX_CONTAINER: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

#[derive(Parser, Debug)]
#[command(
    name = "agent-sandbox",
    about = "Agent sandbox control CLI",
    version = "0.1.0",
    term_width = 100
)]
struct CtlCli {
    #[command(subcommand)]
    command: CtlCommands,
}

#[derive(Subcommand, Debug)]
enum CtlCommands {
    #[command(about = "Load the agent-sandbox image")]
    Load(ctl::load::LoadArgs),
    #[command(about = "List sandboxes and their proxy mode")]
    List(ctl::list::ListArgs),
    #[command(about = "Summarise one running sandbox")]
    Status(ctl::status::StatusArgs),
    #[command(about = "Manage proxy rules", alias = "proxy")]
    Policy(ctl::proxy::ProxyArgs),
    #[command(about = "Start a throwaway host browser behind a deny-by-default allow list")]
    Browser(ctl::browser::BrowserArgs),
    #[command(about = "Show network metering for a running sandbox")]
    Net(ctl::net::NetArgs),
    #[command(about = "Show the proxy log for a running sandbox", alias = "log")]
    Logs(ctl::logs::LogsArgs),
    #[command(about = "Attach to a running sandbox and exec a command")]
    Attach(ctl::attach::AttachArgs),
    #[command(about = "Manage bind mounts into a running sandbox", alias = "mounts")]
    Mount(ctl::mount::MountArgs),
    #[command(about = "Show SSH/GPG relay policy and logs")]
    Relay(ctl::relay::RelayArgs),
    #[command(about = "Interactive dashboard: watch denied requests live and add rules for them")]
    Tui(ctl::tui::TuiArgs),
    #[command(about = "Reclaim leftover containers, networks and directories")]
    Purge(ctl::purge::PurgeArgs),
}

const HELP_OPTION_WIDTH: usize = 36;
const HELP_STATUS_WIDTH: usize = 5;
const HELP_DESCRIPTION_INDENT: usize = 2 + HELP_OPTION_WIDTH + 1 + HELP_STATUS_WIDTH + 1;
const HELP_MAX_WIDTH: usize = 100;

fn print_help_option(name: &str, status: Option<&str>, description: &str) {
    let status = status.unwrap_or("");
    let indent = " ".repeat(HELP_DESCRIPTION_INDENT);
    let mut first_line = true;
    let mut emit = |line: &str| {
        if first_line {
            println!(
                "  {:<option_width$} {:<status_width$} {}",
                name,
                status,
                line,
                option_width = HELP_OPTION_WIDTH,
                status_width = HELP_STATUS_WIDTH
            );
            first_line = false;
        } else {
            println!("{indent}{line}");
        }
    };

    for source_line in description.lines() {
        let mut line = String::new();
        for word in source_line.split_whitespace() {
            if !line.is_empty()
                && HELP_DESCRIPTION_INDENT + line.len() + 1 + word.len() > HELP_MAX_WIDTH
            {
                emit(&line);
                line.clear();
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        if !line.is_empty() {
            emit(&line);
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum AgentMountsMode {
    Auto,
    All,
    None,
    List(Vec<String>),
}

/// Expand a `src[:dest[:opts]]` spec declared in `AGENTS.md` against the
/// workspace: a relative source is relative to the host CWD, a relative
/// destination lands under `/workspace`.
/// The `-v src:dest[:opts]` spec for a declared mount: a leading `~` is the
/// home directory, a relative source is in the workspace, and a relative
/// destination under `/workspace`.  The parser has already refused an empty
/// source or destination and a ':' in any part.
fn expand_v(mount: &agents::MountDecl, current_dir: &Path, home_dir: &str) -> String {
    // Only a leading `~` is the home directory, as in a shell: `backup~1`
    // names a file, not one with the home spliced into it.
    let mut src = match mount.source.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("{}{}", home_dir, rest),
        _ => mount.source.clone(),
    };
    if src == "." {
        src = current_dir.to_string_lossy().into_owned();
    }
    if !src.starts_with('/') {
        src = format!("{}/{}", current_dir.to_string_lossy(), src);
    }

    let dest = match mount.destination.as_str() {
        d if d.starts_with('/') => d.to_string(),
        "." => "/workspace".to_string(),
        d => format!("/workspace/{}", d),
    };

    if mount.options.is_empty() {
        format!("{}:{}", src, dest)
    } else {
        format!("{}:{}:{}", src, dest, mount.options)
    }
}

const LOCAL_SHARE_DIR: &str = "/home/user/.local/share";

fn same_mount_destination(candidate: &str, destination: &str) -> bool {
    Path::new(candidate) == Path::new(destination)
}

fn volume_destination(spec: &str) -> Option<&str> {
    let mut fields = spec.splitn(3, ':');
    let first = fields.next()?;
    Some(fields.next().unwrap_or(first))
}

fn volume_targets(args: &[String], destination: &str) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let (kind, spec) = match arg {
            "-v" | "--volume" => {
                i += 1;
                ("volume", args.get(i).map(String::as_str))
            }
            "--mount" | "--tmpfs" => {
                i += 1;
                let kind = if arg == "--mount" { "mount" } else { "tmpfs" };
                (kind, args.get(i).map(String::as_str))
            }
            _ if arg.starts_with("--volume=") => ("volume", arg.strip_prefix("--volume=")),
            _ if arg.starts_with("--mount=") => ("mount", arg.strip_prefix("--mount=")),
            _ if arg.starts_with("--tmpfs=") => ("tmpfs", arg.strip_prefix("--tmpfs=")),
            _ => ("volume", arg.strip_prefix("-v").filter(|s| !s.is_empty())),
        };
        if let Some(spec) = spec {
            let targets_destination = match kind {
                "mount" => spec.split(',').any(|field| {
                    field.split_once('=').is_some_and(|(key, value)| {
                        matches!(key, "dst" | "destination" | "target")
                            && same_mount_destination(value, destination)
                    })
                }),
                "tmpfs" => spec
                    .split(':')
                    .next()
                    .is_some_and(|target| same_mount_destination(target, destination)),
                _ => volume_destination(spec)
                    .is_some_and(|target| same_mount_destination(target, destination)),
            };
            if targets_destination {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Where the sandbox finds the sockets backing `--host-loopback-port`.  A
/// directory rather than one socket per mount, so the count of mapped ports is
/// not baked into the podman command line.
const HOST_PORT_DIR: &str = "/run/agent-sandbox-host";

/// One `--host-loopback-port HOST[:SANDBOX]` mapping.  Both sides are kept
/// because they differ whenever the sandbox already has something on the host's
/// port number -- the one case the pasta mapping this replaced got for free, its
/// address being distinct from the sandbox's own loopback.
#[derive(Debug, Clone, PartialEq)]
struct HostPort {
    host: u16,
    sandbox: u16,
}

/// An operator-supplied `--host-loopback-port` value, or a refusal.  Validated
/// here rather than at connect time because the alternative is an agent inside
/// meeting a refused connection with no way to tell a typo from a service that
/// is merely down.
fn parse_host_loopback_ports(spec: &str) -> Result<Vec<HostPort>, String> {
    let mut out = Vec::new();
    for entry in spec.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(format!(
                "agent-sandbox: --host-loopback-port: {:?} has an empty entry.",
                spec
            ));
        }
        let (host_str, sandbox_str) = match entry.split_once(':') {
            Some((h, s)) => (h, s),
            None => (entry, entry),
        };
        let port = |s: &str| -> Result<u16, String> {
            s.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| {
                format!(
                    "agent-sandbox: --host-loopback-port: {:?} is not a port in 1-65535.",
                    s
                )
            })
        };
        out.push(HostPort {
            host: port(host_str)?,
            sandbox: port(sandbox_str)?,
        });
    }
    Ok(out)
}

/// Maps every browser `--browser` selected into the sandbox, and reports the
/// port each one answers on *inside* -- which is what the agent dials, and so
/// what `AGENT_SANDBOX_BROWSER_CDP_PORT` has to carry.
///
/// Usually that is the browser's own CDP port, mapped straight through.  An
/// explicit `--host-loopback-port 9222:19222` wins over adding a second
/// mapping: the operator moved the inside number because something in the
/// sandbox already holds 9222, and advertising the outside one would point the
/// agent at a port nothing is listening on.
fn attach_browsers(
    selected: &[ctl::browser::Instance],
    host_ports: &mut Vec<HostPort>,
) -> Vec<(String, u16)> {
    selected
        .iter()
        .map(|inst| {
            let inside = match host_ports.iter().find(|hp| hp.host == inst.cdp_port) {
                Some(hp) => hp.sandbox,
                None => {
                    host_ports.push(HostPort {
                        host: inst.cdp_port,
                        sandbox: inst.cdp_port,
                    });
                    inst.cdp_port
                }
            };
            (inst.name.clone(), inside)
        })
        .collect()
}

/// The host's public keys as an OpenPGP keyring file, for a GnuPG home that
/// keeps them in keyboxd.  None when gpg fails or there is nothing to export;
/// the sandbox then gets no keyring, as before.  Said aloud only for keyboxd,
/// where that breaks signing; a home with no keyring file at all got none
/// before this export existed, and stays as quiet as it was.
fn export_public_keys(
    gnupg_home: &Path,
    reason: launch::KeyExport,
) -> Option<tempfile::NamedTempFile> {
    let out = match ProcessCommand::new("gpg")
        .arg("--homedir")
        .arg(gnupg_home)
        .args(["--batch", "--export"])
        .output()
    {
        Ok(out) if out.status.success() && !out.stdout.is_empty() => out,
        // Said rather than swallowed: without the keyring gpg inside fails
        // with "No secret key", which points everywhere but here.
        Ok(_) if reason != launch::KeyExport::Keyboxd => return None,
        Ok(out) => {
            eprintln!(
                "agent-sandbox: --gpg: could not export public keys from {} ({}); signing inside will fail.",
                gnupg_home.display(),
                if out.status.success() { "no keys".to_string() } else { out.status.to_string() }
            );
            for line in String::from_utf8_lossy(&out.stderr).lines() {
                eprintln!("               {}", line);
            }
            return None;
        }
        Err(_) if reason != launch::KeyExport::Keyboxd => return None,
        Err(e) => {
            eprintln!(
                "agent-sandbox: --gpg: could not run gpg to export public keys: {}",
                e
            );
            return None;
        }
    };
    let mut file = Builder::new()
        .prefix("agent-sandbox-pubring-")
        .tempfile()
        .ok()?;
    file.write_all(&out.stdout).ok()?;
    // World-readable for the same reason as the passwd file: the container's
    // mapped uid may not be the owner.  Public keys, so nothing is given away.
    fs::set_permissions(file.path(), fs::Permissions::from_mode(0o644)).ok()?;
    Some(file)
}

/// `--nix`'s preferred sandbox-side port for the forwarded nix-serve
/// substituter, reached at `http://127.0.0.1:<port>` from inside the
/// container. Arbitrary but fixed, so a repeat session's Nix configuration looks the
/// same; walked upward (like `--browser`'s CDP port picker in `ctl::browser`)
/// if something else in this session's `--host-loopback-port` list already
/// claimed it. Outside the common dev-server range (3000/8000/8080/8025) and
/// `--browser`'s default CDP port (9222), so a default launch of either never
/// collides with this by chance.
const NIX_SERVE_PREFERRED_PORT: u16 = 7419;

fn choose_nix_serve_internal_port(host_ports: &[HostPort]) -> Option<u16> {
    (NIX_SERVE_PREFERRED_PORT..=u16::MAX)
        .chain(1..NIX_SERVE_PREFERRED_PORT)
        .find(|port| {
            !host_ports
                .iter()
                .any(|host_port| host_port.sandbox == *port)
        })
}

fn public_host_ports(host_ports: &[HostPort], nix_internal_port: Option<u16>) -> String {
    host_ports
        .iter()
        .filter(|port| Some(port.sandbox) != nix_internal_port)
        .map(|port| port.sandbox.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

struct NixKeyLock(PathBuf);

impl Drop for NixKeyLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// A signing keypair for this host's nix-serve, generated once and reused
/// across sessions -- `agents.nix`'s persisted-state-path convention, applied
/// to a resource that isn't an agent. Returns the existing pair if both files
/// are already there, so a session never regenerates (and thereby
/// invalidates trust in) a key an earlier session's container may still be
/// relying on having seen in `extra-trusted-public-keys`.
fn ensure_nix_serve_keypair(home: &str) -> Option<(PathBuf, PathBuf)> {
    let dir = PathBuf::from(home).join(".local/share/agent-sandbox/nix-serve");
    let secret_key = dir.join("secret_key");
    let public_key = dir.join("public_key");
    fs::create_dir_all(&dir).ok()?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).ok()?;

    // Two sandboxes can start at once. Serialize first-run generation so each
    // server's private key and the public key mounted into its container are a
    // matched pair. A stale lock causes a cache-only fallback rather than
    // racing and serving signatures the container cannot verify.
    let lock_path = dir.join("keypair.lock");
    let lock_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let _lock = loop {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(_) => break NixKeyLock(lock_path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if std::time::Instant::now() >= lock_deadline {
                    return None;
                }
                thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    };

    let regular_file = |path: &Path| {
        fs::symlink_metadata(path)
            .map(|meta| meta.file_type().is_file())
            .unwrap_or(false)
    };
    for path in [&secret_key, &public_key] {
        if fs::symlink_metadata(path)
            .map(|meta| !meta.file_type().is_file())
            .unwrap_or(false)
        {
            return None;
        }
    }
    if regular_file(&secret_key) && regular_file(&public_key) {
        fs::set_permissions(&secret_key, fs::Permissions::from_mode(0o600)).ok()?;
        return Some((secret_key, public_key));
    }

    // The name half of a binary cache key is metadata nix-serve echoes back
    // in every NAR it signs; it never has to match anything else this
    // launcher does, so a fixed, self-describing value is fine to reuse
    // forever.
    let status = ProcessCommand::new("nix-store")
        .args([
            "--generate-binary-cache-key",
            "agent-sandbox-nix-serve-1",
            &secret_key.to_string_lossy(),
            &public_key.to_string_lossy(),
        ])
        .stdout(std::process::Stdio::null())
        .status();
    if !matches!(status, Ok(s) if s.success())
        || !regular_file(&secret_key)
        || !regular_file(&public_key)
    {
        let _ = fs::remove_file(&secret_key);
        let _ = fs::remove_file(&public_key);
        return None;
    }
    // The secret half signs whatever nix-serve is asked to serve; keep it
    // from anything reading this session's other files by accident.
    fs::set_permissions(&secret_key, fs::Permissions::from_mode(0o600)).ok()?;
    Some((secret_key, public_key))
}

/// Default `NIX_REMOTE` for host `nix-serve` when the caller did not set one.
/// On multi-user Nix installations `/nix/var/nix/db/db.sqlite` is root-owned,
/// so `nix-serve`'s Perl `Nix::Store` bindings fail with HTTP 500 unless told
/// to talk to the daemon socket (matching NixOS's `services.nix-serve`).
fn nix_serve_remote_for(
    existing: Option<&std::ffi::OsStr>,
    daemon_socket: &Path,
) -> Option<&'static str> {
    if existing.is_some() {
        return None;
    }
    if daemon_socket.exists() {
        Some("daemon")
    } else {
        None
    }
}

/// Starts a fresh nix-serve for this session, bound to the host's own
/// loopback on a port the kernel picks (so two sandboxes launched at once
/// never race for the same one). Returns the child (for `CleanupGuard` to
/// kill on exit) and the port it is actually listening on.
///
/// nix-serve reads an ordinary local Nix store -- the same `/nix/store` this
/// host's own `nix` would use -- so no `--store` is passed; it needs no
/// write access to it, only to read and sign what is already built there.
fn spawn_nix_serve(secret_key: &Path) -> Result<(std::process::Child, u16), String> {
    let reserved = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("could not reserve a loopback port: {}", e))?;
    let port = reserved
        .local_addr()
        .map_err(|e| format!("could not read the reserved loopback port: {}", e))?
        .port();
    drop(reserved);

    let mut cmd = ProcessCommand::new("nix-serve");
    cmd.args(["--listen", &format!("127.0.0.1:{}", port)])
        .env("NIX_SECRET_KEY_FILE", secret_key)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        // Starman forks workers. Isolate the process group so cleanup stops
        // the master and every worker rather than leaving a cache server behind.
        .process_group(0);
    if let Some(remote) = nix_serve_remote_for(
        env::var_os("NIX_REMOTE").as_deref(),
        Path::new("/nix/var/nix/daemon-socket/socket"),
    ) {
        cmd.env("NIX_REMOTE", remote);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("could not spawn nix-serve: {}", e))?;
    let process_group = match i32::try_from(child.id()) {
        Ok(process_group) => process_group,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("invalid nix-serve process id: {}", error));
        }
    };
    NIX_SERVE_PROCESS_GROUP.store(process_group, std::sync::atomic::Ordering::SeqCst);
    Ok((child, port))
}

fn terminate_nix_serve_process_group() {
    let process_group = NIX_SERVE_PROCESS_GROUP.load(std::sync::atomic::Ordering::SeqCst);
    if process_group <= 0 {
        return;
    }

    let group = nix::unistd::Pid::from_raw(process_group);
    let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGTERM);
    thread::sleep(std::time::Duration::from_millis(200));
    let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
    let _ = NIX_SERVE_PROCESS_GROUP.compare_exchange(
        process_group,
        0,
        std::sync::atomic::Ordering::SeqCst,
        std::sync::atomic::Ordering::SeqCst,
    );
}

/// SIGINT, SIGTERM and SIGHUP for the whole launch, not just `--nix`.
///
/// Left to the default action, any of them ended the launcher on the spot:
/// no cleanup guard, so the sidecar, its network and the host sockets stayed
/// behind, and `podman run` -- not killed with it -- kept the sandbox running
/// or even created it after the launcher had gone.  So the first signal does
/// not exit.  It stops the sandbox container, which makes `podman run` return,
/// and `run` then unwinds through the guard exactly as on a normal exit.  A
/// signal that arrives before the container exists is caught where `podman
/// run` is spawned instead.  A second signal is the operator no longer willing
/// to wait, and exits at once.
fn install_shutdown_handler(quiet: bool) -> Result<(), String> {
    let mut signals = signal_hook::iterator::Signals::new([
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGHUP,
    ])
    .map_err(|error| format!("could not install the signal handler: {}", error))?;
    thread::Builder::new()
        .name("shutdown".to_string())
        .spawn(move || {
            for signal in signals.forever() {
                if SHUTDOWN_SIGNAL
                    .compare_exchange(
                        0,
                        signal,
                        std::sync::atomic::Ordering::SeqCst,
                        std::sync::atomic::Ordering::SeqCst,
                    )
                    .is_err()
                {
                    terminate_nix_serve_process_group();
                    std::process::exit(128 + signal);
                }
                if !quiet {
                    eprintln!(
                        "\nagent-sandbox: stopping the sandbox (signal again to exit without cleanup)"
                    );
                }
                let name = SANDBOX_CONTAINER
                    .lock()
                    .map(|guard| guard.clone())
                    .unwrap_or_else(|poisoned| poisoned.into_inner().clone());
                if let Some(name) = name {
                    // On its own thread, so this one is free for a second signal.
                    thread::spawn(move || stop_sandbox_container(&name));
                }
            }
        })
        .map(|_| ())
        .map_err(|error| format!("could not start the signal handler: {}", error))
}

/// Remove the sandbox container until the launcher exits.  Repeated because
/// `podman run` may have been spawned without having created the container
/// yet; once `run` has cleaned up, the process exits and takes this with it.
fn stop_sandbox_container(name: &str) {
    for _ in 0..120 {
        let _ = ProcessCommand::new("podman")
            .args(["rm", "-f", "-t", "2", name])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// What `main` exits with: the first signal's conventional status if there was
/// one, since the sandbox's own exit code is then just how it was stopped.
fn exit_status(code: i32, signal: i32) -> i32 {
    if signal != 0 {
        128 + signal
    } else {
        code
    }
}

fn stop_nix_serve(child: &mut std::process::Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        let group = nix::unistd::Pid::from_raw(pid);
        let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGTERM);
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
        while std::time::Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_))) {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        // The process group can still contain workers after the master exits.
        let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
    } else {
        let _ = child.kill();
    }
    let _ = child.wait();
    if let Ok(pid) = i32::try_from(child.id()) {
        let _ = NIX_SERVE_PROCESS_GROUP.compare_exchange(
            pid,
            0,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        );
    }
}

#[derive(Debug, PartialEq, Eq)]
enum NixServeProbe {
    Ready,
    NotListening,
    Error(String),
}

/// Wait until nix-serve actually accepts connections. Merely spawning Starman
/// is not enough: it can exit immediately if its bind fails, and the container
/// must not receive a substituter URL that cannot answer.
fn wait_for_nix_serve(
    child: &mut std::process::Child,
    port: u16,
    mut on_tick: impl FnMut(),
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut last_error: Option<String> = None;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Err(format!("nix-serve exited during startup ({})", status));
            }
            Err(e) => return Err(format!("could not check nix-serve startup: {}", e)),
            Ok(None) => {}
        }

        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let read_timeout = remaining.min(std::time::Duration::from_secs(1));
        if !read_timeout.is_zero() {
            match probe_nix_serve_with_timeout(port, read_timeout) {
                NixServeProbe::Ready => return Ok(()),
                NixServeProbe::NotListening => {}
                NixServeProbe::Error(err) => last_error = Some(err),
            }
        }

        if std::time::Instant::now() >= deadline {
            return match last_error {
                Some(err) => Err(format!(
                    "nix-serve did not become ready within 5 seconds ({})",
                    err
                )),
                None => Err("nix-serve did not start listening within 5 seconds".to_string()),
            };
        }
        on_tick();
        thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[cfg(test)]
fn probe_nix_serve(port: u16) -> NixServeProbe {
    probe_nix_serve_with_timeout(port, std::time::Duration::from_secs(1))
}

fn probe_nix_serve_with_timeout(port: u16, read_timeout: std::time::Duration) -> NixServeProbe {
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) =
        TcpStream::connect_timeout(&address, std::time::Duration::from_millis(100))
    else {
        return NixServeProbe::NotListening;
    };
    let _ = stream.set_read_timeout(Some(read_timeout));
    if let Err(err) = stream
        .write_all(b"GET /nix-cache-info HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    {
        return NixServeProbe::Error(format!("write failed: {}", err));
    }
    let mut response = String::new();
    if let Err(err) = stream.read_to_string(&mut response) {
        return NixServeProbe::Error(format!("read failed: {}", err));
    }
    if nix_cache_info_response_ok(&response) {
        NixServeProbe::Ready
    } else {
        let status = response
            .lines()
            .next()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .unwrap_or("empty response");
        NixServeProbe::Error(format!("unexpected /nix-cache-info response: {}", status))
    }
}

fn nix_cache_info_response_ok(response: &str) -> bool {
    let Some((headers, body)) = response.split_once("\r\n\r\n") else {
        return false;
    };
    headers.lines().next().is_some_and(|line| {
        line.starts_with("HTTP/1.") && line.split_whitespace().nth(1) == Some("200")
    }) && body
        .lines()
        .any(|line| line.trim() == "StoreDir: /nix/store")
        && body
            .lines()
            .any(|line| line.trim().starts_with("WantMassQuery:"))
}

/// The default for `--selinux`: relabel exactly when the host enforces.
/// `AGENT_SANDBOX_SELINUX_ENFORCE` names a different file to read, so the
/// stub-podman tests do not depend on the mode of the host running them.
fn selinux_is_enforcing() -> bool {
    let path = env::var("AGENT_SANDBOX_SELINUX_ENFORCE")
        .unwrap_or_else(|_| "/sys/fs/selinux/enforce".to_string());
    fs::read_to_string(path)
        .map(|value| value.trim() == "1")
        .unwrap_or(false)
}

/// Whether a `[ports]` bind address is loopback, which is what decides if a
/// published port is compatible with `--proxy`.  `parse_ports` has already
/// reduced the field to an IP literal (`"localhost"` included), so anything
/// that fails to parse here is not a bind this launcher wrote -- treated as
/// non-loopback, because the refusal is the safe answer.
fn is_loopback_bind(bind: &str) -> bool {
    bind.parse::<IpAddr>()
        .map(|a| a.is_loopback())
        .unwrap_or(false)
}

/// A bind whose host side is a socket owned by someone other than the
/// invoking user can never be
/// relabeled: rewriting the `security.selinux` xattr needs ownership (or
/// `CAP_MAC_ADMIN`) that a rootless launch does not have, so podman fails
/// the whole run with `lsetxattr ... operation not permitted` before the
/// container starts. Relabeling would not have bought anything anyway --
/// SELinux gates a socket `connectto` on the two processes' domains, not
/// the file's label, the same reason `--selinux` alone does not authorize
/// `--ssh`/`--gpg`/host-loopback sockets either (see docs/browser.md) -- so
/// these binds are always left exactly as given.
fn is_foreign_socket(host_path: &str) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    fs::metadata(host_path)
        .map(|m| m.file_type().is_socket() && m.uid() != nix::unistd::getuid().as_raw())
        .unwrap_or(false)
}

fn enforce_selinux_mount_flags(mount_opt: &str, want_selinux: bool) -> String {
    let parts: Vec<&str> = mount_opt.split(':').collect();
    if parts.len() < 2 {
        return mount_opt.to_string();
    }

    // The immutable host Nix store cannot be recursively relabeled by a
    // rootless launcher. `--nix` no longer mounts it, but an explicit volume
    // passed through podman args may still name it.
    let immutable_nix_store = parts[0] == "/nix/store" || parts[0].starts_with("/nix/store/");
    let want_selinux = want_selinux && !immutable_nix_store && !is_foreign_socket(parts[0]);

    let mut new_parts = parts.clone();

    if parts.len() == 2 {
        if want_selinux {
            new_parts.push("Z");
        }
    } else {
        let opts = parts[2..].join(":");
        let mut opt_list: Vec<&str> = opts.split(',').collect();

        // Overlay mounts have their own volume semantics; Podman rejects the
        // combination of its `O` option with SELinux relabeling.
        if opt_list.contains(&"O") {
            return mount_opt.to_string();
        }

        if want_selinux {
            if !opt_list.contains(&"z") && !opt_list.contains(&"Z") {
                opt_list.push("Z");
            }
        } else {
            opt_list.retain(|&x| x != "z" && x != "Z");
        }

        if opt_list.is_empty() {
            new_parts.truncate(2);
        } else {
            let joined_opts = opt_list.join(",");
            return format!("{}:{}:{}", parts[0], parts[1], joined_opts);
        }
    }

    new_parts.join(":")
}

fn declared_mount_selinux_flags(mount_opt: &str, want_selinux: bool) -> String {
    if !want_selinux {
        return mount_opt.to_string();
    }

    let mut parts = mount_opt.splitn(3, ':');
    let Some(source) = parts.next() else {
        return mount_opt.to_string();
    };
    let _destination = parts.next();
    let options = parts.next().unwrap_or_default();
    if options
        .split(',')
        .any(|option| option == "z" || option == "Z")
    {
        return mount_opt.to_string();
    }

    let source_path = Path::new(source);
    let nix_store = Path::new("/nix/store");
    if source_path.starts_with(nix_store) || nix_store.starts_with(source_path) {
        eprintln!(
            "agent-sandbox: warning: skipping automatic SELinux relabeling for declared mount '{}': it overlaps the immutable /nix/store",
            source
        );
        return mount_opt.to_string();
    }

    use std::os::unix::fs::MetadataExt;
    if fs::metadata(source).is_ok_and(|metadata| metadata.uid() != nix::unistd::getuid().as_raw()) {
        eprintln!(
            "agent-sandbox: warning: skipping automatic SELinux relabeling for declared mount '{}': its source is not owned by the invoking user and cannot be relabeled rootlessly",
            source
        );
        return mount_opt.to_string();
    }

    enforce_selinux_mount_flags(mount_opt, true)
}

/// Nameservers for the sidecar, read from the host.  With DNS disabled on both
/// of its networks these land in the container's `/etc/resolv.conf` verbatim
/// and are queried directly, rather than becoming an upstream for an aardvark
/// that would refuse to use it.
///
/// Only bare IP literals survive the filter.  A scoped address --
/// `fe80::1%eth0`, which RA-configured hosts do write -- is rejected by podman,
/// and a rejected `--dns` takes the whole sidecar down.  Loopback and
/// link-local entries are dropped for a different reason: they name a resolver
/// on the *host's* stack, which is not reachable from the container's netns.
fn usable_nameservers(file: &Path) -> Result<Vec<String>> {
    let mut ns = Vec::new();
    if !file.exists() {
        return Ok(ns);
    }
    let f = File::open(file)?;
    let reader = BufReader::new(f);
    for line in reader.lines() {
        let line = line?;
        let line = line.trim();
        if !line.starts_with("nameserver") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let candidate = parts[1];
        let lower = candidate.to_lowercase();
        if lower.starts_with("127.")
            || lower.starts_with("169.254.")
            || lower == "::1"
            || lower.starts_with("fe80:")
            || lower.contains('%')
        {
            continue;
        }
        if candidate.parse::<std::net::IpAddr>().is_ok() {
            ns.push(candidate.to_string());
        }
    }
    Ok(ns)
}

/// `search` (and its legacy `domain` spelling) from the same file, so an
/// unqualified name that resolves on the host resolves in the sidecar too.
/// Carrying the nameservers without them leaves a split-horizon setup half
/// configured.
fn usable_search(file: &Path) -> Result<Vec<String>> {
    let mut search = Vec::new();
    if !file.exists() {
        return Ok(search);
    }
    let f = File::open(file)?;
    let reader = BufReader::new(f);
    for line in reader.lines() {
        let line = line?;
        let line = line.trim();
        if !line.starts_with("search") && !line.starts_with("domain") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        for word in parts.into_iter().skip(1) {
            let is_valid = !word.is_empty()
                && word
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
            if is_valid {
                search.push(word.to_string());
            }
        }
    }
    Ok(search)
}

fn usable_dns_options(file: &Path) -> Result<Vec<String>> {
    let mut opts = Vec::new();
    if !file.exists() {
        return Ok(opts);
    }
    let f = File::open(file)?;
    let reader = BufReader::new(f);
    for line in reader.lines() {
        let line = line?;
        let line = line.trim();
        if !line.starts_with("options") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        for word in parts.into_iter().skip(1) {
            let is_valid = !word.is_empty()
                && word
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == ':');
            if is_valid {
                opts.push(word.to_string());
            }
        }
    }
    Ok(opts)
}

/// The `--dns*` flags the sidecar is started with.  When nothing on the host is
/// usable the search list is dropped along with it: a public resolver cannot
/// answer for an internal zone, so carrying the suffixes would only add failed
/// lookups to every name.
fn sidecar_dns_args() -> Vec<String> {
    let mut source = PathBuf::from("/etc/resolv.conf");
    let mut nameservers = usable_nameservers(&source).unwrap_or_default();
    if nameservers.is_empty() {
        // systemd-resolved publishes 127.0.0.53 as the only nameserver, which
        // the filter above correctly discards.  Its own file carries the real
        // upstreams; using them keeps split-horizon and corporate names
        // resolving instead of quietly defecting to a public resolver.
        source = PathBuf::from("/run/systemd/resolve/resolv.conf");
        nameservers = usable_nameservers(&source).unwrap_or_default();
    }
    if nameservers.is_empty() {
        return vec![
            "--dns".to_string(),
            "8.8.8.8".to_string(),
            "--dns".to_string(),
            "1.1.1.1".to_string(),
        ];
    }

    let mut args = Vec::new();
    for ns in nameservers {
        args.push("--dns".to_string());
        args.push(ns);
    }
    for search in usable_search(&source).unwrap_or_default() {
        args.push("--dns-search".to_string());
        args.push(search);
    }
    for opt in usable_dns_options(&source).unwrap_or_default() {
        args.push("--dns-option".to_string());
        args.push(opt);
    }
    args
}

#[allow(clippy::too_many_arguments)]
fn print_usage(
    agent_list: &str,
    skill_list: &str,
    want_workspace: bool,
    want_ssh: bool,
    want_git: bool,
    want_gpg: bool,
    want_gpg_private: bool,
    want_devenv: bool,
    want_nix: bool,
    want_podman: bool,
    want_selinux: bool,
    want_proxy: bool,
    want_secrets: bool,
    want_krun: bool,
    want_ports: bool,
    want_shared_network: bool,
    want_host_ports: bool,
    want_browser: bool,
    want_mounts: bool,
    want_agent_mounts_mode: &AgentMountsMode,
    want_skills: bool,
) {
    let fmt = |b: bool| if b { "[on ]" } else { "[off]" };
    let agent_mounts_all = matches!(want_agent_mounts_mode, AgentMountsMode::All);
    println!(
        r#"agent-sandbox [FLAGS] [AGENT] [-- COMMAND...]

Runs an AI coding agent inside a rootless podman container.
Use flags to opt-in to integrations like mounting the current directory,
forwarding SSH, or exposing Git identity.
"#
    );
    print_help_option(
        "agent-sandbox",
        None,
        "launch interactive bash (no agent state mounted)",
    );
    print_help_option(
        "agent-sandbox opencode",
        None,
        "launch opencode with its own state mounted",
    );
    print_help_option(
        "agent-sandbox --agent-mounts",
        None,
        "launch interactive bash with every agent's state mounted",
    );
    print_help_option(
        "agent-sandbox --podman opencode",
        None,
        "launch opencode with podman enabled",
    );
    print_help_option(
        "agent-sandbox opencode -- bash",
        None,
        "launch bash with opencode's state mounted",
    );
    print_help_option(
        "agent-sandbox --privileged opencode",
        None,
        "pass --privileged to podman run",
    );
    print_help_option(
        "agent-sandbox ctl --help",
        None,
        "manage sandboxes that are already running",
    );
    print_help_option("agent-sandbox browser", None, "start a throwaway host browser behind a deny-by-default allow list, for cooperative testing over CDP");
    println!("\nAgents:\n  {agent_list}");
    println!("\nBuilt-in skills:\n  {skill_list}");
    println!("\nIntegrations (use --X to enable, --no-X to disable):");
    print_help_option(
        "--workspace",
        Some(fmt(want_workspace)),
        "Mounts the host's current working directory into /workspace/<dirname>.",
    );
    print_help_option(
        "--name NAME",
        None,
        "Use NAME instead of a random ctl selector.",
    );
    print_help_option(
        "--ssh",
        Some(fmt(want_ssh)),
        "Forwards the host's SSH_AUTH_SOCK to the container.",
    );
    print_help_option(
        "--git",
        Some(fmt(want_git)),
        "Passes the host's Git configuration (with a blocklist) and identity env vars.",
    );
    print_help_option(
        "--gpg",
        Some(fmt(want_gpg)),
        "Enables host GnuPG agent forwarding and git commit signing behavior.",
    );
    print_help_option(
        "--gpg-private",
        Some(fmt(want_gpg_private)),
        "Exposes ~/.gnupg even if it holds on-disk secret keys.",
    );
    print_help_option(
        "--devenv",
        Some(fmt(want_devenv)),
        "Persists ~/.local/share/devenv across sessions.",
    );
    print_help_option(
        "--nix",
        Some(fmt(want_nix)),
        "Uses the host's Nix store as a signed substituter; builds stay in the container.",
    );
    print_help_option(
        "--podman",
        Some(fmt(want_podman)),
        "Forwards the host rootless Podman socket (sibling containers).",
    );
    print_help_option("--selinux", Some(fmt(want_selinux)), "Relabels ordinary binds (shared :z for launcher-managed writable binds, private :Z for declared mounts); special volume modes and foreign-owned sockets stay unchanged. Declared mounts with non-user-owned sources or paths overlapping /nix/store are not automatically relabeled. Defaults to on when SELinux is enforcing.");
    print_help_option(
        "--proxy",
        Some(fmt(want_proxy)),
        "Deny-by-default network firewall enforcing [network] from AGENTS.md and --config files.",
    );
    print_help_option(
        "--policy NAME",
        None,
        "Merge a host-owned reusable network policy for sandbox launches; requires --proxy.",
    );
    print_help_option(
        "--no-policy",
        None,
        "Ignore selected and implicit host-owned policies; keep the proxy and AGENTS.md policy.",
    );
    print_help_option(
        "--secrets",
        Some(fmt(want_secrets)),
        "Injects secretspec-resolved credentials into proxied requests. Requires --proxy.",
    );
    print_help_option(
        "--krun",
        Some(fmt(want_krun)),
        "Runs the sandbox as a KVM microVM with its own kernel (needs /dev/kvm).",
    );

    println!("\nConfiguration:");
    print_help_option(
        "--no-agents-md",
        None,
        "Ignore launcher configuration in the workspace AGENTS.md; explicit --config files remain active.",
    );
    print_help_option(
        "--config FILE",
        None,
        "Load bare TOML with [ports], [mounts], [network], [env], and/or [skills]. Repeatable; [env] and [skills] apply automatically.",
    );

    println!("\nPorts:");
    print_help_option(
        "--ports / --no-ports",
        Some(fmt(want_ports)),
        "Honors [ports] declarations from AGENTS.md and --config files.",
    );
    print_help_option(
        "--ports-any-interface",
        None,
        "Permits port binds outside of loopback interfaces.",
    );
    print_help_option(
        "--shared-network",
        Some(fmt(want_shared_network)),
        "Joins the shared bridge network so sibling containers can reach this one by name.",
    );
    print_help_option("--browser", Some(fmt(want_browser)), "Attaches every running 'agent-sandbox browser' session, mapping its CDP port in automatically.");
    print_help_option("--host-loopback-port PORT", Some(fmt(want_host_ports)), "Makes a host 127.0.0.1:PORT reachable at the sandbox's own 127.0.0.1:PORT (e.g. a browser's CDP port). Repeatable; takes HOST:SANDBOX to remap. Not with --krun.");

    println!("\nMounts:");
    print_help_option("--mounts / --no-mounts", Some(fmt(want_mounts)), "Honors [mounts] declarations from AGENTS.md and --config files; a source outside the workspace also needs the same entry in trusted.toml.");

    println!("\nAgent state:");
    print_help_option(
        "--agent-mounts",
        Some(fmt(agent_mounts_all)),
        "Mount every agent's state, not just the one launched.",
    );
    print_help_option("--agent-mounts=AGENT[,AGENT...]", None, "Mount only these agents' state (plus any launched agent).\nOnly the \"=\" form takes a list.");
    print_help_option(
        "--no-agent-mounts",
        None,
        "Mount no agent state, even for the launched agent.",
    );

    println!("\nSkills:");
    print_help_option(
        "--skills",
        Some(fmt(want_skills)),
        "Enable all built-in skills (default).",
    );
    print_help_option(
        "--skills=SKILL[,SKILL...]",
        None,
        "Enable only these built-in skills; repeatable to accumulate.\nOnly the \"=\" form takes a list.",
    );
    print_help_option(
        "--no-skills",
        None,
        "Disable all built-in skills (clears any earlier --skills=... list).",
    );
    print_help_option(
        "--no-skills=SKILL[,SKILL...]",
        None,
        "Disable specific built-in skills.\nOnly the \"=\" form takes a list.",
    );

    println!("\nPodman / Environment:");
    print_help_option(
        "--privileged",
        None,
        "pass --privileged to podman run (for nested podman)",
    );
    print_help_option(
        "--krun-memory MiB",
        None,
        "guest RAM under --krun (default 4096, must exceed 128)",
    );
    print_help_option(
        "--krun-cpus N",
        None,
        "guest vCPUs under --krun (1-16, default: host affinity)",
    );
    print_help_option(
        "-e, --env NAME=VAL",
        None,
        "pass environment variable to podman",
    );
    print_help_option(
        "-v, --volume SPEC",
        None,
        "pass a volume to podman (repeatable)",
    );
    print_help_option("--mount SPEC", None, "pass a mount to podman (repeatable)");
    print_help_option(
        "-p, --publish SPEC",
        None,
        "publish a container port through podman (repeatable)",
    );
    print_help_option(
        "--add-host SPEC",
        None,
        "add a host entry through podman (repeatable)",
    );
    print_help_option(
        "--env-file PATH",
        None,
        "load environment variables from a file",
    );
    print_help_option("--hostname NAME", None, "set the container hostname");
    print_help_option(
        "--tmpfs SPEC",
        None,
        "mount a tmpfs through podman (repeatable)",
    );
    println!("\nProgrammatic mode:");
    print_help_option(
        "--prompt -",
        None,
        "Feed the named agent its prompt from stdin instead of running it interactively. '-' (stdin) is the only supported value today. Requires an agent; cannot be combined with a custom `-- COMMAND`.",
    );
    print_help_option(
        "--json",
        None,
        "Machine-readable stdout instead of human status/log chatter. With --prompt: one JSON object {type:\"exit\", status, stdout, stdout_format, stderr, network, policy_error} once the agent finishes, and the agent itself is asked for JSON output when it has a spelling for it (agents.nix jsonArgs) -- its events then arrive in `stdout` as a JSON array (stdout_format \"json\") instead of a string of escaped JSON. Without --prompt (a `-- COMMAND`): one {type:\"output\", stream, line} object per output line as it happens, then a final {type:\"exit\", ...} summary -- so a long-running command still tails live.",
    );
    print_help_option(
        "--no-json",
        None,
        "Undo an earlier --json on the same command line (human-readable output again).",
    );
    print_help_option(
        "--model NAME",
        None,
        "Specify the model to use (requires --prompt)",
    );
    print_help_option(
        "--provider NAME",
        None,
        "Specify the inference provider to use (requires --prompt)",
    );
    print_help_option(
        "--session ID",
        None,
        "Resume an existing agent session (requires --prompt)",
    );
    print_help_option(
        "--fork ID",
        None,
        "Resume an existing agent session as a new one; excludes --session (requires --prompt)",
    );
    print_help_option(
        "--max-ai-credits NUMBER",
        None,
        "Cap the AI credits a --prompt run may spend; a positive integer (requires --prompt)",
    );
    // Deliberately names no agent: the help text's agent list comes from the
    // catalog, and a second copy of it here would be one more thing to drift.
    print_help_option(
        "",
        None,
        "The five above are spelled differently by each agent, so each is mapped per agent in agents.nix. An agent that declares no mapping refuses the flag rather than being handed one it would reject -- or silently misread as part of the prompt.",
    );
    print_help_option(
        "--podman-args",
        None,
        "treat all following args (until --) as podman args; use this for other options",
    );
    println!(
        "\n--podman, --ssh, --gpg and --krun each interact with the sandbox boundary
differently -- --podman in particular is a full sandbox escape; prefer
--privileged for nested containers. See the trust model:
https://datakurre.github.io/agent-sandbox/trust-model/
Full flag reference and examples: https://datakurre.github.io/agent-sandbox/usage/"
    );
}

/// Splices one launcher flag's value into the arguments the named agent spells it
/// with, as declared in `agents.nix`.
///
/// Every agent-facing flag goes through here, so an agent that declares no mapping
/// refuses the run instead of being handed a flag invented on its behalf -- the
/// spellings genuinely differ (`--resume` for claude, `--session-id` for copilot,
/// `--conversation` for antigravity), and guessing one silently changed what the
/// agent did rather than failing.
///
/// A `{}` token in the mapping is where the value goes, for a flag that wraps its
/// value rather than following it: forking a session is `--resume ID --fork-session`
/// for claude and `--session ID --fork` for opencode. Without a `{}` the value is
/// appended, which is the ordinary `--model NAME` shape.
fn agent_flag_args(
    mappings: &HashMap<String, String>,
    agent: &str,
    flag: &str,
    value: &str,
) -> Vec<String> {
    let mapping: Vec<String> = match mappings.get(agent) {
        Some(s) => match serde_json::from_str(s) {
            Ok(v) => v,
            Err(_) => fail(&format!(
                "agent-sandbox: invalid {} mapping for agent '{}' in the agent catalog.",
                flag, agent
            )),
        },
        None => Vec::new(),
    };
    if mapping.is_empty() {
        fail(&format!(
            "agent-sandbox: agent '{}' does not support the {} flag.",
            agent, flag
        ));
    }
    let placeholder = "{}";
    if mapping.iter().any(|a| a == placeholder) {
        mapping
            .into_iter()
            .map(|a| {
                if a == placeholder {
                    value.to_string()
                } else {
                    a
                }
            })
            .collect()
    } else {
        let mut out = mapping;
        out.push(value.to_string());
        out
    }
}

fn policy_path(home: &str, name: &str) -> Result<PathBuf> {
    launch::policy_path(home, name).map_err(|e| anyhow::anyhow!(e))
}

/// How the closing envelope carries the captured stdout.
///
/// An agent run with its own JSON-output flags (agents.nix `jsonArgs`, spliced in by
/// `--json`) has already produced JSON. Quoting that into a string hands the caller
/// JSON inside JSON: every brace escaped, and a second parse needed to get at what
/// the agent actually said. `Json` splices those values in as-is instead.
enum StdoutPayload {
    /// stdout as text, in a `"stdout"` string. `stdout_format` is `"text"`.
    Text,
    /// stdout parsed as a sequence of JSON values, in a `"stdout"` array -- one
    /// element per JSONL event, or a single element for an agent that prints one
    /// result object. `stdout_format` is `"json"`. Always an array, so a consumer
    /// can iterate it without knowing which of the two shapes the agent emits.
    Json,
}

impl StdoutPayload {
    fn render(&self, stdout: &str) -> (serde_json::Value, &'static str) {
        if let StdoutPayload::Json = self {
            // A StreamDeserializer reads whitespace-separated JSON values, which
            // covers both the JSONL every agent here emits and a pretty-printed
            // object split over lines.
            let parsed: Result<Vec<serde_json::Value>, _> =
                serde_json::Deserializer::from_str(stdout)
                    .into_iter::<serde_json::Value>()
                    .collect();
            // Not every failure is the agent's fault -- a crash before the first
            // event, or a warning printed onto stdout, leaves text that is not JSON.
            // Reporting it as the string it is beats dropping it.
            if let Ok(values) = parsed {
                return (serde_json::Value::Array(values), "json");
            }
        }
        (serde_json::Value::String(stdout.to_string()), "text")
    }
}

/// The single closing object of a `--json` run: `{type: "exit", status, stdout,
/// stdout_format, stderr, network, policy_error}`. Used both for the whole result of a
/// `--prompt`-buffered agent run, and for the final line of a streamed (`-- COMMAND`)
/// run -- there, `stdout`/`stderr` are empty because that text already went out as
/// `emit_json_output_line` calls while the command was running.
fn emit_json_envelope(
    status: i32,
    stdout: &str,
    payload: &StdoutPayload,
    stderr: &str,
    network: Option<serde_json::Value>,
    policy_error: Option<&str>,
) {
    let (stdout, stdout_format) = payload.render(stdout);
    let mut response = serde_json::json!({
        "type": "exit",
        "status": status,
        "stdout": stdout,
        "stdout_format": stdout_format,
        "stderr": stderr,
    });
    if let Some(net) = network {
        response["network"] = net;
    }
    if let Some(err) = policy_error {
        response["policy_error"] = serde_json::Value::String(err.to_string());
    }
    println!("{}", response);
}

/// One line of a streamed `--json` run's live output: `{type: "output", stream, line}`.
fn emit_json_output_line(stream: &str, line: &str) {
    println!(
        "{}",
        serde_json::json!({"type": "output", "stream": stream, "line": line})
    );
}

/// How the sandboxed command's stdio is handled, derived from `--json`/`--prompt`.
enum OutputMode {
    /// Neither flag: podman inherits our stdio directly, nothing is captured.
    Interactive,
    /// `--json` with `--prompt`: capture the whole run silently, emit one JSON
    /// envelope once it exits. Unchanged from the old `--programmatic` behaviour --
    /// an agent's own turn is one unit of work, not a log to tail.
    Buffered,
    /// `--json` without `--prompt` (typically a `-- COMMAND`): emit one JSON object
    /// per output line as it is produced, then a final summary object. What makes a
    /// long-running build still tail live under `--json` instead of going silent
    /// until it exits.
    Streamed,
}

/// The reader threads draining a piped child's stdout/stderr, and what `.join()`
/// hands back once they finish -- the accumulated text for `Buffered`, since nothing
/// has been printed yet; nothing for `Streamed`, whose lines already went out via
/// `emit_json_output_line` as they were read.
enum PipedOutput {
    Buffered {
        stdout: Option<std::thread::JoinHandle<Vec<u8>>>,
        stderr: Option<std::thread::JoinHandle<Vec<u8>>>,
    },
    Streamed {
        stdout: Option<std::thread::JoinHandle<()>>,
        stderr: Option<std::thread::JoinHandle<()>>,
    },
    None,
}

impl PipedOutput {
    fn join(self) -> (String, String) {
        match self {
            PipedOutput::Buffered { stdout, stderr } => {
                let out = stdout.and_then(|h| h.join().ok()).unwrap_or_default();
                let err = stderr.and_then(|h| h.join().ok()).unwrap_or_default();
                (
                    String::from_utf8_lossy(&out).into_owned(),
                    String::from_utf8_lossy(&err).into_owned(),
                )
            }
            PipedOutput::Streamed { stdout, stderr } => {
                if let Some(h) = stdout {
                    let _ = h.join();
                }
                if let Some(h) = stderr {
                    let _ = h.join();
                }
                (String::new(), String::new())
            }
            PipedOutput::None => (String::new(), String::new()),
        }
    }
}

fn spawn_buffered_reader<R: std::io::Read + Send + 'static>(
    stream: Option<R>,
) -> Option<std::thread::JoinHandle<Vec<u8>>> {
    stream.map(|mut s| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = std::io::Read::read_to_end(&mut s, &mut buf);
            buf
        })
    })
}

/// Reads complete lines as they arrive and emits each immediately as a `type:
/// "output"` JSON line. Bytes rather than `BufRead::lines()`, which yields
/// `Err(InvalidData)` on the first non-UTF-8 byte and would leave the loop with no
/// way to keep reading -- one stray byte from a build tool (a latin-1 filename, a
/// progress spinner) would silently swallow the whole rest of the run while the
/// closing envelope still reported success. `read_until` has no chunk-size ceiling
/// either, so an oversized single line (a LaTeX log line, say) is still read whole
/// rather than truncated.
fn spawn_streamed_reader<R: std::io::Read + Send + 'static>(
    stream: Option<R>,
    stream_name: &'static str,
) -> Option<std::thread::JoinHandle<()>> {
    stream.map(|s| {
        std::thread::spawn(move || {
            let mut reader = std::io::BufReader::new(s);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match std::io::BufRead::read_until(&mut reader, b'\n', &mut buf) {
                    Ok(0) => break,
                    Ok(_) => {
                        // Same trimming `lines()` does: drop the delimiter, and the
                        // `\r` of a CRLF pair with it.
                        if buf.last() == Some(&b'\n') {
                            buf.pop();
                            if buf.last() == Some(&b'\r') {
                                buf.pop();
                            }
                        }
                        emit_json_output_line(stream_name, &String::from_utf8_lossy(&buf));
                    }
                    Err(_) => break,
                }
            }
        })
    })
}

struct CleanupGuard {
    sidecar_id: String,
    sidecar_shared: String,
    sidecar_policy: String,
    sidecar_secrets: String,
    status_dir: String,
    host_port_dir: String,
    session_word: String,
    policies: Vec<String>,
    status_line: StatusLine,
    /// Suppress human status/log chatter because `--json` was requested: stdout must
    /// stay pure JSON output for a machine consumer. Independent of `--prompt`, which
    /// only controls where the agent's own prompt comes from.
    quiet: bool,
    /// `--nix`'s host-local nix-serve, spawned fresh for this session and
    /// killed here on exit (docs/architecture.md, "--nix is a binary cache").
    /// `None` when `--nix` was not passed, or its store/key/spawn
    /// preconditions were not met.
    nix_serve_child: Option<std::process::Child>,
    host_dns_relay: Option<HostDnsRelay>,
}

impl CleanupGuard {
    fn collect_network_summary(&self) -> serde_json::Value {
        if self.sidecar_shared.is_empty() {
            return serde_json::json!({
                "summary": [],
                "denied": [],
                "proposed_policy": null
            });
        }
        let log = format!("{}/connections.jsonl", self.sidecar_shared);
        let records = match File::open(&log) {
            Ok(file) => net_summary::read_records(BufReader::new(file)),
            Err(_) => Vec::new(),
        };

        let mut denied_records = Vec::new();
        let mut host_map: HashMap<String, (u64, u64, u32, Option<String>)> = HashMap::new();

        for r in &records {
            let key = agents::format_host_port(&r.host, Some(&r.port.to_string()));
            let is_deny = matches!(r.verdict.as_deref(), Some("deny") | Some("error"));
            if is_deny {
                denied_records.push(serde_json::json!({
                    "host": key,
                    "verdict": r.verdict,
                    "err": r.err,
                    "method": r.method,
                    "path": r.path,
                }));
            }
            let entry = host_map.entry(key).or_insert((0, 0, 0, r.verdict.clone()));
            entry.0 += r.up.unwrap_or(0);
            entry.1 += r.down.unwrap_or(0);
            entry.2 += 1;
            if is_deny {
                entry.3 = r.verdict.clone();
            }
        }

        let summary: Vec<serde_json::Value> = host_map
            .into_iter()
            .map(|(host, (up, down, conns, verdict))| {
                serde_json::json!({
                    "host": host,
                    "bytes_up": up,
                    "bytes_down": down,
                    "connections": conns,
                    "verdict": verdict.unwrap_or_else(|| "allow".to_string())
                })
            })
            .collect();

        let mut proposed = None;
        if !self.sidecar_policy.is_empty() {
            let read_lines = |name: &str| -> Vec<String> {
                fs::read_to_string(format!("{}/{}", self.sidecar_policy, name))
                    .map(|text| text.lines().map(str::to_string).collect())
                    .unwrap_or_default()
            };
            let active = read_lines("policy");
            let base: HashSet<String> = read_lines("policy.base").into_iter().collect();
            let baseline: HashSet<String> = read_lines("policy.baseline").into_iter().collect();
            let delta = agents::policy_delta_lines(&active, &base, &baseline);
            if !delta.is_empty() {
                if let Some(toml) = agents::format_policy_delta_as_network_toml(&active, &delta) {
                    proposed = Some(toml);
                }
            }
        }
        if proposed.is_none() && !denied_records.is_empty() {
            let mut unique_entries = Vec::new();
            for d in &denied_records {
                let host = match d.get("host").and_then(|h| h.as_str()) {
                    Some(h) => h,
                    None => continue,
                };
                let method = d.get("method").and_then(|m| m.as_str());
                let path = d.get("path").and_then(|p| p.as_str()).unwrap_or("");
                let formatted = match method {
                    Some(m) if m != "CONNECT" => {
                        let (host_part, port_part) = agents::parse_host_port(host);
                        let is_ip_or_cidr = agents::is_ip_or_cidr(&host_part);
                        let covers_ssh = port_part.as_deref().map(agents::ports_include_ssh).unwrap_or(false);
                        if is_ip_or_cidr || covers_ssh {
                            host.to_string()
                        } else if !path.is_empty() {
                            let path_with_slash = if path.starts_with('/') {
                                path.to_string()
                            } else {
                                format!("/{}", path)
                            };
                            format!("{} {}{}", m, host, path_with_slash)
                        } else {
                            format!("{} {}/**", m, host)
                        }
                    }
                    _ => host.to_string(),
                };
                if !unique_entries.contains(&formatted) {
                    unique_entries.push(formatted);
                }
            }
            if !unique_entries.is_empty() {
                let hosts_formatted = unique_entries
                    .iter()
                    .map(|h| format!("    \"{}\"", h))
                    .collect::<Vec<_>>()
                    .join(",\n");
                proposed = Some(format!(
                    "```toml agent-sandbox\n[network]\nallow = [\n{}\n]\n```\n",
                    hosts_formatted
                ));
            }
        }

        serde_json::json!({
            "summary": summary,
            "denied": denied_records,
            "proposed_policy": proposed
        })
    }
}

struct StartupInfo {
    header_printed: bool,
    quiet: bool,
}

impl StartupInfo {
    fn new(quiet: bool) -> Self {
        StartupInfo {
            header_printed: false,
            quiet,
        }
    }

    fn policy(&mut self, message: &str) {
        if self.quiet {
            return;
        }
        if !self.header_printed {
            eprintln!("agent-sandbox: startup");
            self.header_printed = true;
        }
        eprintln!("  policy: {}", message);
    }
}

struct StatusLine {
    enabled: bool,
    frame: usize,
    active: bool,
}

impl CleanupGuard {
    fn new() -> Self {
        CleanupGuard {
            sidecar_id: String::new(),
            sidecar_shared: String::new(),
            sidecar_policy: String::new(),
            sidecar_secrets: String::new(),
            status_dir: String::new(),
            host_port_dir: String::new(),
            session_word: String::new(),
            policies: Vec::new(),
            status_line: StatusLine::new(
                std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
            ),
            quiet: false,
            nix_serve_child: None,
            host_dns_relay: None,
        }
    }

    fn status(&mut self, message: &str) {
        self.status_line.active = true;
        self.status_line.render(message);
    }

    fn tick_status(&mut self, message: &str) {
        self.status_line.tick(message);
    }

    fn clear_status(&self) {
        self.status_line.clear();
    }

    fn finish_status(&self) {
        self.status_line.clear();
        self.status_line.finish();
    }

    fn run_status_command(&mut self, command: &mut ProcessCommand, message: &str) -> bool {
        let Ok(mut child) = command
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            return false;
        };

        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) => {
                    self.tick_status(message);
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(_) => return false,
            }
        }
    }

    /// Where the connection log lands, if anywhere.  Everything here runs from
    /// `Drop`, so nothing may panic or exit: the network reclaim and the
    /// directory removal still have to happen.
    fn print_live_rules(&self) {
        if self.sidecar_policy.is_empty() {
            return;
        }

        let read_lines = |name: &str| -> Vec<String> {
            fs::read_to_string(format!("{}/{}", self.sidecar_policy, name))
                .map(|text| text.lines().map(str::to_string).collect())
                .unwrap_or_default()
        };
        let active = read_lines("policy");
        let base: HashSet<String> = read_lines("policy.base").into_iter().collect();
        let baseline: HashSet<String> = read_lines("policy.baseline").into_iter().collect();
        let delta = agents::policy_delta_lines(&active, &base, &baseline);
        if delta.is_empty() {
            return;
        }
        let Some(toml) = agents::format_policy_delta_as_network_toml(&active, &delta) else {
            return;
        };

        println!("\n  live network rules added during this session:");
        if self.policies.is_empty() {
            println!(
                "  Add this TOML to AGENTS.md if these rules should persist for this project\n\
                 \x20 (for HTTP/HTTPS hosts, prefer L7 routes like \"GET domain:443/**\"):\n"
            );
        } else {
            println!(
                "  Add this TOML to AGENTS.md for this project, or merge it into a reusable policy\n\
                 \x20 (for HTTP/HTTPS hosts, prefer L7 routes like \"GET domain:443/**\"):\n"
            );
        }
        print!("{}", toml);
        println!();
    }

    fn save_log(&self, log: &str, had_failures: bool) {
        let contents = match fs::read_to_string(log) {
            Ok(c) if !c.trim().is_empty() => c,
            _ => return,
        };
        if !had_failures
            || !should_prompt_for_log(
                std::io::stdin().is_terminal(),
                std::io::stdout().is_terminal(),
            )
        {
            return;
        }

        let style = net_summary::Style::detect();
        let name = self.log_file_name();
        if !Self::prompt(&name) {
            return;
        }

        let target = env::current_dir()
            .map(|d| d.join(&name))
            .unwrap_or_else(|_| PathBuf::from(&name));
        if fs::write(&target, &contents).is_ok() {
            Self::announce(&target, style);
            return;
        }

        let fallback = PathBuf::from(format!(
            "{}/{}",
            env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_string()),
            name
        ));
        if fs::write(&fallback, &contents).is_ok() {
            println!("  (could not write to the current directory)");
            Self::announce(&fallback, style);
        } else {
            eprintln!("  could not save the connection log");
        }
    }

    /// Named after the session, so logs from several sandboxes kept in one
    /// working directory stay distinguishable.
    fn log_file_name(&self) -> String {
        let word = if self.session_word.is_empty() {
            "session"
        } else {
            &self.session_word
        };
        format!(
            "agent-sandbox-connections-{}-{}.jsonl",
            word,
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        )
    }

    fn prompt(name: &str) -> bool {
        print!("  Save the connection log to ./{}? [y/N] ", name);
        if std::io::stdout().flush().is_err() {
            return false;
        }
        let mut answer = String::new();
        if std::io::stdin().read_line(&mut answer).is_err() {
            return false;
        }
        matches!(answer.trim(), "y" | "Y" | "yes" | "Yes")
    }

    fn announce(path: &Path, style: net_summary::Style) {
        let display = path.display().to_string();
        let absolute = fs::canonicalize(path)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| display.clone());
        println!(
            "  connection log kept at {}",
            net_summary::hyperlink(&display, &absolute, style)
        );
        println!(
            "{}",
            style.dim(&format!(
                "  re-render it with:     agent-sandbox-network-summary {}",
                display
            ))
        );
        println!();
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if !self.quiet {
            self.status("closing sandbox");
        }

        // Fresh per session, killed here (docs/architecture.md, "--nix is a
        // binary cache").  Before anything else, and unconditionally on
        // either path below, since a nix-serve process outliving its sandbox
        // would keep the host's store reachable over a loopback socket nothing
        // is listening in on any more.
        if let Some(mut child) = self.nix_serve_child.take() {
            stop_nix_serve(&mut child);
        }

        if self.sidecar_id.is_empty() {
            self.host_dns_relay.take();
            // A session can have host-port sockets without ever having had a
            // proxy; those are still resources that must be removed.
            if !self.quiet {
                self.status("removing resources");
            }
            if !self.host_port_dir.is_empty() {
                let _ = fs::remove_dir_all(&self.host_port_dir);
            }
            if !self.status_dir.is_empty() {
                let _ = fs::remove_dir_all(&self.status_dir);
            }
            if !self.quiet {
                self.status_line.success("closed (resources released)");
            }
            return;
        }

        if !self.quiet {
            self.status("stopping proxy");
        }
        let _ = self.run_status_command(
            ProcessCommand::new("podman").args(["stop", "-t", "1", &self.sidecar_id]),
            "stopping proxy",
        );
        // Not --rm: a sidecar that exits before signalling readiness has to
        // stay around long enough for `podman logs` to say why.
        let _ = self.run_status_command(
            ProcessCommand::new("podman").args(["rm", "-f", &self.sidecar_id]),
            "stopping proxy",
        );
        self.host_dns_relay.take();

        if !self.sidecar_shared.is_empty() && !self.quiet {
            let log = format!("{}/connections.jsonl", self.sidecar_shared);
            let records = match File::open(&log) {
                Ok(file) => net_summary::read_records(BufReader::new(file)),
                Err(_) => Vec::new(),
            };

            // The aggregate report, not the per-record feed: a busy session has
            // hundreds of connections and what the operator wants at exit is
            // where the traffic went.
            self.clear_status();
            let had_failures = records
                .iter()
                .any(|r| matches!(r.verdict.as_deref(), Some("deny") | Some("error")));
            net_summary::process_summary(records);
            self.print_live_rules();

            // The removal below would take the per-connection timings with it,
            // and those are what distinguish "failed instantly" from "burned
            // the whole retry window".
            self.save_log(&log, had_failures);
        }

        if !self.quiet {
            self.status("removing resources");
        }
        if !self.host_port_dir.is_empty() {
            let _ = fs::remove_dir_all(&self.host_port_dir);
        }

        // podman tears a --rm container down asynchronously after `stop`
        // returns, so a single attempt here loses the race often enough to
        // leak one --internal network per session -- and each of those holds a
        // subnet from the rootless pool until `agent-sandbox ctl purge`
        // reclaims it.
        for _ in 0..20 {
            let _ = self.run_status_command(
                ProcessCommand::new("podman").args(["network", "rm", &self.sidecar_id]),
                "removing resources",
            );
            let exists = self.run_status_command(
                ProcessCommand::new("podman").args(["network", "exists", &self.sidecar_id]),
                "removing resources",
            );
            if !exists {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }

        for dir in [
            &self.sidecar_shared,
            &self.sidecar_policy,
            &self.sidecar_secrets,
            &self.status_dir,
        ] {
            if !dir.is_empty() {
                let _ = fs::remove_dir_all(dir);
            }
        }
        if !self.quiet {
            self.status_line
                .success("closed (proxy stopped, resources released)");
        }
    }
}

impl StatusLine {
    fn new(enabled: bool) -> Self {
        StatusLine {
            enabled,
            frame: 0,
            active: false,
        }
    }

    fn render(&self, message: &str) {
        if !self.enabled {
            return;
        }
        // Keep the frame sequence in sync with throbber's DEFAULT_F.
        let spinner = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        let spinner = spinner[self.frame % spinner.len()];
        eprint!("\r\x1b[2Kagent-sandbox: {} {}", spinner, message);
        let _ = std::io::stderr().flush();
    }

    fn tick(&mut self, message: &str) {
        if !self.enabled {
            return;
        }
        self.frame = self.frame.wrapping_add(1);
        self.active = true;
        self.render(message);
    }

    fn clear(&self) {
        if self.enabled && self.active {
            eprint!("\r\x1b[2K");
            let _ = std::io::stderr().flush();
        }
    }

    fn finish(&self) {
        if self.enabled && self.active {
            eprintln!();
        }
    }

    fn success(&self, message: &str) {
        if self.enabled && self.active {
            eprint!("\r\x1b[2Kagent-sandbox: ✔ {}", message);
            let _ = std::io::stderr().flush();
            eprintln!();
        }
    }
}

fn is_policy_error(message: &str) -> bool {
    let lower = message.to_lowercase();
    lower.contains("policy")
        || lower.contains("denied")
        || lower.contains("trusted.toml")
        || lower.contains("host key")
        || lower.contains("known_hosts")
        || lower.contains("secret")
}

/// For failures *before* the proxy sidecar exists.  Once it does, the launcher
/// has to unwind through a `return` instead: `process::exit` skips every
/// destructor, and the sidecar's is what stops the container and reclaims its
/// network -- a leaked one holds a subnet from the rootless pool until
/// `agent-sandbox ctl purge` takes it back.
fn fail(message: &str) -> ! {
    if JSON_OUTPUT.load(std::sync::atomic::Ordering::Relaxed) {
        let policy_err = if is_policy_error(message) {
            Some(message)
        } else {
            None
        };
        emit_json_envelope(1, "", &StdoutPayload::Text, message, None, policy_err);
    } else {
        eprintln!("{}", message);
    }
    terminate_nix_serve_process_group();
    std::process::exit(1);
}

fn should_prompt_for_log(stdin_is_terminal: bool, stdout_is_terminal: bool) -> bool {
    stdin_is_terminal && stdout_is_terminal
}

/// Same, for after: prints and hands back the exit code, so the caller's
/// `return` runs the cleanup on its way out.
fn refuse(message: &str) -> Result<i32> {
    if JSON_OUTPUT.load(std::sync::atomic::Ordering::Relaxed) {
        let policy_err = if is_policy_error(message) {
            Some(message)
        } else {
            None
        };
        emit_json_envelope(1, "", &StdoutPayload::Text, message, None, policy_err);
    } else {
        eprintln!("{}", message);
    }
    Ok(1)
}

fn main() -> Result<()> {
    // `run` owns the cleanup guard; exiting here is safe because it has
    // already been dropped.
    let code = run()?;
    std::process::exit(exit_status(
        code,
        SHUTDOWN_SIGNAL.load(std::sync::atomic::Ordering::SeqCst),
    ))
}

fn run() -> Result<i32> {
    let mut want_ssh = false;
    let mut want_git = false;
    let mut want_gpg = false;
    let mut want_gpg_private = false;
    let mut want_devenv = false;
    let mut want_nix = false;
    let mut want_podman = false;
    let mut want_workspace = false;
    // Auto-detected; an explicit --selinux/--no-selinux wins.
    let mut want_selinux: Option<bool> = None;
    let mut want_ports = false;
    let mut want_ports_any_interface = false;
    let mut want_shared_network = false;
    // `--prompt -`: feed the named agent its prompt from stdin (requires an agent).
    let mut want_prompt_stdin = false;
    // `--json`: machine-readable stdout. Orthogonal to want_prompt_stdin -- see JSON_OUTPUT.
    let mut want_json = false;
    // Set once the agent has actually been handed its own JSON-output flags, which
    // is what lets the envelope embed its stdout as JSON instead of quoting it.
    let mut agent_emits_json = false;
    let mut want_model: Option<String> = None;
    let mut want_session: Option<String> = None;
    let mut want_fork: Option<String> = None;
    let mut want_provider: Option<String> = None;
    let mut want_max_ai_credits: Option<String> = None;
    let mut want_host_ports: Vec<HostPort> = Vec::new();
    // `--browser`, and the session names it was narrowed to (empty = all).
    let mut want_browser = false;
    let mut want_browser_names: Vec<String> = Vec::new();
    let mut want_mounts = false;
    let mut use_agents_md = true;
    let mut config_files: Vec<PathBuf> = Vec::new();
    let mut want_agent_mounts_mode = AgentMountsMode::Auto;
    let skill_names = launch::parse_skill_catalog(
        env::var("AGENT_SANDBOX_SKILL_CATALOG").ok().as_deref(),
    );
    let skill_list = skill_names.join(" ");
    let mut cli_skills_ops: Vec<launch::SkillsOp> = Vec::new();
    let mut cli_skills_allowlist_active = false;
    let mut want_proxy = false;
    let mut use_agents_network = false;
    let mut policies: Vec<String> = Vec::new();
    let mut policy_enabled = true;
    let mut want_secrets = false;
    let mut want_krun = false;
    let mut want_privileged = false;
    let mut want_help = false;
    let mut krun_ram_mib = String::new();
    let mut krun_cpus = String::new();
    let mut requested_name: Option<String> = None;
    let mut agent = String::new();
    let mut cmd_args: Vec<String> = Vec::new();
    let mut podman_args: Vec<String> = Vec::new();
    let mut env_args: Vec<String> = Vec::new();
    let mut mounts: Vec<String> = Vec::new();
    let mut declared_mounts: Vec<String> = Vec::new();
    let mut sidecar_extra_mounts: Vec<String> = Vec::new();
    let mut sidecar_extra_env: Vec<String> = Vec::new();
    let mut publish_args: Vec<String> = Vec::new();
    let mut published: Vec<String> = Vec::new();

    let krun_runtime =
        env::var("AGENT_SANDBOX_KRUN_RUNTIME").unwrap_or_else(|_| "krun".to_string());
    // Only reached when the nix launcher wrapper did not export
    // AGENT_SANDBOX_AGENT_SPECS -- i.e. someone running the raw binary. It is a hand
    // copy of agents.nix and has drifted from it before; keep the two in step when an
    // agent's command, prompt arguments or JSON-output arguments change. The
    // stateFileSeeds column (the second to last) is empty for every agent because no
    // agent in the catalog seeds one today; a stateFiles entry with no seed is written
    // as "{}", here as in the nix path.
    let default_agent_specs = "opencode\t[\"opencode\"]\t[\".local/share/opencode\",\".config/opencode\",\".cache/opencode\"]\t[]\t[\"run\"]\t[\"--model\"]\t[]\t[\"--session\"]\t[\"--session\",\"{}\",\"--fork\"]\t[]\t{}\t[\"--format\",\"json\"]\nclaude\t[\"claude\"]\t[\".claude\"]\t[\".claude.json\"]\t[\"-p\",\"-\"]\t[\"--model\"]\t[]\t[\"--resume\"]\t[\"--resume\",\"{}\",\"--fork-session\"]\t[]\t{}\t[\"--output-format\",\"json\"]\ncopilot\t[\"copilot\"]\t[\".copilot\"]\t[]\t[\"-s\"]\t[\"--model\"]\t[]\t[\"--session-id\"]\t[]\t[]\t{}\t[\"--output-format\",\"json\"]\nantigravity\t[\"agy\"]\t[\".local/share/antigravity-cli\",\".config/antigravity-cli\",\".cache/antigravity-cli\",\".gemini/antigravity-cli\",\".gemini/config/projects\"]\t[\".gemini/config/config.json\",\".gemini/config/mcp_config.json\"]\t[\"--prompt\",\"-\"]\t[\"--model\"]\t[]\t[\"--conversation\"]\t[]\t[]\t{}\t[\"--output-format\",\"json\"]\ncodex\t[\"codex\"]\t[\".codex\"]\t[]\t[\"exec\",\"-\"]\t[\"--model\"]\t[]\t[]\t[]\t[]\t{}\t[\"--json\"]\npi\t[\"pi\"]\t[\".pi\",\".local/share/pi\",\".config/pi\",\".cache/pi\"]\t[]\t[\"-p\"]\t[\"--model\"]\t[]\t[\"--session\"]\t[\"--fork\"]\t[\"--provider\"]\t{}\t[\"--mode\",\"json\"]".to_string();
    let agent_specs_str = env::var("AGENT_SANDBOX_AGENT_SPECS").unwrap_or(default_agent_specs);

    let mut agent_names = Vec::new();
    let mut agent_cmd_json = HashMap::new();
    let mut agent_state_json = HashMap::new();
    let mut agent_state_files_json = HashMap::new();
    let mut agent_prompt_args_json = HashMap::new();
    let mut agent_model_arg_json = HashMap::new();
    let mut agent_credit_limit_arg_json = HashMap::new();
    let mut agent_session_arg_json = HashMap::new();
    let mut agent_fork_arg_json = HashMap::new();
    let mut agent_provider_arg_json = HashMap::new();
    let mut agent_state_file_seeds_json = HashMap::new();
    let mut agent_json_args_json = HashMap::new();

    for line in agent_specs_str.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 4 {
            let name = parts[0].to_string();
            if name.is_empty() {
                continue;
            }
            agent_names.push(name.clone());
            agent_cmd_json.insert(name.clone(), parts[1].to_string());
            agent_state_json.insert(name.clone(), parts[2].to_string());
            agent_state_files_json.insert(name.clone(), parts[3].to_string());
            if parts.len() >= 5 {
                agent_prompt_args_json.insert(name.clone(), parts[4].to_string());
            }
            if parts.len() >= 6 {
                agent_model_arg_json.insert(name.clone(), parts[5].to_string());
            }
            if parts.len() >= 7 {
                agent_credit_limit_arg_json.insert(name.clone(), parts[6].to_string());
            }
            if parts.len() >= 8 {
                agent_session_arg_json.insert(name.clone(), parts[7].to_string());
            }
            if parts.len() >= 9 {
                agent_fork_arg_json.insert(name.clone(), parts[8].to_string());
            }
            if parts.len() >= 10 {
                agent_provider_arg_json.insert(name.clone(), parts[9].to_string());
            }
            if parts.len() >= 11 {
                agent_state_file_seeds_json.insert(name.clone(), parts[10].to_string());
            }
            if parts.len() >= 12 {
                agent_json_args_json.insert(name.clone(), parts[11].to_string());
            }
        }
    }
    let agent_list = agent_names.join(" ");

    let args: Vec<String> = env::args().skip(1).collect();

    // Subcommand routing for ctl
    let argv0 = env::args().next().unwrap_or_default();
    let is_ctl_bin = argv0.ends_with("agent-sandbox-ctl");

    if is_ctl_bin || !args.is_empty() {
        let ctl_subcommands = [
            "load", "list", "status", "policy", "proxy", "net", "logs", "log", "attach", "mount",
            "mounts", "relay", "tui", "purge", "browser",
        ];
        let mut run_ctl = false;
        let mut parse_args = vec!["agent-sandbox".to_string()];

        if is_ctl_bin {
            run_ctl = true;
            if args.is_empty() {
                parse_args.push("--help".to_string());
            } else {
                parse_args.extend(args.iter().cloned());
            }
        } else {
            let dash_dash_idx = args.iter().position(|a| a == "--");
            let pre_dash = match dash_dash_idx {
                Some(i) => &args[..i],
                None => &args[..],
            };

            let mut i = 0;
            while i < pre_dash.len() {
                match pre_dash[i].as_str() {
                    "--name"
                    | "--prompt"
                    | "--model"
                    | "--provider"
                    | "--session"
                    | "--fork"
                    | "--max-ai-credits"
                    | "--krun-memory"
                    | "--krun-cpus"
                    | "-e"
                    | "--env"
                    | "-v"
                    | "--volume"
                    | "--mount"
                    | "-p"
                    | "--publish"
                    | "--add-host"
                    | "--env-file"
                    | "--hostname"
                    | "--tmpfs"
                    | "--host-loopback-port"
                    | "--policy" => {
                        i += 2;
                    }
                    "--config" => {
                        i += 2;
                    }
                    _ => {
                        if pre_dash[i] == "ctl" {
                            run_ctl = true;
                            if i + 1 == args.len() {
                                parse_args.push("--help".to_string());
                            } else {
                                parse_args.extend(args.iter().skip(i + 1).cloned());
                            }
                            break;
                        }
                        if ctl_subcommands.contains(&pre_dash[i].as_str())
                            && !agent_cmd_json.contains_key(&pre_dash[i])
                        {
                            run_ctl = true;
                            parse_args.extend(args.iter().skip(i).cloned());
                            break;
                        }
                        if agent_cmd_json.contains_key(&pre_dash[i]) {
                            break;
                        }
                        i += 1;
                    }
                }
            }
        }

        if run_ctl {
            let cli = match CtlCli::try_parse_from(parse_args) {
                Ok(c) => c,
                Err(e) => e.exit(),
            };

            match cli.command {
                CtlCommands::Load(a) => ctl::load::run(a)?,
                CtlCommands::List(a) => ctl::list::run(a)?,
                CtlCommands::Status(a) => ctl::status::run(a)?,
                CtlCommands::Policy(a) => ctl::proxy::run(a)?,
                CtlCommands::Browser(a) => ctl::browser::run(a)?,
                CtlCommands::Net(a) => ctl::net::run(a)?,
                CtlCommands::Logs(a) => ctl::logs::run(a)?,
                CtlCommands::Attach(a) => ctl::attach::run(a)?,
                CtlCommands::Mount(a) => ctl::mount::run(a)?,
                CtlCommands::Relay(a) => ctl::relay::run(a)?,
                CtlCommands::Tui(a) => ctl::tui::run(a)?,
                CtlCommands::Purge(a) => ctl::purge::run(a)?,
            }
            return Ok(0);
        }
    }

    let mut i = 0;
    let mut parsing_podman = false;

    while i < args.len() {
        let arg = &args[i];
        if parsing_podman {
            if arg == "--" {
                i += 1;
                cmd_args.extend(args[i..].iter().cloned());
                break;
            } else {
                podman_args.push(arg.clone());
                i += 1;
                continue;
            }
        }

        if agent_cmd_json.contains_key(arg) {
            agent = arg.clone();
            i += 1;
            continue;
        }

        match arg.as_str() {
            "-h" | "--help" | "help" => want_help = true,
            "--prompt" => {
                if i + 1 < args.len() {
                    let value = args[i + 1].clone();
                    if value != "-" {
                        fail("agent-sandbox: --prompt only supports '-' (read the prompt from stdin) today.");
                    }
                    want_prompt_stdin = true;
                    i += 1;
                } else {
                    fail("agent-sandbox: --prompt requires a value");
                }
            }
            "--json" => {
                want_json = true;
                JSON_OUTPUT.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            "--no-json" => {
                want_json = false;
                JSON_OUTPUT.store(false, std::sync::atomic::Ordering::Relaxed);
            }
            "--model" => {
                if i + 1 < args.len() {
                    if args[i + 1].is_empty() {
                        fail("agent-sandbox: --model requires a value");
                    }
                    want_model = Some(args[i + 1].clone());
                    i += 1;
                } else {
                    fail("agent-sandbox: --model requires a value");
                }
            }
            "--provider" => {
                if i + 1 < args.len() {
                    if args[i + 1].is_empty() {
                        fail("agent-sandbox: --provider requires a value");
                    }
                    want_provider = Some(args[i + 1].clone());
                    i += 1;
                } else {
                    fail("agent-sandbox: --provider requires a value");
                }
            }
            "--session" => {
                if i + 1 < args.len() {
                    if args[i + 1].is_empty() {
                        fail("agent-sandbox: --session requires a value");
                    }
                    want_session = Some(args[i + 1].clone());
                    i += 1;
                } else {
                    fail("agent-sandbox: --session requires a value");
                }
            }
            "--fork" => {
                if i + 1 < args.len() {
                    if args[i + 1].is_empty() {
                        fail("agent-sandbox: --fork requires a value");
                    }
                    want_fork = Some(args[i + 1].clone());
                    i += 1;
                } else {
                    fail("agent-sandbox: --fork requires a value");
                }
            }
            "--max-ai-credits" => {
                if i + 1 < args.len() {
                    if args[i + 1].is_empty() {
                        fail("agent-sandbox: --max-ai-credits requires a value");
                    }
                    want_max_ai_credits = Some(args[i + 1].clone());
                    i += 1;
                } else {
                    fail("agent-sandbox: --max-ai-credits requires a value");
                }
            }
            "--ssh" => want_ssh = true,
            "--no-ssh" => want_ssh = false,
            "--git" => want_git = true,
            "--no-git" => want_git = false,
            "--gpg" => want_gpg = true,
            "--no-gpg" => want_gpg = false,
            "--gpg-private" => want_gpg_private = true,
            "--no-gpg-private" => want_gpg_private = false,
            "--devenv" => want_devenv = true,
            "--no-devenv" => want_devenv = false,
            "--nix" => want_nix = true,
            "--no-nix" => want_nix = false,
            "--podman" => want_podman = true,
            "--no-podman" => want_podman = false,
            "--workspace" => want_workspace = true,
            "--no-workspace" => want_workspace = false,
            "--selinux" => want_selinux = Some(true),
            "--no-selinux" => want_selinux = Some(false),
            "--ports" => want_ports = true,
            "--no-ports" => want_ports = false,
            "--ports-any-interface" => want_ports_any_interface = true,
            "--shared-network" => want_shared_network = true,
            "--no-shared-network" => want_shared_network = false,
            "--no-host-loopback-port" => want_host_ports.clear(),
            "--browser" => want_browser = true,
            "--no-browser" => {
                want_browser = false;
                want_browser_names.clear();
            }
            "--mounts" => want_mounts = true,
            "--no-mounts" => want_mounts = false,
            "--no-agents-md" => use_agents_md = false,
            "--agent-mounts" => want_agent_mounts_mode = AgentMountsMode::All,
            "--no-agent-mounts" => want_agent_mounts_mode = AgentMountsMode::None,
            "--skills" => {
                cli_skills_ops.push(launch::SkillsOp::EnableAll);
                cli_skills_allowlist_active = false;
            }
            "--no-skills" => {
                cli_skills_ops.push(launch::SkillsOp::DisableAll);
                cli_skills_allowlist_active = true;
            }
            "--proxy" => {
                want_proxy = true;
                use_agents_network = true;
            }
            "--no-proxy" => {
                want_proxy = false;
                use_agents_network = false;
            }
            "--no-policy" => {
                policies.clear();
                policy_enabled = false;
            }
            "--secrets" => want_secrets = true,
            "--no-secrets" => want_secrets = false,
            "--krun" => want_krun = true,
            "--no-krun" => want_krun = false,
            "--podman-args" => parsing_podman = true,
            "--privileged" => want_privileged = true,
            "--name" => {
                i += 1;
                if i >= args.len() {
                    fail("agent-sandbox: --name needs a name");
                }
                let name = args[i].clone();
                if let Err(e) = launch::valid_session_name(&name) {
                    fail(&format!("agent-sandbox: --name: {}", e));
                }
                requested_name = Some(name);
            }
            "--" => {
                i += 1;
                cmd_args.extend(args[i..].iter().cloned());
                break;
            }
            _ => {
                if let Some(v) = arg.strip_prefix("--prompt=") {
                    if v != "-" {
                        fail("agent-sandbox: --prompt only supports '-' (read the prompt from stdin) today.");
                    }
                    want_prompt_stdin = true;
                } else if let Some(v) = arg.strip_prefix("--model=") {
                    if v.is_empty() {
                        fail("agent-sandbox: --model requires a value");
                    }
                    want_model = Some(v.to_string());
                } else if let Some(v) = arg.strip_prefix("--provider=") {
                    if v.is_empty() {
                        fail("agent-sandbox: --provider requires a value");
                    }
                    want_provider = Some(v.to_string());
                } else if let Some(v) = arg.strip_prefix("--session=") {
                    if v.is_empty() {
                        fail("agent-sandbox: --session requires a value");
                    }
                    want_session = Some(v.to_string());
                } else if let Some(v) = arg.strip_prefix("--fork=") {
                    if v.is_empty() {
                        fail("agent-sandbox: --fork requires a value");
                    }
                    want_fork = Some(v.to_string());
                } else if let Some(v) = arg.strip_prefix("--max-ai-credits=") {
                    if v.is_empty() {
                        fail("agent-sandbox: --max-ai-credits requires a value");
                    }
                    want_max_ai_credits = Some(v.to_string());
                } else if let Some(list) = arg.strip_prefix("--agent-mounts=") {
                    let list_vec: Vec<String> = list.split(',').map(|s| s.to_string()).collect();
                    for a in &list_vec {
                        if !agent_cmd_json.contains_key(a) {
                            fail(&format!(
                                "agent-sandbox: --agent-mounts: unknown agent '{}' (valid: {})",
                                a, agent_list
                            ));
                        }
                    }
                    want_agent_mounts_mode = AgentMountsMode::List(list_vec);
                } else if let Some(list) = arg.strip_prefix("--skills=") {
                    let parsed = match launch::parse_skills_list("--skills", list, &skill_names) {
                        Ok(names) => names,
                        Err(e) => fail(&e),
                    };
                    if cli_skills_allowlist_active {
                        cli_skills_ops.push(launch::SkillsOp::AddEnabled(parsed));
                    } else {
                        cli_skills_ops.push(launch::SkillsOp::SetEnabled(parsed));
                        cli_skills_allowlist_active = true;
                    }
                } else if let Some(list) = arg.strip_prefix("--no-skills=") {
                    let parsed = match launch::parse_skills_list("--no-skills", list, &skill_names)
                    {
                        Ok(names) => names,
                        Err(e) => fail(&e),
                    };
                    cli_skills_ops.push(launch::SkillsOp::Disable(parsed));
                } else if arg == "--host-loopback-port" || arg.starts_with("--host-loopback-port=")
                {
                    let value = match arg.strip_prefix("--host-loopback-port=") {
                        Some(v) => v.to_string(),
                        None => {
                            i += 1;
                            if i >= args.len() {
                                fail("agent-sandbox: --host-loopback-port needs an argument (PORT, or HOST:SANDBOX)");
                            }
                            args[i].clone()
                        }
                    };
                    match parse_host_loopback_ports(&value) {
                        Ok(ports) => want_host_ports.extend(ports),
                        Err(e) => fail(&e),
                    }
                } else if let Some(v) = arg.strip_prefix("--browser=") {
                    want_browser = true;
                    want_browser_names
                        .extend(v.split(',').filter(|s| !s.is_empty()).map(str::to_string));
                } else if let Some(v) = arg.strip_prefix("--name=") {
                    if let Err(e) = launch::valid_session_name(v) {
                        fail(&format!("agent-sandbox: --name: {}", e));
                    }
                    requested_name = Some(v.to_string());
                } else if arg == "--policy" || arg.starts_with("--policy=") {
                    policy_enabled = true;
                    let value = match arg.strip_prefix("--policy=") {
                        Some(v) => v.to_string(),
                        None => {
                            i += 1;
                            if i >= args.len() || args[i].starts_with('-') {
                                fail("agent-sandbox: --policy needs a policy name");
                            }
                            args[i].clone()
                        }
                    };
                    // Unlike the old --proxy-profile, selecting a policy does
                    // not itself turn the proxy on: --policy without --proxy
                    // is refused below, once the whole command line is read.
                    policies.push(value);
                } else if arg == "--config" || arg.starts_with("--config=") {
                    let value = match arg.strip_prefix("--config=") {
                        Some(v) => v.to_string(),
                        None => {
                            i += 1;
                            if i >= args.len() {
                                fail("agent-sandbox: --config needs a TOML file path");
                            }
                            args[i].clone()
                        }
                    };
                    if value.is_empty() {
                        fail("agent-sandbox: --config needs a TOML file path");
                    }
                    config_files.push(PathBuf::from(value));
                } else if arg == "--krun-memory" {
                    i += 1;
                    if i >= args.len() {
                        fail("agent-sandbox: --krun-memory needs an argument");
                    }
                    krun_ram_mib = args[i].clone();
                } else if let Some(v) = arg.strip_prefix("--krun-memory=") {
                    krun_ram_mib = v.to_string();
                } else if arg == "--krun-cpus" {
                    i += 1;
                    if i >= args.len() {
                        fail("agent-sandbox: --krun-cpus needs an argument");
                    }
                    krun_cpus = args[i].clone();
                } else if let Some(v) = arg.strip_prefix("--krun-cpus=") {
                    krun_cpus = v.to_string();
                } else if arg == "-e" || arg == "--env" {
                    i += 1;
                    if i >= args.len() {
                        fail("agent-sandbox: -e/--env needs an argument");
                    }
                    env_args.push("-e".to_string());
                    env_args.push(args[i].clone());
                } else if let Some(v) = arg.strip_prefix("--env=") {
                    env_args.push("-e".to_string());
                    env_args.push(v.to_string());
                } else if arg == "-v"
                    || arg == "--volume"
                    || arg == "--mount"
                    || arg == "-p"
                    || arg == "--publish"
                    || arg == "--add-host"
                    || arg == "--env-file"
                    || arg == "--hostname"
                    || arg == "--tmpfs"
                {
                    let flag = match arg.as_str() {
                        "-v" | "--volume" => "-v",
                        "--mount" => "--mount",
                        "-p" | "--publish" => "-p",
                        "--add-host" => "--add-host",
                        "--env-file" => "--env-file",
                        "--hostname" => "--hostname",
                        "--tmpfs" => "--tmpfs",
                        _ => unreachable!(),
                    };
                    i += 1;
                    if i >= args.len() {
                        fail(&format!("agent-sandbox: {} needs an argument", arg));
                    }
                    podman_args.push(flag.to_string());
                    podman_args.push(args[i].clone());
                } else if let Some(v) = arg.strip_prefix("--volume=") {
                    podman_args.extend(["-v".to_string(), v.to_string()]);
                } else if let Some(v) = arg.strip_prefix("--mount=") {
                    podman_args.extend(["--mount".to_string(), v.to_string()]);
                } else if let Some(v) = arg.strip_prefix("--publish=") {
                    podman_args.extend(["-p".to_string(), v.to_string()]);
                } else if let Some(v) = arg.strip_prefix("--add-host=") {
                    podman_args.extend(["--add-host".to_string(), v.to_string()]);
                } else if let Some(v) = arg.strip_prefix("--env-file=") {
                    podman_args.extend(["--env-file".to_string(), v.to_string()]);
                } else if let Some(v) = arg.strip_prefix("--hostname=") {
                    podman_args.extend(["--hostname".to_string(), v.to_string()]);
                } else if let Some(v) = arg.strip_prefix("--tmpfs=") {
                    podman_args.extend(["--tmpfs".to_string(), v.to_string()]);
                } else if let Some(v) = arg.strip_prefix("-v").filter(|v| !v.is_empty()) {
                    podman_args.extend(["-v".to_string(), v.to_string()]);
                } else if let Some(v) = arg.strip_prefix("-p").filter(|v| !v.is_empty()) {
                    podman_args.extend(["-p".to_string(), v.to_string()]);
                } else if arg == "--port" || arg.starts_with("--port=") {
                    fail("agent-sandbox: '--port' was removed. Declare a [ports] block in AGENTS.md and pass --ports,\n               or publish directly with: --podman-args -p HOST:CONTAINER --");
                } else if arg == "--proxy-train" || arg.starts_with("--proxy-train=") {
                    fail("agent-sandbox: '--proxy-train' was removed. Run with --proxy and watch denied\n               requests in 'agent-sandbox ctl tui'.");
                } else if let Some(v) = arg.strip_prefix("-e") {
                    env_args.push("-e".to_string());
                    env_args.push(v.to_string());
                } else if arg.starts_with("--") {
                    fail(&format!(
                        "agent-sandbox: '{}' is not an agent-sandbox flag.",
                        arg
                    ));
                } else {
                    fail(&format!("agent-sandbox: unexpected argument '{}'.", arg));
                }
            }
        }
        i += 1;
    }

    let explicit_selinux = want_selinux;
    let want_selinux = want_selinux.unwrap_or_else(selinux_is_enforcing);

    if want_help {
        let want_skills = !launch::resolve_skills(&skill_names, &cli_skills_ops).is_empty();
        print_usage(
            &agent_list,
            &skill_list,
            want_workspace,
            want_ssh,
            want_git,
            want_gpg,
            want_gpg_private,
            want_devenv,
            want_nix,
            want_podman,
            want_selinux,
            want_proxy,
            want_secrets,
            want_krun,
            want_ports,
            want_shared_network,
            !want_host_ports.is_empty(),
            want_browser,
            want_mounts,
            &want_agent_mounts_mode,
            want_skills,
        );
        std::process::exit(0);
    }

    if want_privileged {
        podman_args.push("--privileged".to_string());
    }

    // A published port is ingress and does not by itself defeat an egress
    // policy -- podman forwards into the proxy's --internal network without
    // giving the sandbox a route out of it.  What decides is the bind address:
    // loopback is this machine, anything wider is a channel the proxy never
    // sees.  A raw -p is refused under --proxy because this launcher never
    // parses it and so cannot tell the two apart; a declared [ports] entry is
    // checked on its bind once that block has been parsed.  Host networking is
    // refused outright -- it is not publishing, it is the host's whole stack.
    if want_proxy {
        let mut idx = 0;
        while idx < podman_args.len() {
            let arg = &podman_args[idx];
            if arg == "--network=host" || arg == "--net=host" {
                fail("agent-sandbox: hard failure: --proxy cannot be combined with host networking via podman-args");
            }
            if (arg == "--network" || arg == "--net")
                && idx + 1 < podman_args.len()
                && podman_args[idx + 1] == "host"
            {
                fail("agent-sandbox: hard failure: --proxy cannot be combined with host networking via podman-args");
            }
            if arg == "-p"
                || arg == "--publish"
                || arg.starts_with("-p=")
                || arg.starts_with("--publish=")
            {
                fail("agent-sandbox: --proxy cannot be combined with a raw -p.\n               The launcher does not parse it, so it cannot tell a loopback\n               bind from one the whole network can pull from, and only the\n               first is compatible with an egress policy.\n               Declare the port in AGENTS.md and pass --ports instead.");
            }
            idx += 1;
        }
    }

    // --shared-network chooses the network mode itself, and would reach podman
    // as a second --network beside the operator's.  Podman can only report that
    // contradiction in its own words, long after the launcher had a chance to
    // say which flag to drop.  Nothing else here does: --host-loopback-port is a
    // mounted socket, so it composes with any --network the operator writes.
    if want_shared_network {
        for arg in &podman_args {
            if arg == "--network"
                || arg == "--net"
                || arg.starts_with("--network=")
                || arg.starts_with("--net=")
            {
                fail(
                    "agent-sandbox: --shared-network cannot be combined with a --network of your\n               own.  It is a --network spec itself, and podman takes only one.\n               Drop --shared-network, or write the whole spec by hand.",
                );
            }
        }
    }

    // `--browser` is the whole browser handshake in one flag: it finds the
    // browsers `agent-sandbox browser` is running, maps each of their CDP ports,
    // and tells the entrypoint which is which.  Resolved here, after parsing, so
    // an explicit --host-loopback-port composes with it and --no-browser can
    // still cancel it.
    if want_browser {
        let running = ctl::browser::running_instances();
        let selected: Vec<_> = if want_browser_names.is_empty() {
            running
        } else {
            for name in &want_browser_names {
                if !running.iter().any(|i| &i.name == name) {
                    fail(&format!(
                        "agent-sandbox: --browser: no running browser named '{}'.\n               Start one with: agent-sandbox browser --name {}",
                        name, name
                    ));
                }
            }
            running
                .into_iter()
                .filter(|i| want_browser_names.contains(&i.name))
                .collect()
        };

        if selected.is_empty() {
            fail(
                "agent-sandbox: --browser: no browser is running.\n               Start one first: agent-sandbox browser\n               (it cannot be attached later -- the channel is set at launch.)",
            );
        }

        let attached = attach_browsers(&selected, &mut want_host_ports);
        env_args.push("-e".to_string());
        env_args.push(format!(
            "AGENT_SANDBOX_BROWSER_CDP_PORT={}",
            ctl::browser::cdp_port_env(&attached)
        ));
        eprintln!(
            "agent-sandbox: --browser: {}",
            selected
                .iter()
                .zip(&attached)
                .map(|(inst, (_, inside))| if *inside == inst.cdp_port {
                    format!("{} on {}", inst.name, inst.cdp_port)
                } else {
                    format!("{} on {} (sandbox {})", inst.name, inst.cdp_port, inside)
                })
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    // Two mappings landing on one sandbox port would leave whichever socat lost
    // the bind race silently missing, so the collision is named here instead.
    let mut seen_sandbox_ports = HashSet::new();
    for hp in &want_host_ports {
        if !seen_sandbox_ports.insert(hp.sandbox) {
            fail(&format!(
                "agent-sandbox: --host-loopback-port: {} is mapped twice on the sandbox side.\n               Give one of them a different sandbox port, as in HOST:SANDBOX.",
                hp.sandbox
            ));
        }
    }

    if want_secrets && !want_proxy {
        fail("agent-sandbox: --secrets needs --proxy: the proxy is what injects them.");
    }

    if want_krun {
        if want_podman {
            fail("agent-sandbox: --krun cannot be combined with --podman.");
        }
        // The bridge needs the host to dial a unix socket the guest listens on
        // over virtiofs, and a krun guest's never reaches the host (measured:
        // the guest accepts a client and no host connection ever arrives).
        if !want_host_ports.is_empty() {
            fail("agent-sandbox: --host-loopback-port (and --browser) cannot be used with --krun: the bridge's sockets do not cross virtiofs.");
        }
        // Accepted rather than refused, but neither is verified against a
        // guest: --krun already runs the sandbox with SELinux labeling
        // disabled (the kernel refuses a domain transition once libkrun has
        // spawned the VM's threads), and nested podman inside the guest does
        // not work out of the box.  See docs/trust-model.md.
        if want_privileged {
            eprintln!("agent-sandbox: warning: --privileged is unverified under --krun;");
            eprintln!("               nested podman does not work in the guest out of the box.");
        }
        if explicit_selinux == Some(true) {
            eprintln!("agent-sandbox: warning: --selinux under --krun relabels the bind mounts,");
            eprintln!("               but the sandbox process itself runs with label=disable.");
        }
        if krun_ram_mib.is_empty() {
            krun_ram_mib = "4096".to_string();
        } else {
            match krun_ram_mib.parse::<u32>() {
                Ok(ram) if ram > 128 => {}
                _ => fail(
                    "agent-sandbox: --krun-memory needs a whole number of MiB greater than 128.",
                ),
            }
        }

        if !krun_cpus.is_empty() {
            match krun_cpus.parse::<u32>() {
                Ok(cpus) if (1..=16).contains(&cpus) => {}
                _ => fail("agent-sandbox: --krun-cpus needs a whole number between 1 and 16."),
            }
        }
    }

    let has_custom_command = !cmd_args.is_empty();
    if want_prompt_stdin && has_custom_command {
        fail("agent-sandbox: --prompt cannot be combined with a custom command after '--'.");
    }
    // `--fork ID` already resumes ID; handing the agent both spellings would
    // leave it to pick one, and the agents disagree on which.
    if want_session.is_some() && want_fork.is_some() {
        fail("agent-sandbox: --session and --fork are mutually exclusive; --fork already resumes the session.");
    }

    if cmd_args.is_empty() {
        if agent.is_empty() {
            cmd_args.push("bash".to_string());
        } else if let Some(command_json) = agent_cmd_json.get(&agent) {
            cmd_args = serde_json::from_str(command_json).unwrap_or_else(|_| {
                fail(&format!(
                    "agent-sandbox: malformed command specification for agent '{}'",
                    agent
                ))
            });
        }
    }

    if want_prompt_stdin {
        if agent.is_empty() {
            fail("agent-sandbox: --prompt requires an agent to be specified.");
        }
        let prog_args: Vec<String> = match agent_prompt_args_json.get(&agent) {
            Some(s) => match serde_json::from_str(s) {
                Ok(v) => v,
                Err(_) => fail(&format!(
                    "agent-sandbox: invalid prompt args for agent '{}'",
                    agent
                )),
            },
            None => Vec::new(),
        };
        if prog_args.is_empty() {
            fail(&format!(
                "agent-sandbox: agent '{}' does not support --prompt (stdin) execution.",
                agent
            ));
        }
        cmd_args.extend(prog_args);

        // `--json` is a statement about *this run's* stdout, so it reaches the agent
        // too: an agent that can emit JSON is told to, and its output then goes into
        // the closing envelope as JSON rather than as a string of escaped JSON. An
        // agent with no jsonArgs is left in its default output mode -- unlike the
        // value-taking flags, there is nothing the user asked for to refuse here.
        if want_json {
            let json_args: Vec<String> = match agent_json_args_json.get(&agent) {
                Some(s) => match serde_json::from_str(s) {
                    Ok(v) => v,
                    Err(_) => fail(&format!(
                        "agent-sandbox: invalid json args for agent '{}'",
                        agent
                    )),
                },
                None => Vec::new(),
            };
            agent_emits_json = !json_args.is_empty();
            cmd_args.extend(json_args);
        }

        if let Some(model) = want_model {
            cmd_args.extend(agent_flag_args(
                &agent_model_arg_json,
                &agent,
                "--model",
                &model,
            ));
        }

        if let Some(limit) = want_max_ai_credits {
            match limit.parse::<u32>() {
                Ok(n) if n > 0 => {}
                _ => fail("agent-sandbox: --max-ai-credits must be a positive integer."),
            }
            cmd_args.extend(agent_flag_args(
                &agent_credit_limit_arg_json,
                &agent,
                "--max-ai-credits",
                &limit,
            ));
        }
        if let Some(session) = want_session {
            cmd_args.extend(agent_flag_args(
                &agent_session_arg_json,
                &agent,
                "--session",
                &session,
            ));
        }
        if let Some(fork) = want_fork {
            cmd_args.extend(agent_flag_args(
                &agent_fork_arg_json,
                &agent,
                "--fork",
                &fork,
            ));
        }
        if let Some(provider) = want_provider {
            cmd_args.extend(agent_flag_args(
                &agent_provider_arg_json,
                &agent,
                "--provider",
                &provider,
            ));
        }
    } else {
        if want_model.is_some() {
            fail("agent-sandbox: --model requires --prompt to be specified.");
        }
        if want_session.is_some() {
            fail("agent-sandbox: --session requires --prompt to be specified.");
        }
        if want_fork.is_some() {
            fail("agent-sandbox: --fork requires --prompt to be specified.");
        }
        if want_provider.is_some() {
            fail("agent-sandbox: --provider requires --prompt to be specified.");
        }
        if want_max_ai_credits.is_some() {
            fail("agent-sandbox: --max-ai-credits requires --prompt to be specified.");
        }
    }

    let rw_mount_opts = launch::rw_mount_opts(want_selinux);
    let home = env::var("HOME").unwrap_or_default();
    let pwd = env::current_dir()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let agents_md_path = Path::new(&pwd).join("AGENTS.md");
    let mut config_text = String::new();
    let mut config_sources = Vec::new();
    if use_agents_md && agents_md_path.exists() {
        match fs::read_to_string(&agents_md_path) {
            Ok(text) => {
                config_text.push_str(&text);
                config_sources.push(agents_md_path.display().to_string());
            }
            Err(e) => fail(&format!(
                "agent-sandbox: cannot read {}: {}",
                agents_md_path.display(),
                e
            )),
        }
    }
    for path in &config_files {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) => {
                fail(&format!(
                    "agent-sandbox: cannot read config '{}': {}",
                    path.display(),
                    e
                ))
            }
        };
        let block = match agents::config_file_block(&text) {
            Ok(block) => block,
            Err(e) => {
                fail(&format!(
                    "agent-sandbox: invalid config '{}': {}",
                    path.display(),
                    e
                ))
            }
        };
        config_text.push_str(&block);
        config_sources.push(path.display().to_string());
    }
    let config_source_summary = if config_sources.is_empty() {
        "configuration".to_string()
    } else {
        config_sources.join(", ")
    };
    if !config_text.is_empty() {
        let configured_env = match agents::parse_env(&config_text) {
            Ok(values) => values,
            Err(e) => fail(&format!(
                "agent-sandbox: invalid environment configuration in {}: {}",
                config_source_summary, e
            )),
        };
        let explicit_env_keys: HashSet<String> = env_args
            .chunks_exact(2)
            .filter(|pair| pair[0] == "-e")
            .map(|pair| {
                pair[1]
                    .split_once('=')
                    .map_or(pair[1].as_str(), |(name, _)| name)
                    .to_string()
            })
            .collect();
        for (key, value) in configured_env {
            if !explicit_env_keys.contains(&key) {
                env_args.push("-e".to_string());
                env_args.push(format!("{}={}", key, value));
            }
        }
    }
    let mut all_skills_ops = Vec::new();
    if !config_text.is_empty() {
        let configured_skills = match agents::parse_skills(&config_text, &skill_names) {
            Ok(ops) => ops,
            Err(e) => fail(&format!(
                "agent-sandbox: invalid skills configuration in {}: {}",
                config_source_summary, e
            )),
        };
        all_skills_ops.extend(configured_skills);
    }
    all_skills_ops.extend(cli_skills_ops);
    let enabled_skills = launch::resolve_skills(&skill_names, &all_skills_ops);
    env_args.extend(launch::skills_env(&skill_names, &enabled_skills));
    let runtime_dir = env::var("XDG_RUNTIME_DIR")
        .unwrap_or_else(|_| format!("/run/user/{}", nix::unistd::getuid().as_raw()));

    // ── Agent state ─────────────────────────────────────────────────────────

    let mut agent_mount_set = HashSet::new();
    match want_agent_mounts_mode {
        AgentMountsMode::None => {}
        AgentMountsMode::All => {
            for a in &agent_names {
                agent_mount_set.insert(a.clone());
            }
        }
        AgentMountsMode::List(ref l) => {
            for a in l {
                agent_mount_set.insert(a.clone());
            }
            if !agent.is_empty() {
                agent_mount_set.insert(agent.clone());
            }
        }
        AgentMountsMode::Auto => {
            if !agent.is_empty() {
                agent_mount_set.insert(agent.clone());
            }
        }
    }

    let mut agent_state_mounts = Vec::new();
    for a in &agent_mount_set {
        if let Some(json_str) = agent_state_json.get(a) {
            if let Ok(val) = serde_json::from_str::<Value>(json_str) {
                if let Some(arr) = val.as_array() {
                    for item in arr {
                        if let Some(rel) = item.as_str() {
                            let host = format!("{}/{}", home, rel);
                            let container = format!("/home/user/{}", rel);
                            fs::create_dir_all(&host).unwrap_or(());
                            mounts.push("-v".to_string());
                            mounts.push(format!("{}:{}:{}", host, container, rw_mount_opts));
                            agent_state_mounts.push((host, container));
                        }
                    }
                }
            }
        }
        if let Some(json_str) = agent_state_files_json.get(a) {
            let seeds: Value = agent_state_file_seeds_json
                .get(a)
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or(Value::Null);
            if let Ok(val) = serde_json::from_str::<Value>(json_str) {
                if let Some(arr) = val.as_array() {
                    for item in arr {
                        if let Some(rel) = item.as_str() {
                            let host = format!("{}/{}", home, rel);
                            let container = format!("/home/user/{}", rel);
                            if !Path::new(&host).exists() {
                                if let Some(parent) = Path::new(&host).parent() {
                                    fs::create_dir_all(parent).unwrap_or(());
                                }
                                let seed = seeds.get(rel).and_then(|v| v.as_str()).unwrap_or("{}");
                                fs::write(&host, seed).unwrap_or(());
                            }
                            mounts.push("-v".to_string());
                            mounts.push(format!("{}:{}:{}", host, container, rw_mount_opts));
                            agent_state_mounts.push((host, container));
                        }
                    }
                }
            }
        }
    }

    // ── SSH ─────────────────────────────────────────────────────────────────
    // Under --proxy the socket is handed to the sidecar instead: a socket
    // mounted into the sandbox is a capability that does not pass the
    // firewall, so relay-ssh stands in for it (see docs/architecture.md).

    let mut want_relay_ssh = false;
    if want_ssh {
        match env::var("SSH_AUTH_SOCK") {
            Ok(sock) if !sock.is_empty() && Path::new(&sock).exists() => {
                if want_proxy {
                    sidecar_extra_mounts.push("-v".to_string());
                    sidecar_extra_mounts.push(format!("{}:/run/host-ssh-agent:rw", sock));
                    want_relay_ssh = true;
                } else {
                    let (m, e) = launch::ssh_direct(&sock, rw_mount_opts);
                    mounts.extend(m);
                    env_args.extend(e);
                }
            }
            _ => eprintln!(
                "agent-sandbox: --ssh requested but SSH_AUTH_SOCK does not name a socket."
            ),
        }
    }

    // ── Git ─────────────────────────────────────────────────────────────────
    // The host's *effective* configuration, flattened here rather than mounted:
    // [include] directives are evaluated on the host, and host-specific file
    // paths are dropped so they cannot break git inside the container.

    if want_git {
        let listed = ProcessCommand::new("git")
            .args(["config", "--list", "--global", "--null"])
            .output();
        match listed {
            Ok(out) if out.status.success() => {
                let pairs = launch::parse_git_config_null(&String::from_utf8_lossy(&out.stdout));
                env_args.extend(launch::git_config_env(&pairs));
                env_args.extend(launch::git_identity_env(&pairs));
            }
            _ => eprintln!(
                "agent-sandbox: --git requested but the host git config could not be read."
            ),
        }
    }

    // ── GnuPG ───────────────────────────────────────────────────────────────
    // The agent socket is forwarded so host keys can sign commits.  The keyring
    // directory is a separate decision: it is only exposed when it holds no
    // usable secret on disk (the smart-card case), unless --gpg-private
    // overrides.

    let mut want_relay_gpg = false;
    // Lives as long as `run`, like the passwd file: podman reads it at start.
    let mut exported_pubring: Option<tempfile::NamedTempFile> = None;
    if want_gpg {
        let gpg_socket = ProcessCommand::new("gpgconf")
            .args(["--list-dir", "agent-socket"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{}/gnupg/S.gpg-agent", runtime_dir));

        let gnupg_home = PathBuf::from(&home).join(".gnupg");
        let mut gnupg_mounts = Vec::new();
        // Under keyboxd there is no keyring file to mount; export the public
        // keys instead, or gpg inside has no key to name and refuses to sign
        // with "No secret key".  `--export` never includes secret material.
        // Only once the home is going to be mounted: a refused one is not read.
        let mut public_mounts = |private: bool| {
            if let Some(reason) = launch::key_export_reason(&gnupg_home) {
                exported_pubring = export_public_keys(&gnupg_home, reason);
            }
            let exported_path = exported_pubring.as_ref().map(|f| f.path());
            launch::gnupg_public_mounts(&gnupg_home, exported_path, private)
        };
        if gnupg_home.is_dir() {
            match scan_gnupg_home(&gnupg_home) {
                Ok(GpgScanStatus::Safe) => {
                    gnupg_mounts = public_mounts(want_gpg_private);
                }
                Ok(GpgScanStatus::Unsafe(offenders)) => {
                    if want_gpg_private {
                        eprintln!("agent-sandbox: exposing ~/.gnupg with on-disk secret keys (--gpg-private).");
                        gnupg_mounts = public_mounts(true);
                    } else {
                        eprintln!(
                            "agent-sandbox: not exposing ~/.gnupg -- it holds secret keys on disk:"
                        );
                        for offender in offenders {
                            eprintln!("               {}", offender.display());
                        }
                        eprintln!("               A smart-card setup keeps only stubs here and is exposed normally.");
                        eprintln!("               Override with --gpg-private, or silence this with --no-gpg.");
                        std::process::exit(1);
                    }
                }
                Err(e) => fail(&format!("agent-sandbox: could not inspect ~/.gnupg: {}", e)),
            }
        }

        if Path::new(&gpg_socket).exists() {
            if want_proxy {
                // gpg runs in the sidecar, next to the socket, and the sandbox
                // reaches it through relay-gpg.  The sidecar boots the same
                // entrypoint, so the same env var sets up its ~/.gnupg there.
                sidecar_extra_mounts.push("-v".to_string());
                sidecar_extra_mounts.push(format!("{}:/run/host-gpg-agent:ro", gpg_socket));
                sidecar_extra_mounts.extend(gnupg_mounts);
                sidecar_extra_env.push("-e".to_string());
                sidecar_extra_env.push("AGENT_SANDBOX_GPG_AGENT=1".to_string());
                want_relay_gpg = true;
            } else {
                mounts.push("-v".to_string());
                mounts.push(format!("{}:/run/host-gpg-agent:ro", gpg_socket));
                mounts.extend(gnupg_mounts);
                env_args.push("-e".to_string());
                env_args.push("AGENT_SANDBOX_GPG_AGENT=1".to_string());
            }
        } else {
            eprintln!(
                "agent-sandbox: --gpg requested but no gpg-agent socket at {}.",
                gpg_socket
            );
        }
    } else {
        // Without a forwarded agent, signing can only fail: say so in config
        // rather than at commit time.
        env_args.push("-e".to_string());
        env_args.push("AGENT_SANDBOX_NO_GPG_SIGN=1".to_string());
    }

    if want_relay_ssh {
        env_args.push("-e".to_string());
        env_args.push("AGENT_SANDBOX_RELAY_SSH=1".to_string());
    }
    if want_relay_gpg {
        env_args.push("-e".to_string());
        env_args.push("AGENT_SANDBOX_RELAY_GPG=1".to_string());
    }

    // ── devenv / nix / podman ───────────────────────────────────────────────

    if want_devenv {
        let devenv_dir = format!("{}/.local/share/devenv", home);
        if let Err(e) = fs::create_dir_all(&devenv_dir) {
            fail(&format!(
                "agent-sandbox: --devenv could not create host directory {}: {}",
                devenv_dir, e
            ));
        }
        mounts.push("-v".to_string());
        mounts.push(format!(
            "{}:/home/user/.local/share/devenv:{}",
            devenv_dir, rw_mount_opts
        ));
    }

    // `--nix` itself is handled further down, alongside `--host-loopback-port`:
    // it needs the session's `cleanup_guard` (to own the spawned nix-serve
    // process) and `want_host_ports` (the forwarded socket rides the same
    // loopback-bridge machinery an explicit `--host-loopback-port` uses),
    // neither of which exist yet at this point in the function.

    if want_podman {
        let host_socket = format!("{}/podman/podman.sock", runtime_dir);
        if Path::new(&host_socket).exists() {
            let (m, e) = launch::podman_socket_mounts(&host_socket, rw_mount_opts);
            mounts.extend(m);
            env_args.extend(e);
        } else {
            eprintln!(
                "agent-sandbox: --podman requested but no socket at {}.",
                host_socket
            );
            eprintln!("               Start it with: systemctl --user start podman.socket");
        }
    }

    // ── Workspace ───────────────────────────────────────────────────────────

    let workspace_dir = if want_workspace {
        let workspace_name = Path::new(&pwd)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let dir = format!("/workspace/{}", workspace_name);
        mounts.push("-v".to_string());
        mounts.push(format!("{}:{}:{}", pwd, dir, rw_mount_opts));
        dir
    } else {
        "/workspace".to_string()
    };

    // ── Declared ports and mounts ───────────────────────────────────────────
    // Both are strict: a block the operator got wrong must not silently become
    // no block at all.  Nothing from AGENTS.md is ever passed to podman as an
    // argument of its own.

    if want_ports && !config_text.is_empty() {
        let declared = match agents::parse_ports(
            &config_text,
            want_ports_any_interface,
            agents::MAX_PORTS,
        )
        {
            Ok(mappings) => mappings,
            Err(e) => {
                eprintln!("agent-sandbox: {}: {}", config_source_summary, e);
                fail("agent-sandbox: refusing to launch on invalid [ports] configuration (use --no-ports to skip).");
            }
        };
        for mapping in declared {
            // host = 0 asks for a free port, which can only be found now.
            let mapping = match agents::allocate(mapping) {
                Ok(m) => m,
                Err(e) => fail(&format!("agent-sandbox: {}", e)),
            };
            // Under --proxy the bind address decides.  A loopback publish is
            // ingress from this machine and leaves the egress policy intact:
            // rootlessport forwards into the --internal network, the sandbox
            // still has no route out.  A LAN-reachable one is a channel out by
            // another route -- anything on the network can pull whatever the
            // agent serves -- and the proxy never sees it, so the policy would
            // hold for pushed bytes and not for pulled ones.  Refused before
            // any network is created, so the refusal leaves nothing behind.
            if want_proxy && !is_loopback_bind(&mapping.bind) {
                fail(&format!(
                    "agent-sandbox: --proxy cannot be combined with a port published off loopback ({}).\n               Anything on the network could pull what the agent serves there,\n               which the proxy never sees, so the egress policy would only be\n               advisory.  A loopback bind is fine and needs no flag.\n               Drop --ports-any-interface, or drop --proxy.",
                    mapping.spec()
                ));
            }
            publish_args.push("-p".to_string());
            publish_args.push(mapping.spec());
            published.push(mapping.spec());
        }
    }

    if want_mounts && !config_text.is_empty() {
        let declared = match agents::parse_mount_decls(&config_text) {
            Ok(decls) => decls,
            Err(e) => {
                eprintln!("agent-sandbox: {}: {}", config_source_summary, e);
                fail("agent-sandbox: refusing to launch on invalid [mounts] configuration (use --no-mounts to skip).");
            }
        };
        let expand = |decl: &agents::MountDecl| expand_v(decl, Path::new(&pwd), &home);
        let declared: Vec<(agents::MountDecl, String)> = declared
            .into_iter()
            .map(|d| {
                let e = expand(&d);
                (d, e)
            })
            .collect();

        // AGENTS.md is the repository's: a source outside the workspace is
        // mounted only once trusted.toml names the same entry.
        let trusted_config = trusted::config_path(&home);
        let trusted_mounts = match trusted::load_trusted_mounts(&trusted_config) {
            Ok(decls) => decls,
            Err(e) => fail(&e.to_string()),
        };
        let trusted_mounts: Vec<(agents::MountDecl, String)> = trusted_mounts
            .into_iter()
            .map(|d| {
                let e = expand(&d);
                (d, e)
            })
            .collect();
        let check = match trusted::check_mounts(
            &declared,
            &trusted_mounts,
            Path::new(&pwd),
            want_workspace,
        ) {
            Ok(check) => check,
            Err(e) => fail(&e.to_string()),
        };
        if !check.unauthorized.is_empty() {
            fail(&trusted::mounts_refusal(
                &check.unauthorized,
                &trusted_config,
            ));
        }

        for spec in check.specs {
            // Trust is checked against the declared options above. SELinux
            // labeling is then added just like it is for the launcher's binds.
            let spec = declared_mount_selinux_flags(&spec, want_selinux);
            declared_mounts.push("-v".to_string());
            declared_mounts.push(spec);
        }
    }

    // Refused for the same reason a published port is: joining the shared
    // bridge *as well as* the proxy's --internal network would hand the sandbox
    // a route to the internet that never passes the proxy, leaving the policy
    // advisory.  Checked separately because the flag no longer needs a port.
    if want_proxy && want_shared_network {
        fail(
            "agent-sandbox: --proxy cannot be combined with --shared-network.\n               The shared bridge routes around the proxy's internal network,\n               so the policy would only be advisory.\n               Drop --shared-network, or drop --proxy.",
        );
    }

    // A shared network is what lets anything else reach this container by name
    // later, and it is opt-in because it is not free: it replaces podman's
    // rootless default (pasta) with a bridge, so anything the operator wants
    // from pasta is given up with it.  Publishing does not need it -- podman
    // publishes under pasta just as well -- and neither does reaching the host's
    // loopback, which --host-loopback-port does through a mounted socket rather
    // than a route.  So the decisions are kept apart, and the flag stands on its
    // own: being reachable by name is useful without publishing anything.
    let mut network_args: Vec<String> = Vec::new();
    if want_shared_network {
        let network =
            env::var("AGENT_SANDBOX_NETWORK").unwrap_or_else(|_| "agent-sandbox".to_string());
        let exists = ProcessCommand::new("podman")
            .args(["network", "exists", &network])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !exists {
            let created = ProcessCommand::new("podman")
                .args(["network", "create", &network])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if !created {
                fail(&format!(
                    "agent-sandbox: could not create the network {}",
                    network
                ));
            }
        }
        network_args.push("--network".to_string());
        network_args.push(network);
    }

    // Outside the block above: a port is published in either network mode, and
    // saying so is not the shared network's business.
    if !published.is_empty() {
        eprintln!("agent-sandbox: publishing {}", published.join(" "));
        eprintln!("               (a server inside must bind 0.0.0.0, not 127.0.0.1)");
    }

    // ── Identity ────────────────────────────────────────────────────────────

    let uid = nix::unistd::getuid().as_raw();
    let gid = nix::unistd::getgid().as_raw();
    let mut passwd_file = Builder::new()
        .prefix("agent-sandbox-passwd-")
        .tempfile()
        .expect("Failed to create temporary passwd file");
    let mut group_file = Builder::new()
        .prefix("agent-sandbox-group-")
        .tempfile()
        .expect("Failed to create temporary group file");
    // World-readable like a real /etc/passwd (no secrets in it): the default
    // 0600 can end up unreadable to the container's mapped uid across extra
    // user-namespace layers, which surfaces as ssh/git failing to resolve
    // "who am I".
    fs::set_permissions(passwd_file.path(), fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(group_file.path(), fs::Permissions::from_mode(0o644)).unwrap();
    writeln!(passwd_file, "root:x:0:0:root:/root:/bin/sh").unwrap();
    writeln!(passwd_file, "user:x:{}:{}::/home/user:/bin/bash", uid, gid).unwrap();
    writeln!(passwd_file, "nobody:x:65534:65534:Nobody:/:/bin/sh").unwrap();
    writeln!(group_file, "root:x:0:").unwrap();
    writeln!(group_file, "user:x:{}:", gid).unwrap();
    writeln!(group_file, "nobody:x:65534:").unwrap();
    mounts.push("-v".to_string());
    mounts.push(format!(
        "{}:/etc/passwd:ro",
        passwd_file.path().to_string_lossy()
    ));
    mounts.push("-v".to_string());
    mounts.push(format!(
        "{}:/etc/group:ro",
        group_file.path().to_string_lossy()
    ));
    // The sidecar needs the same two files.  It runs without --userns=keep-id,
    // so it is uid 0 inside, and the image ships no /etc/passwd of its own --
    // which leaves the relay's ssh calling getpwuid(0) against an empty passwd
    // database and failing with "No user exists for uid 0" before it opens a
    // connection.  The relay runs ssh and gpg here rather than in the sandbox,
    // so this is the side that has to be able to answer "who am I".
    sidecar_extra_mounts.push("-v".to_string());
    sidecar_extra_mounts.push(format!(
        "{}:/etc/passwd:ro",
        passwd_file.path().to_string_lossy()
    ));
    sidecar_extra_mounts.push("-v".to_string());
    sidecar_extra_mounts.push(format!(
        "{}:/etc/group:ro",
        group_file.path().to_string_lossy()
    ));

    // Include the workspace and a short word in the container name so ctl can
    // identify sandboxes without guessing network/PID relationships.  The word
    // is the user-facing selector; the full podman name stays internal.
    let workspace_slug = launch::sanitize_workspace_slug(
        &Path::new(&pwd)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy(),
    );
    let existing = ctl::resolve::sandbox_containers_all().unwrap_or_default();
    let mut rng = rand::thread_rng();
    let session_word = match requested_name {
        Some(name) => {
            if !launch::session_name_available(&existing, &name) {
                fail(&format!(
                    "agent-sandbox: session name '{}' is already in use",
                    name
                ));
            }
            name
        }
        None => match launch::choose_session_word(&existing, || {
            rng.gen_range(0..launch::SESSION_WORDS.len())
        }) {
            Some(word) => word,
            None => fail("agent-sandbox: could not allocate a unique session word"),
        },
    };
    let container_name = launch::container_name(&workspace_slug, &session_word);

    // ── Sidecar proxy ───────────────────────────────────────────────────────

    // A policy without --proxy has nothing to merge into: it used to imply
    // --proxy on its own, silently replacing AGENTS.md; now the caller says
    // what they mean.
    if !policies.is_empty() && !want_proxy {
        fail("agent-sandbox: --policy requires --proxy (e.g. --proxy --policy NAME).");
    }

    let mut policy_file_content = String::new();
    let mut proxy_configured = false;
    let mut secrets_configured = false;

    let mut merged_policy = agents::ProxyPolicy {
        default: vec!["deny".to_string()],
        ..Default::default()
    };
    let mut policy_sources = HashMap::new();
    let mut startup_info = StartupInfo::new(want_json);

    if use_agents_network && !config_text.is_empty() {
        match parse_proxy(&config_text) {
            Ok(policy) => {
                merged_policy.merge(policy);
                startup_info.policy(&format!("loaded {}", config_source_summary));
            }
            Err(e) => {
                eprintln!("agent-sandbox: {}: {}", config_source_summary, e);
                return refuse("agent-sandbox: refusing to launch on invalid [network] configuration (use --no-proxy to skip).");
            }
        }
    } else if !want_proxy && !config_text.is_empty() {
        // Preserve the existing diagnostic when a project declares network
        // rules but the caller did not enable proxy mode.
        match parse_proxy(&config_text) {
            Ok(policy) => {
                proxy_configured = !policy.allow_host.is_empty()
                    || !policy.allow_ip.is_empty()
                    || !policy.allow_port.is_empty()
                    || !policy.allow_route.is_empty();
                secrets_configured = !policy.secret_route.is_empty();
            }
            Err(e) => eprintln!(
                "agent-sandbox: warning: invalid [network] configuration: {}",
                e
            ),
        }
    }

    if want_proxy && policy_enabled {
        for policy_name in &policies {
            let policy_file_path = policy_path(&home, policy_name)?;
            let text = match fs::read_to_string(&policy_file_path) {
                Ok(text) => text,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    startup_info.policy(&format!(
                        "looking for policies in {}",
                        launch::policies_dir(&home).display()
                    ));
                    return Err(anyhow::anyhow!(
                        "agent-sandbox: cannot read policy '{}': {} ({})",
                        policy_name,
                        e,
                        policy_file_path.display()
                    ));
                }
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "agent-sandbox: cannot read policy '{}': {} ({})",
                        policy_name,
                        e,
                        policy_file_path.display()
                    ));
                }
            };
            let policy = parse_policy_file(&text).map_err(|e| {
                anyhow::anyhow!("agent-sandbox: invalid policy '{}': {}", policy_name, e)
            })?;
            for line in format_proxy_policy(&policy, "policy").lines() {
                if !line.starts_with('#') && !line.starts_with("default ") {
                    policy_sources
                        .entry(line.to_string())
                        .or_insert_with(|| "policy".to_string());
                }
            }
            merged_policy.merge(policy);
            startup_info.policy(&format!("loaded {}", policy_file_path.display()));
        }

        // An agent-named policy applies without being asked for by name, the
        // same way AGENTS.md does: it is how a per-agent default (say, an
        // organization's allow list for `claude`) reaches every project that
        // agent launches in, without each project or --policy having to name
        // it.  Absence is not an error -- most agents will not have one.
        if policy_enabled && !agent.is_empty() {
            let agent_policy_path = policy_path(&home, &agent)?;
            if agent_policy_path.exists() {
                let text = fs::read_to_string(&agent_policy_path).map_err(|e| {
                    anyhow::anyhow!(
                        "agent-sandbox: cannot read policy for agent '{}': {} ({})",
                        agent,
                        e,
                        agent_policy_path.display()
                    )
                })?;
                let policy = parse_policy_file(&text).map_err(|e| {
                    anyhow::anyhow!("agent-sandbox: invalid policy for agent '{}': {}", agent, e)
                })?;
                for line in format_proxy_policy(&policy, "policy").lines() {
                    if !line.starts_with('#') && !line.starts_with("default ") {
                        policy_sources
                            .entry(line.to_string())
                            .or_insert_with(|| "policy".to_string());
                    }
                }
                merged_policy.merge(policy);
                startup_info.policy(&format!(
                    "loaded {} (agent '{}')",
                    agent_policy_path.display(),
                    agent
                ));
            } else {
                startup_info.policy(&format!(
                    "looking for policies in {}",
                    launch::policies_dir(&home).display()
                ));
            }
        }

        // GPG signing is gated on --gpg alone, independent of AGENTS.md: the
        // relay's GPG check is host-agnostic (gpg has no destination of its
        // own), so there is nothing for a network policy to usefully name.
        if want_relay_gpg {
            merged_policy.signing_enabled = true;
        }

        policy_file_content = format_proxy_policy(&merged_policy, "AGENTS.md and policies");
        proxy_configured = !merged_policy.allow_host.is_empty()
            || !merged_policy.allow_ip.is_empty()
            || !merged_policy.allow_port.is_empty()
            || !merged_policy.allow_route.is_empty();
        secrets_configured = !merged_policy.secret_route.is_empty();
    }

    // ── Host-key authorization ──────────────────────────────────────────────
    // Before the cleanup guard is armed and before any container exists: this
    // check reads no written file and shells out to nothing, so it can fail
    // outright rather than building a network only to tear it down.  The
    // secrets check further down cannot -- it reads the compiled policy back
    // and calls secretspec -- which is why the two run at different points.
    let trusted_config = trusted::config_path(&home);
    if let Some(message) = trusted::legacy_path_refusal(&home) {
        fail(&message);
    }
    let mut trusted_known_hosts = match trusted::load_known_hosts(&trusted_config) {
        Ok(hosts) => hosts,
        Err(e) => fail(&e.to_string()),
    };
    if want_proxy {
        // `allow_signing` is the policy's own record of "SSH to this host is
        // authorized", and it exists only for an allow entry covering
        // port 22.  Keying off it rather than off the TOML means a port range
        // and a comma-separated list are caught on the same terms as a lone
        // `:22`, and an allowed_routes host on :22 is not -- it never reaches
        // the relay either.
        let unauthorized =
            trusted::unauthorized_signing_hosts(&merged_policy.allow_signing, &trusted_known_hosts);
        if !unauthorized.is_empty() {
            let is_interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
            let mut resolved = false;

            if is_interactive && trusted::all_hosts_have_pinned_keys(&unauthorized) {
                let style = net_summary::Style::detect();
                if trusted::prompt_and_update(&unauthorized, &trusted_config, style) {
                    match trusted::load_known_hosts(&trusted_config) {
                        Ok(reloaded) => {
                            trusted_known_hosts = reloaded;
                            resolved = trusted::unauthorized_signing_hosts(
                                &merged_policy.allow_signing,
                                &trusted_known_hosts,
                            )
                            .is_empty();
                        }
                        Err(e) => fail(&e.to_string()),
                    }
                }
            }

            if !resolved {
                fail(&trusted::refusal(&unauthorized, &trusted_config));
            }
        }
    }

    // Without relabeling, container_t can read and write none of the launcher's
    // binds on an enforcing host -- not /etc/passwd, not the readiness file --
    // and the launch fails in ways that do not name the cause.
    if !want_json && !want_selinux && selinux_is_enforcing() {
        eprintln!("agent-sandbox: warning: SELinux is enforcing, but --no-selinux turned relabeling off; the");
        eprintln!("               sandbox will not be able to use its mounts. Drop --no-selinux.");
    }

    if !want_json && !want_proxy && (proxy_configured || secrets_configured) {
        eprintln!("agent-sandbox: warning: [network] rules or secrets are configured in AGENTS.md, but proxy is not active.");
        eprintln!("               Launch with --proxy to enforce them.");
    }

    if !want_json && want_proxy && !want_secrets && secrets_configured {
        eprintln!("agent-sandbox: warning: secrets are configured in AGENTS.md [[network.allowed_routes]], but --secrets is not active.");
        eprintln!("               Launch with --secrets to enable them.");
    }

    let mut cleanup_guard = CleanupGuard::new();
    if want_json {
        cleanup_guard.quiet = true;
        cleanup_guard.status_line.enabled = false;
    }
    // From here on there is something to clean up, so a signal has to unwind
    // through the guard rather than end the process.
    if let Err(error) = install_shutdown_handler(want_json) {
        eprintln!(
            "agent-sandbox: warning: {}; a signal will skip cleanup.",
            error
        );
    }
    cleanup_guard.status("starting sandbox");
    let status_dir = format!(
        "/tmp/agent-sandbox-status-{}",
        &uuid::Uuid::new_v4().to_string()[0..8]
    );
    fs::create_dir_all(&status_dir)?;
    let _ = fs::set_permissions(&status_dir, fs::Permissions::from_mode(0o700));
    cleanup_guard.status_dir = status_dir.clone();
    let mut proxy_env_vars: Vec<String> = Vec::new();
    let image = env::var("AGENT_SANDBOX_IMAGE").unwrap_or_default();
    let mut nix_internal_port = None;

    // ── Nix ─────────────────────────────────────────────────────────────────
    // See docs/architecture.md, "--nix is a binary cache": a per-session
    // nix-serve stands in for the old shared store/daemon-socket mounts. Its forwarded socket rides the same
    // --host-loopback-port machinery just below -- pushed into
    // want_host_ports here, before that section's "anything to serve" check
    // -- so nix-serve needs no bridging mechanism of its own.
    if want_nix {
        let store_path =
            env::var("AGENT_SANDBOX_NIX_STORE").unwrap_or_else(|_| "/nix/store".to_string());
        if !Path::new(&store_path).is_dir() {
            cleanup_guard.clear_status();
            eprintln!(
                "agent-sandbox: --nix: no host Nix store found at {}; continuing without the host cache.",
                store_path
            );
        } else if let Some(internal_port) = choose_nix_serve_internal_port(&want_host_ports) {
            match ensure_nix_serve_keypair(&home) {
                None => {
                    cleanup_guard.clear_status();
                    eprintln!(
                        "agent-sandbox: --nix: could not prepare a nix-serve signing key under {}/.local/share/agent-sandbox/nix-serve; continuing without the host Nix cache.",
                        home
                    );
                }
                Some((secret_key, public_key)) => {
                    match spawn_nix_serve(&secret_key) {
                        Err(error) => {
                            cleanup_guard.clear_status();
                            eprintln!(
                                "agent-sandbox: --nix: {}; continuing without the host Nix cache.",
                                error
                            );
                        }
                        Ok((mut child, host_port)) => {
                            if let Err(error) = wait_for_nix_serve(&mut child, host_port, || {
                                cleanup_guard.tick_status("starting sandbox");
                            }) {
                                stop_nix_serve(&mut child);
                                cleanup_guard.clear_status();
                                eprintln!(
                                    "agent-sandbox: --nix: {}; continuing without the host Nix cache.",
                                    error
                                );
                            } else {
                                match fs::read_to_string(&public_key) {
                                    Err(error) => {
                                        stop_nix_serve(&mut child);
                                        cleanup_guard.clear_status();
                                        eprintln!(
                                            "agent-sandbox: --nix: could not read {}: {}; continuing without the host Nix cache.",
                                            public_key.display(),
                                            error
                                        );
                                    }
                                    Ok(key) => {
                                        want_host_ports.push(HostPort {
                                            host: host_port,
                                            sandbox: internal_port,
                                        });
                                        nix_internal_port = Some(internal_port);
                                        cleanup_guard.nix_serve_child = Some(child);
                                        env_args.extend(launch::nix_substituter_env(
                                            &key,
                                            internal_port,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            cleanup_guard.clear_status();
            eprintln!(
                "agent-sandbox: --nix: no unused sandbox loopback port is available; continuing without the host Nix cache."
            );
        }
    }

    // ── Host loopback ports ─────────────────────────────────────────────────
    // One unix socket per mapping, in a directory mounted into the sandbox,
    // with the launcher splicing each connection to the host's loopback.  It is
    // deliberately not a route: a route is a network mode, and the sandbox's is
    // already spoken for, which is exactly why the pasta mapping this replaced
    // could not be had together with --proxy.
    if !want_host_ports.is_empty() {
        let dir = format!(
            "{}/agent-sandbox-host-{}",
            runtime_dir,
            &uuid::Uuid::new_v4().to_string()[0..8]
        );

        // A unix socket path has to fit sockaddr_un's 108 bytes, and this one is
        // built from a runtime directory the launcher does not choose.  Checked
        // here because the kernel's own answer is "path must be shorter than
        // SUN_LEN", which names neither the path nor the variable that set it.
        let longest = want_host_ports
            .iter()
            .map(|p| dir.len() + format!("/{}.sock", p.sandbox).len())
            .max()
            .unwrap_or(0);
        if longest >= 108 {
            fail(&format!(
                "agent-sandbox: --host-loopback-port: $XDG_RUNTIME_DIR is too long to hold a\n               socket path ({} of the 107 bytes a unix socket allows).\n               Point XDG_RUNTIME_DIR at a shorter directory, such as /run/user/{}.",
                longest,
                nix::unistd::getuid().as_raw()
            ));
        }

        if let Err(e) = fs::create_dir_all(&dir) {
            fail(&format!(
                "agent-sandbox: --host-loopback-port: could not create {}: {}",
                dir, e
            ));
        }
        // Only this user's, whatever the umask: the sockets in here reach
        // services on their loopback.
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        cleanup_guard.host_port_dir = dir.clone();

        for hp in &want_host_ports {
            // The sandbox's entrypoint creates the socket; the host dials it,
            // which is the direction SELinux allows (see host_bridge).  So
            // there is nothing to bind here and nothing that can fail yet.
            host_bridge::serve_host(
                host_bridge::socket_path(Path::new(&dir), hp.sandbox),
                hp.host,
            );
            if Some(hp.sandbox) != nix_internal_port {
                cleanup_guard.clear_status();
                eprintln!(
                    "agent-sandbox: 127.0.0.1:{} in the sandbox reaches the host's 127.0.0.1:{}",
                    hp.sandbox, hp.host
                );
            }
            // Probed rather than assumed, and a warning rather than a refusal:
            // the browser flow has the user start Chrome by hand, sometimes
            // after the sandbox.  Saying so now beats a refused connection an
            // agent inside cannot tell from a typo.
            if Some(hp.sandbox) != nix_internal_port
                && TcpStream::connect(("127.0.0.1", hp.host)).is_err()
            {
                cleanup_guard.clear_status();
                eprintln!(
                    "               (nothing is listening there yet; it will connect when there is)"
                );
            }
        }

        let has_user_host_ports = want_host_ports
            .iter()
            .any(|port| Some(port.sandbox) != nix_internal_port);
        if want_proxy && has_user_host_ports {
            cleanup_guard.clear_status();
            eprintln!(
                "agent-sandbox: warning: a mapped host port is outside the egress policy.  The"
            );
            eprintln!(
                "               proxy does not see what the service on it fetches on its own."
            );
        }
        if want_proxy && nix_internal_port.is_some() {
            cleanup_guard.clear_status();
            eprintln!(
                "agent-sandbox: --nix host-cache requests use a local read-only binary cache outside proxy accounting."
            );
        }

        mounts.push("-v".to_string());
        mounts.push(format!("{}:{}:{}", dir, HOST_PORT_DIR, rw_mount_opts));
        // Named so an agent can test for the channel rather than discovering
        // its absence as a refused connection -- and per port, because the
        // whole point is that only the ports named here are reachable.
        env_args.push("-e".to_string());
        env_args.push(format!(
            "AGENT_SANDBOX_HOST_PORTS={}",
            public_host_ports(&want_host_ports, nix_internal_port)
        ));
    }

    // Checked before the sidecar rather than at `podman run`: the sidecar comes
    // from the same image, and a missing one would surface as "could not start
    // the proxy sidecar", which sends you looking in the wrong place.
    if !image.is_empty() {
        let status = ProcessCommand::new("podman")
            .args(["image", "exists", &image])
            .status();
        if status.map(|s| !s.success()).unwrap_or(true) {
            fail(&format!(
                "agent-sandbox: image {} not found. Run 'agent-sandbox ctl load' first.",
                image
            ));
        }
    }

    let mut sidecar_ip = String::new();
    if want_proxy {
        cleanup_guard.status("starting proxy");
        let uuid_str = uuid::Uuid::new_v4().to_string();
        let uuid = &uuid_str[0..8];
        let sidecar_id = format!("agent-sandbox-sidecar-{}", uuid);
        // Identifiable templates, so `agent-sandbox ctl purge` can recognise
        // the dirs left behind by a launcher that was killed before its
        // cleanup could run.
        let sidecar_shared = format!("/tmp/agent-sandbox-sidecar-{}", uuid);
        let sidecar_policy = format!("/tmp/agent-sandbox-policy-{}", uuid);
        let sidecar_secrets = format!("/tmp/agent-sandbox-secrets-{}", uuid);

        create_private_dir(Path::new(&sidecar_shared))?;
        fs::create_dir_all(&sidecar_policy)?;

        cleanup_guard.sidecar_id = sidecar_id.clone();
        cleanup_guard.sidecar_shared = sidecar_shared.clone();
        cleanup_guard.sidecar_policy = sidecar_policy.clone();
        cleanup_guard.session_word = session_word.clone();
        cleanup_guard.policies = policies.clone();

        let host_dns_socket = Path::new(&sidecar_shared).join(agent_sandbox_proxy::dns::SOCKET_NAME);
        let host_dns_relay = match HostDnsRelay::start(&host_dns_socket) {
            Ok(relay) => relay,
            Err(error) => {
                return refuse(&format!(
                    "agent-sandbox: could not start the host DNS relay: {}",
                    error
                ))
            }
        };
        cleanup_guard.host_dns_relay = Some(host_dns_relay);

        // --disable-dns is load-bearing: podman routes a container's whole
        // resolver through aardvark-dns as soon as any of its networks has
        // dns_enabled, and aardvark refuses to serve --internal networks, so
        // the sidecar's only nameserver would answer NXDOMAIN to every
        // external name.  With DNS off there is no aardvark in the path and
        // --dns lands in resolv.conf verbatim.
        let net_created = ProcessCommand::new("podman")
            .args([
                "network",
                "create",
                "--internal",
                "--disable-dns",
                &sidecar_id,
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !net_created {
            return refuse(&format!(
                "agent-sandbox: could not create the sidecar network {}\n               (leaked networks exhaust the rootless subnet pool:\n                reclaim them with 'agent-sandbox ctl purge')",
                sidecar_id
            ));
        }

        // The sidecar is also on the default bridge, so a proxy binding
        // 0.0.0.0 would be reachable from any other container of the same user
        // there.  Handing it its own internal-network subnet lets it bind only
        // the address it holds on that network.
        let sidecar_subnet = ProcessCommand::new("podman")
            .args([
                "network",
                "inspect",
                &sidecar_id,
                "--format",
                "{{(index .Subnets 0).Subnet}}",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        if sidecar_subnet.is_empty() {
            return refuse(&format!(
                "agent-sandbox: could not determine the subnet of {}",
                sidecar_id
            ));
        }

        // The policy file is the single channel by which policy reaches the
        // proxy.  Written into a directory mounted ro into the sidecar and NOT
        // into the sandbox: the agent must not be able to widen the firewall
        // that contains it.

        let mut baseline_content = String::new();
        for cidr in launch::BASELINE_DENY_IPS {
            let line = format!("deny_ip {}\n", cidr);
            policy_file_content.push_str(&line);
            // policy.baseline records just the launcher-added entries, so that
            // `ctl policy export` can omit them: they are always enforced
            // regardless of what AGENTS.md declares.
            baseline_content.push_str(&line);
        }

        fs::write(format!("{}/policy", sidecar_policy), &policy_file_content)?;
        fs::write(
            format!("{}/policy.sources", sidecar_policy),
            serde_json::to_string(&policy_sources)?,
        )?;
        fs::write(
            format!("{}/policy.baseline", sidecar_policy),
            &baseline_content,
        )?;
        // Kept pristine so `ctl policy reset` has something to restore and
        // `policy show` can tell declared rules from ones added at runtime.
        fs::write(
            format!("{}/policy.base", sidecar_policy),
            &policy_file_content,
        )?;

        // The authorized host keys travel beside the policy, in the same
        // ro-mounted directory, because they are the same kind of thing: a
        // host-side decision the sandbox may read and may not write.  Every
        // declared entry is written, not only the ones that satisfied a
        // requirement -- an entry on another port is exactly what an
        // `ssh -p 2222` through the proxy needs.
        if !trusted_known_hosts.is_empty() {
            fs::write(
                format!("{}/known_hosts", sidecar_policy),
                trusted::render_known_hosts(&trusted_known_hosts),
            )?;
        }

        if !launch::policy_has_allow_rules(&policy_file_content) {
            cleanup_guard.clear_status();
            eprintln!("agent-sandbox: --proxy is active with no allow rules.");
            eprintln!("               Use 'agent-sandbox ctl tui' to allow connections live,");
            eprintln!("               or declare a [network] allow list in AGENTS.md.");
        }

        if want_secrets {
            create_private_dir(Path::new(&sidecar_secrets))?;
            cleanup_guard.sidecar_secrets = sidecar_secrets.clone();
            let config = trusted::config_path(&home);
            let manifest = Path::new(&pwd).join("secretspec.toml");
            let mut route_sources = config_files.clone();
            route_sources.extend(
                policies
                    .iter()
                    .filter_map(|name| policy_path(&home, name).ok()),
            );
            if policy_enabled && !agent.is_empty() {
                if let Ok(path) = policy_path(&home, &agent) {
                    if path.exists() {
                        route_sources.push(path);
                    }
                }
            }
            let resolved_secrets = match resolve_secrets_with_policies(
                Path::new(&format!("{}/policy", sidecar_policy)),
                &config,
                &manifest,
                &agents_md_path,
                &route_sources,
            ) {
                Ok(bindings) => bindings,
                Err(e) => return refuse(e.to_string().trim_end()),
            };
            if resolved_secrets.is_empty() {
                cleanup_guard.clear_status();
                eprintln!(
                    "agent-sandbox: --secrets resolved no bindings; nothing will be injected."
                );
            } else {
                cleanup_guard.clear_status();
                for secret in &resolved_secrets {
                    eprintln!("agent-sandbox: secret: injected {}", secret.name);
                }
                // Created 0600 inside a 0700 dir and mounted read-only: the
                // values never reach the sandbox, only the proxy that injects
                // them, and no other host user can read them in between.
                let bindings = resolved_secrets
                    .iter()
                    .map(|secret| secret.binding.as_str())
                    .collect::<Vec<_>>();
                write_private_file(
                    &Path::new(&sidecar_secrets).join("bindings"),
                    format!("{}\n", bindings.join("\n")).as_bytes(),
                )?;
                sidecar_extra_mounts.push("-v".to_string());
                sidecar_extra_mounts.push(format!("{}:/sidecar_secrets:ro", sidecar_secrets));
            }
        }

        let mut proxy_cmd = ProcessCommand::new("podman");
        proxy_cmd
            .args(["run", "-d", "--name", &sidecar_id])
            .args(["--network", "bridge", "--network", &sidecar_id])
            .args(sidecar_dns_args())
            // NET_ADMIN backs the blackhole routes installed for deny_ip.
            .arg("--cap-add=NET_ADMIN")
            // NET_BIND_SERVICE backs the transparent listeners on :80 and :443.
            // It is in podman's default set, but asked for explicitly so a host
            // that narrowed that set does not turn into a sidecar that exits at
            // bind time for no stated reason.
            .arg("--cap-add=NET_BIND_SERVICE")
            // The sidecar is infrastructure, not agent workload: keep its
            // policy/log mounts SELinux-safe regardless of --selinux, so proxy
            // readiness does not depend on host labeling conventions.
            .args(["--security-opt", "label=disable"])
            .args(["-v", &format!("{}:/sidecar_shared:rw", sidecar_shared)])
            .args(["-v", &format!("{}:/sidecar_policy:ro", sidecar_policy)])
            .args(&sidecar_extra_mounts)
            .args(["-e", "AGENT_SANDBOX_SKIP_NIX_INIT=1"])
            .args(["-e", "AGENT_SANDBOX_SKILLS=none"])
            .args([
                "-e",
                &format!(
                    "{}=/sidecar_shared/{}",
                    agent_sandbox_proxy::dns::SOCKET_ENV,
                    agent_sandbox_proxy::dns::SOCKET_NAME
                ),
            ])
            .args(["-e", &format!("SIDECAR_SUBNET={}", sidecar_subnet)])
            .args(&sidecar_extra_env)
            .args(["--label", "agent-sandbox.role=proxy"])
            .args([
                "--label",
                &format!("agent-sandbox.target={}", container_name),
            ]);
        if want_workspace {
            proxy_cmd.args(["--label", &format!("agent-sandbox.workspace={}", pwd)]);
        }
        proxy_cmd
            .arg(&image)
            .arg("agent-sandbox-sidecar")
            .stdout(std::process::Stdio::null());

        if !proxy_cmd.status().map(|s| s.success()).unwrap_or(false) {
            return refuse("agent-sandbox: could not start the proxy sidecar");
        }

        // The sidecar writes its readiness marker only after the proxy can
        // resolve names and the blackhole routes are installed, so this has to
        // outlast the proxy's own timeout: starting the agent against a proxy
        // that cannot reach anything yet is exactly the race this closes.
        let ready_path = format!("{}/ready", sidecar_shared);
        let mut sidecar_ready = false;
        for _ in 0..350 {
            if Path::new(&ready_path).exists() {
                sidecar_ready = true;
                break;
            }
            // A rejected policy exits the proxy immediately; waiting out the
            // full 35s would bury the reason under a timeout that suggests a
            // network problem.
            let running = ProcessCommand::new("podman")
                .args([
                    "container",
                    "inspect",
                    "--format",
                    "{{.State.Running}}",
                    &sidecar_id,
                ])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "true")
                .unwrap_or(false);
            if !running {
                cleanup_guard.clear_status();
                eprintln!("agent-sandbox: the proxy sidecar exited before signalling readiness:");
                if let Ok(logs_out) = ProcessCommand::new("podman")
                    .args(["logs", &sidecar_id])
                    .output()
                {
                    for line in String::from_utf8_lossy(&logs_out.stderr).lines() {
                        eprintln!("               {}", line);
                    }
                }
                return Ok(1);
            }
            cleanup_guard.tick_status("starting proxy");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }

        if !sidecar_ready {
            cleanup_guard.clear_status();
            eprintln!("agent-sandbox: warning: proxy did not signal readiness in 35s");
            eprintln!(
                "               (continuing; check: podman logs {})",
                sidecar_id
            );
        } else {
            cleanup_guard.status("proxy ready");
        }

        let degraded_path = format!("{}/egress-degraded", sidecar_shared);
        if Path::new(&degraded_path).exists() {
            cleanup_guard.clear_status();
            eprintln!("agent-sandbox: warning: the proxy could not resolve names at startup");
            if let Ok(msg) = fs::read_to_string(&degraded_path) {
                for line in msg.lines() {
                    eprintln!("               {}", line);
                }
            }
            eprintln!(
                "               (continuing; requests may fail. Full log: agent-sandbox ctl logs)"
            );
        }

        cleanup_guard.status("configuring network");
        network_args.push("--network".to_string());
        network_args.push(sidecar_id.clone());

        // By address, not by name: the internal network is --disable-dns, so
        // there is no aardvark to resolve the sidecar's container name.
        for _ in 0..20 {
            let out = ProcessCommand::new("podman")
                .args([
                    "container",
                    "inspect",
                    "--format",
                    &format!(
                        "{{{{(index .NetworkSettings.Networks \"{}\").IPAddress}}}}",
                        sidecar_id
                    ),
                    &sidecar_id,
                ])
                .output();
            if let Ok(out) = out {
                if out.status.success() {
                    let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !ip.is_empty() {
                        sidecar_ip = ip;
                        break;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }

        if sidecar_ip.is_empty() {
            return refuse(&format!(
                "agent-sandbox: the proxy sidecar has no address on {}\n               (check: podman logs {})",
                sidecar_id, sidecar_id
            ));
        }

        proxy_env_vars.push(format!("HTTP_PROXY=http://{}:8888", sidecar_ip));
        proxy_env_vars.push(format!("HTTPS_PROXY=http://{}:8888", sidecar_ip));
        proxy_env_vars.push(format!("http_proxy=http://{}:8888", sidecar_ip));
        proxy_env_vars.push(format!("https_proxy=http://{}:8888", sidecar_ip));
        // Loopback is exempt because proxying it can only fail: curl and
        // requests do not special-case it, so a request to a server the agent
        // just started in its own container would go to the sidecar, resolve to
        // 127.0.0.1, and be refused by the baseline deny.  This grants nothing
        // -- the sandbox already owns its netns, and NO_PROXY is a hint to
        // clients, not a route.  Literal entries only: wildcard and CIDR syntax
        // disagree across curl, requests, Go and undici.
        proxy_env_vars.push("NO_PROXY=localhost,127.0.0.1,::1".to_string());
        proxy_env_vars.push("no_proxy=localhost,127.0.0.1,::1".to_string());
        // ALL_PROXY as well, because it is the only one some clients read --
        // notably anything built on Go's x/net/proxy, and curl's SOCKS-agnostic
        // fallback.  Nix has no proxy setting of its own: `http-proxy` is not a
        // nix.conf key, and passing it via NIX_CONFIG only earns an "unknown
        // setting" warning.  Nix's own downloads are libcurl, which reads these
        // variables; its *git* fetches are the case `--transparent` covers.
        proxy_env_vars.push(format!("ALL_PROXY=http://{}:8888", sidecar_ip));
        proxy_env_vars.push(format!("all_proxy=http://{}:8888", sidecar_ip));

        if want_relay_ssh || want_relay_gpg {
            proxy_env_vars.push(format!("AGENT_SANDBOX_RELAY_ADDRESS={}:8889", sidecar_ip));
        }

        // The proxy terminates TLS for any host carrying an L7 rule, so the
        // sandbox has to trust its session CA or every such request fails
        // certificate validation.  The file only, never /sidecar_shared
        // itself: the agent must not be able to rewrite the log of what it
        // did.
        //
        // Gated on the policy actually having an L7 rule.  With none, nothing
        // is ever intercepted, so handing the sandbox a CA that can mint any
        // name would grant trust for no purpose.  The cost is that an L7 rule
        // added mid-session has no CA to go with it -- `ctl policy allow --method`
        // and the TUI's `h` say so rather than failing silently.
        // The sandbox's own ssh still leaves through the CONNECT proxy (the
        // entrypoint writes a ProxyCommand for it), so it needs the same
        // authorized keys the relay uses.  Bound as a single file, like the CA
        // below and for the same reason: the directory it lives in is the
        // policy, and the agent must not be able to rewrite that.
        let known_hosts_file = format!("{}/known_hosts", sidecar_policy);
        if Path::new(&known_hosts_file).exists() {
            mounts.push("-v".to_string());
            mounts.push(format!(
                "{}:/run/agent-sandbox-known-hosts:ro",
                known_hosts_file
            ));
            env_args.push("-e".to_string());
            env_args.push("AGENT_SANDBOX_KNOWN_HOSTS=/run/agent-sandbox-known-hosts".to_string());
        }

        let ca_pem = format!("{}/ca.pem", sidecar_shared);
        if launch::policy_has_l7_rules(&policy_file_content) && Path::new(&ca_pem).exists() {
            mounts.push("-v".to_string());
            mounts.push(format!("{}:/run/agent-sandbox-proxy-ca.pem:ro", ca_pem));
            env_args.push("-e".to_string());
            env_args
                .push("AGENT_SANDBOX_PROXY_CA_FILE=/run/agent-sandbox-proxy-ca.pem".to_string());
        }
    }

    // ── podman run ──────────────────────────────────────────────────────────

    // Applied once, at the end, so every bind gets the same treatment
    // regardless of which block produced it.  Volume options passed through
    // --podman-args are left exactly as supplied.
    let mounts: Vec<String> = {
        let mut out = Vec::new();
        let mut idx = 0;
        while idx < mounts.len() {
            if mounts[idx] == "-v" && idx + 1 < mounts.len() {
                out.push("-v".to_string());
                out.push(enforce_selinux_mount_flags(&mounts[idx + 1], want_selinux));
                idx += 2;
            } else {
                out.push(mounts[idx].clone());
                idx += 1;
            }
        }
        out
    };

    let mut podman_cmd = ProcessCommand::new("podman");
    podman_cmd.arg("run").arg("--rm").arg("--interactive");
    // Only allocate a TTY when there is one to allocate, so piped and CI
    // invocations still work. `want_prompt_stdin` is redundant with the terminal
    // check in practice (a piped prompt means stdin isn't a terminal either), but
    // stated explicitly so the no-TTY guarantee doesn't depend on that coincidence.
    if !want_json
        && !want_prompt_stdin
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
    {
        podman_cmd.arg("--tty");
    }
    podman_cmd.args(["--userns=keep-id", "--name", &container_name]);
    podman_cmd.args(["-e", "HOME=/home/user"]);

    let proxy_mode = if want_proxy { "proxy" } else { "off" };
    let sandbox_runtime = if want_krun { "krun" } else { "crun" };

    // Always recorded, including "off": an absent label is indistinguishable
    // from a container created before this existed, which would make the ctl
    // columns ambiguous exactly when it matters.
    podman_cmd.args(["--label", "agent-sandbox.role=sandbox"]);
    if want_workspace {
        podman_cmd.args(["--label", &format!("agent-sandbox.workspace={}", pwd)]);
    }
    podman_cmd.args(["--label", &format!("agent-sandbox.proxy={}", proxy_mode)]);
    podman_cmd.args([
        "--label",
        &format!("agent-sandbox.runtime={}", sandbox_runtime),
    ]);
    podman_cmd.args([
        "--label",
        &format!("agent-sandbox.command={}", cmd_args.join(" ")),
    ]);
    podman_cmd.args([
        "--label",
        &format!(
            "agent-sandbox.agent-state-mounts={}",
            serde_json::to_string(&agent_state_mounts).unwrap_or_else(|_| "[]".to_string())
        ),
    ]);
    podman_cmd.args(["--workdir", &workspace_dir]);

    podman_cmd.args(["--mount", "type=tmpfs,dst=/home/user/.config,U=true"]);
    podman_cmd.args(["--mount", "type=tmpfs,dst=/home/user/.cache,U=true"]);
    podman_cmd.args(["--mount", "type=tmpfs,dst=/home/user/.local,U=true"]);
    if !volume_targets(&mounts, LOCAL_SHARE_DIR)
        && !volume_targets(&declared_mounts, LOCAL_SHARE_DIR)
        && !volume_targets(&podman_args, LOCAL_SHARE_DIR)
    {
        podman_cmd.args([
            "--mount",
            "type=tmpfs,dst=/home/user/.local/share,U=true",
        ]);
    }
    podman_cmd.args([
        "-e",
        "AGENT_SANDBOX_READY_FILE=/run/agent-sandbox-status/ready",
    ]);
    podman_cmd.args([
        "-e",
        "AGENT_SANDBOX_READY_ACK_FILE=/run/agent-sandbox-status/ack",
    ]);
    podman_cmd.args([
        "-v",
        &format!("{}:/run/agent-sandbox-status:{}", status_dir, rw_mount_opts),
    ]);

    podman_cmd.args(&network_args);
    podman_cmd.args(&publish_args);

    // Every allowed name resolves to the sidecar, so a client that ignores the
    // proxy environment reaches the proxy's transparent listeners instead of
    // failing at DNS.  `allow_host` is the whole set: a host named by an
    // `allowed_routes` entry is added to it by the same parser.
    if want_proxy && !sidecar_ip.is_empty() {
        for name in launch::transparent_host_names(&merged_policy.allow_host) {
            podman_cmd.arg("--add-host");
            podman_cmd.arg(format!("{}:{}", name, sidecar_ip));
        }
    }

    for proxy_env in proxy_env_vars {
        podman_cmd.arg("-e");
        podman_cmd.arg(proxy_env);
    }

    podman_cmd.arg("-e");
    podman_cmd.arg(format!(
        "TERM={}",
        env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_string())
    ));
    if let Ok(colorterm) = env::var("COLORTERM") {
        if !colorterm.is_empty() {
            podman_cmd.arg("-e");
            podman_cmd.arg(format!("COLORTERM={}", colorterm));
        }
    }

    podman_cmd.args(&env_args);
    podman_cmd.args(&mounts);
    podman_cmd.args(&declared_mounts);

    if want_krun {
        podman_cmd.args(launch::krun_args(&krun_runtime, &krun_ram_mib, &krun_cpus));
    }

    podman_cmd.args(&podman_args);

    podman_cmd.arg(&image);
    podman_cmd.args(&cmd_args);

    let output_mode = if !want_json {
        OutputMode::Interactive
    } else if want_prompt_stdin {
        OutputMode::Buffered
    } else {
        OutputMode::Streamed
    };

    // Only a buffered agent run can carry JSON in the envelope: a streamed run's
    // text has already left, line by line, as `{"type":"output"}` objects.
    let stdout_payload = if agent_emits_json && matches!(output_mode, OutputMode::Buffered) {
        StdoutPayload::Json
    } else {
        StdoutPayload::Text
    };

    if !matches!(output_mode, OutputMode::Interactive) {
        podman_cmd.stdout(std::process::Stdio::piped());
        podman_cmd.stderr(std::process::Stdio::piped());
    }

    // Not exec'd: returning is what drops the cleanup guard, which stops the
    // sidecar and prints its traffic summary.
    cleanup_guard.status("starting command");
    // The last point a signal can stop the sandbox from existing at all; see
    // SANDBOX_CONTAINER for why the check and the spawn share the lock.
    let mut armed = SANDBOX_CONTAINER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if SHUTDOWN_SIGNAL.load(std::sync::atomic::Ordering::SeqCst) != 0 {
        cleanup_guard.clear_status();
        return Ok(1);
    }
    let mut child = match podman_cmd.spawn() {
        Ok(child) => {
            *armed = Some(container_name.clone());
            drop(armed);
            child
        }
        Err(e) => {
            cleanup_guard.clear_status();
            if !matches!(output_mode, OutputMode::Interactive) {
                emit_json_envelope(
                    1,
                    "",
                    &stdout_payload,
                    &format!("Failed to run podman: {}", e),
                    None,
                    None,
                );
            } else {
                eprintln!("Failed to run podman: {}", e);
            }
            return Ok(1);
        }
    };
    // `.take()`n from whichever of the several early-return branches below actually
    // runs; every branch owns the same reader threads, just via a `Option` that lets
    // more than one branch compile against the same binding.
    let mut piped = Some(match output_mode {
        OutputMode::Buffered => PipedOutput::Buffered {
            stdout: spawn_buffered_reader(child.stdout.take()),
            stderr: spawn_buffered_reader(child.stderr.take()),
        },
        OutputMode::Streamed => PipedOutput::Streamed {
            stdout: spawn_streamed_reader(child.stdout.take(), "stdout"),
            stderr: spawn_streamed_reader(child.stderr.take(), "stderr"),
        },
        OutputMode::Interactive => PipedOutput::None,
    });

    let ready_path = format!("{}/ready", status_dir);
    loop {
        if Path::new(&ready_path).exists() {
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                cleanup_guard.clear_status();
                let exit_code = status.code().unwrap_or(1);
                if !matches!(output_mode, OutputMode::Interactive) {
                    let (out, err) = piped.take().unwrap_or(PipedOutput::None).join();
                    let mut err_msg = err;
                    if err_msg.is_empty() {
                        err_msg = format!(
                            "agent-sandbox: command exited before the sandbox became ready ({}).",
                            status
                        );
                    }
                    emit_json_envelope(
                        exit_code,
                        &out,
                        &stdout_payload,
                        err_msg.trim(),
                        None,
                        None,
                    );
                } else {
                    eprintln!(
                        "agent-sandbox: command exited before the sandbox became ready ({}).",
                        status
                    );
                }
                return Ok(exit_code);
            }
            Ok(None) => {}
            Err(e) => {
                cleanup_guard.clear_status();
                let _ = child.kill();
                let _ = child.wait();
                if !matches!(output_mode, OutputMode::Interactive) {
                    let (out, err) = piped.take().unwrap_or(PipedOutput::None).join();
                    let err_msg = format!(
                        "agent-sandbox: could not check sandbox readiness: {}\n{}",
                        e, err
                    );
                    emit_json_envelope(1, &out, &stdout_payload, err_msg.trim(), None, None);
                } else {
                    eprintln!("agent-sandbox: could not check sandbox readiness: {}", e);
                }
                return Ok(1);
            }
        }
        cleanup_guard.tick_status("starting command");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    cleanup_guard.finish_status();
    if let Err(e) = fs::write(format!("{}/ack", status_dir), "ack\n") {
        let _ = child.kill();
        let _ = child.wait();
        if !matches!(output_mode, OutputMode::Interactive) {
            let (out, err) = piped.take().unwrap_or(PipedOutput::None).join();
            let err_msg = format!(
                "agent-sandbox: could not acknowledge sandbox readiness: {}\n{}",
                e, err
            );
            emit_json_envelope(1, &out, &stdout_payload, err_msg.trim(), None, None);
        } else {
            eprintln!(
                "agent-sandbox: could not acknowledge sandbox readiness: {}",
                e
            );
        }
        return Ok(1);
    }
    if !matches!(output_mode, OutputMode::Interactive) {
        let status = child.wait();
        let exit_code = match status {
            Ok(st) => st.code().unwrap_or(1),
            Err(e) => {
                emit_json_envelope(
                    1,
                    "",
                    &stdout_payload,
                    &format!("Failed to wait for podman: {}", e),
                    None,
                    None,
                );
                return Ok(1);
            }
        };
        let (out, err) = piped.take().unwrap_or(PipedOutput::None).join();
        let net = cleanup_guard.collect_network_summary();
        emit_json_envelope(exit_code, &out, &stdout_payload, &err, Some(net), None);
        Ok(exit_code)
    } else {
        match child.wait() {
            Ok(st) => Ok(st.code().unwrap_or(1)),
            Err(e) => {
                eprintln!("Failed to wait for podman: {}", e);
                Ok(1)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_mounts_at_local_share_are_detected_in_podman_argument_forms() {
        assert!(volume_targets(
            &["-v".into(), "source:/home/user/.local/share".into()],
            LOCAL_SHARE_DIR
        ));
        assert!(volume_targets(
            &["-v".into(), LOCAL_SHARE_DIR.into()],
            LOCAL_SHARE_DIR
        ));
        assert!(volume_targets(
            &["--volume".into(), LOCAL_SHARE_DIR.into()],
            LOCAL_SHARE_DIR
        ));
        assert!(volume_targets(
            &[format!("--volume={}", LOCAL_SHARE_DIR)],
            LOCAL_SHARE_DIR
        ));
        assert!(volume_targets(
            &["-v".into(), "source:/home/user/.local/share/".into()],
            LOCAL_SHARE_DIR
        ));
        assert!(volume_targets(
            &["--mount=type=bind,dst=/home/user/.local/share".into()],
            LOCAL_SHARE_DIR
        ));
        assert!(volume_targets(
            &["--tmpfs".into(), "/home/user/.local/share:rw".into()],
            LOCAL_SHARE_DIR
        ));
        assert!(!volume_targets(
            &["-v".into(), "source:/home/user/.local/share/devenv".into()],
            LOCAL_SHARE_DIR
        ));
    }

    #[test]
    fn jsonl_from_an_agent_becomes_one_array_element_per_event() {
        let (value, format) =
            StdoutPayload::Json.render("{\"type\":\"start\"}\n{\"type\":\"end\"}\n");
        assert_eq!(format, "json");
        assert_eq!(
            value,
            serde_json::json!([{"type": "start"}, {"type": "end"}])
        );
    }

    #[test]
    fn a_single_result_object_becomes_a_one_element_array() {
        // claude's `--output-format json` prints one object, pi's `--mode json` a
        // line per event. Both arrive as an array, so a caller can iterate without
        // knowing which agent produced it.
        let (value, format) = StdoutPayload::Json.render("{\"is_error\":false}");
        assert_eq!(format, "json");
        assert_eq!(value, serde_json::json!([{"is_error": false}]));
    }

    #[test]
    fn a_pretty_printed_object_spanning_lines_still_parses() {
        let (value, format) = StdoutPayload::Json.render("{\n  \"a\": 1\n}\n");
        assert_eq!(format, "json");
        assert_eq!(value, serde_json::json!([{"a": 1}]));
    }

    #[test]
    fn output_that_is_not_json_is_reported_as_the_text_it_is() {
        let (value, format) = StdoutPayload::Json.render("panic: everything\n");
        assert_eq!(format, "text");
        assert_eq!(value, serde_json::json!("panic: everything\n"));
    }

    #[test]
    fn a_trailing_non_json_line_does_not_silently_drop_the_events_before_it() {
        // All or nothing: half an event stream reported as a clean array would be
        // worse than the text, which at least still has the warning in it.
        let (value, format) = StdoutPayload::Json.render("{\"type\":\"start\"}\nwarning: quota\n");
        assert_eq!(format, "text");
        assert_eq!(
            value,
            serde_json::json!("{\"type\":\"start\"}\nwarning: quota\n")
        );
    }

    #[test]
    fn a_text_payload_is_never_parsed_even_when_it_would_have_parsed() {
        // An agent nobody asked for JSON may still print a JSON-looking line. The
        // envelope's shape follows what the launcher asked for, not what it got.
        let (value, format) = StdoutPayload::Text.render("{\"looks\":\"structured\"}");
        assert_eq!(format, "text");
        assert_eq!(value, serde_json::json!("{\"looks\":\"structured\"}"));
    }

    #[test]
    fn a_bare_host_loopback_port_maps_to_the_same_number_inside() {
        assert_eq!(
            parse_host_loopback_ports("9222").unwrap(),
            vec![HostPort {
                host: 9222,
                sandbox: 9222
            }]
        );
    }

    #[test]
    fn host_loopback_ports_take_a_sandbox_side_remap_and_a_list() {
        // HOST:SANDBOX, in that order: the host's port is the one the operator
        // already knows, and the sandbox side is what moves to avoid a clash.
        assert_eq!(
            parse_host_loopback_ports("9222:19222,5432").unwrap(),
            vec![
                HostPort {
                    host: 9222,
                    sandbox: 19222
                },
                HostPort {
                    host: 5432,
                    sandbox: 5432
                }
            ]
        );
    }

    #[test]
    fn nix_serve_uses_a_free_sandbox_port_without_overflowing() {
        assert_eq!(choose_nix_serve_internal_port(&[]), Some(7419));
        assert_eq!(
            choose_nix_serve_internal_port(&[
                HostPort {
                    host: 9000,
                    sandbox: 7419
                },
                HostPort {
                    host: 9001,
                    sandbox: 7420
                }
            ]),
            Some(7421)
        );
        assert_eq!(
            choose_nix_serve_internal_port(&[HostPort {
                host: 9000,
                sandbox: u16::MAX
            }]),
            Some(7419)
        );
    }

    #[test]
    fn nix_cache_port_is_not_advertised_as_a_user_host_loopback_mapping() {
        let ports = [
            HostPort {
                host: 3000,
                sandbox: 3000,
            },
            HostPort {
                host: 45001,
                sandbox: 7419,
            },
        ];
        assert_eq!(public_host_ports(&ports, Some(7419)), "3000");
        assert_eq!(public_host_ports(&ports, None), "3000,7419");
    }

    #[test]
    fn nix_serve_readiness_requires_a_successful_binary_cache_response() {
        assert!(nix_cache_info_response_ok(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nStoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n"
        ));
        assert!(!nix_cache_info_response_ok(
            "HTTP/1.1 200 OK\r\n\r\nnot a Nix cache\n"
        ));
        assert!(!nix_cache_info_response_ok(
            "HTTP/1.1 503 Service Unavailable\r\n\r\n"
        ));
    }

    #[test]
    fn nix_serve_probe_requests_the_binary_cache_info_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 256];
            let n = stream.read(&mut request).unwrap();
            assert!(String::from_utf8_lossy(&request[..n]).contains("GET /nix-cache-info"));
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nStoreDir: /nix/store\nWantMassQuery: 1\n",
                )
                .unwrap();
        });
        assert_eq!(probe_nix_serve(port), NixServeProbe::Ready);
        server.join().unwrap();
    }

    #[test]
    fn nix_serve_probe_reports_http_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 256];
            let _ = stream.read(&mut request);
            stream
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\nboom\n")
                .unwrap();
        });
        assert_eq!(
            probe_nix_serve(port),
            NixServeProbe::Error(
                "unexpected /nix-cache-info response: HTTP/1.1 500 Internal Server Error"
                    .to_string()
            )
        );
        server.join().unwrap();
    }

    #[test]
    fn nix_serve_defaults_to_daemon_when_socket_exists_and_remote_unset() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing-socket");
        let present = tmp.path().join("socket");
        fs::write(&present, "").unwrap();

        assert_eq!(nix_serve_remote_for(None, &missing), None);
        assert_eq!(nix_serve_remote_for(None, &present), Some("daemon"));
        assert_eq!(
            nix_serve_remote_for(Some(std::ffi::OsStr::new("")), &present),
            None
        );
        assert_eq!(
            nix_serve_remote_for(Some(std::ffi::OsStr::new("local")), &present),
            None
        );
    }

    fn browser(name: &str, cdp_port: u16) -> ctl::browser::Instance {
        ctl::browser::Instance {
            dir: format!("/run/user/1000/agent-sandbox-browser-{name}"),
            name: name.to_string(),
            cdp_port,
            pid: 1,
        }
    }

    #[test]
    fn attaching_a_browser_maps_its_cdp_port_straight_through() {
        let mut ports = Vec::new();
        assert_eq!(
            attach_browsers(&[browser("alice", 9222), browser("bob", 9223)], &mut ports),
            vec![("alice".to_string(), 9222), ("bob".to_string(), 9223)]
        );
        assert_eq!(
            ports,
            vec![
                HostPort {
                    host: 9222,
                    sandbox: 9222
                },
                HostPort {
                    host: 9223,
                    sandbox: 9223
                }
            ]
        );
    }

    /// The pair has to agree: whatever number the mapping puts the browser on
    /// inside is the number the agent is told to dial.  Advertising the host's
    /// 9222 while the listener is on 19222 points a CDP client at nothing.
    #[test]
    fn an_explicit_remap_wins_and_is_what_gets_advertised() {
        let mut ports = vec![HostPort {
            host: 9222,
            sandbox: 19222,
        }];
        assert_eq!(
            attach_browsers(&[browser("alice", 9222)], &mut ports),
            vec![("alice".to_string(), 19222)]
        );
        assert_eq!(
            ports,
            vec![HostPort {
                host: 9222,
                sandbox: 19222
            }],
            "a second mapping for the same host port would be a duplicate"
        );
    }

    /// Refused rather than silently dropped: an unmapped port is indisting-
    /// uishable from a service that is down once an agent is inside.
    #[test]
    fn host_loopback_ports_refuse_what_is_not_a_port() {
        for spec in ["0", "70000", "http", "9222:", "", "9222,,5432", "-1"] {
            assert!(
                parse_host_loopback_ports(spec).is_err(),
                "{:?} should not parse",
                spec
            );
        }
    }

    #[test]
    fn expand_v_roots_relative_paths_in_the_workspace() {
        let cwd = Path::new("/home/ada/repo");
        let expand = |source: &str, destination: &str, options: &str| {
            let mount = agents::MountDecl {
                source: source.to_string(),
                destination: destination.to_string(),
                options: options.to_string(),
            };
            expand_v(&mount, cwd, "/home/ada")
        };
        assert_eq!(
            expand("data", "/workspace/data", ""),
            "/home/ada/repo/data:/workspace/data"
        );
        assert_eq!(
            expand("cache", "tmp", "ro"),
            "/home/ada/repo/cache:/workspace/tmp:ro"
        );
        assert_eq!(expand(".", ".", ""), "/home/ada/repo:/workspace");
        assert_eq!(
            expand("~/.cache/x", "/cache", ""),
            "/home/ada/.cache/x:/cache"
        );
        assert_eq!(expand("~", "/h", ""), "/home/ada:/h");
        // Only a leading `~` is the home directory.
        assert_eq!(expand("backup~1", "/b", ""), "/home/ada/repo/backup~1:/b");
        assert_eq!(expand("~other/x", "/o", ""), "/home/ada/repo/~other/x:/o");
    }

    #[test]
    fn selinux_relabeling_follows_the_flag() {
        assert_eq!(enforce_selinux_mount_flags("/a:/b", true), "/a:/b:Z");
        assert_eq!(enforce_selinux_mount_flags("/a:/b:ro", true), "/a:/b:ro,Z");
        assert_eq!(enforce_selinux_mount_flags("/a:/b:ro", false), "/a:/b:ro");
        assert_eq!(enforce_selinux_mount_flags("/a:/b:ro,z", false), "/a:/b:ro");
        // Already labeled: not labeled twice.
        assert_eq!(
            enforce_selinux_mount_flags("/a:/b:rw,Z", true),
            "/a:/b:rw,Z"
        );
        assert_eq!(
            enforce_selinux_mount_flags("/nix:/nix:O", true),
            "/nix:/nix:O"
        );
        assert_eq!(
            enforce_selinux_mount_flags("/nix/store:/nix/store:ro", true),
            "/nix/store:/nix/store:ro"
        );
        assert_eq!(
            enforce_selinux_mount_flags("/nix/store/path:/nix/store/path:ro", true),
            "/nix/store/path:/nix/store/path:ro"
        );
    }

    #[test]
    fn declared_selinux_relabeling_skips_nix_store_ancestors() {
        assert_eq!(
            declared_mount_selinux_flags("/nix:/mnt:ro", true),
            "/nix:/mnt:ro"
        );
        assert_eq!(declared_mount_selinux_flags("/:host:ro", true), "/:host:ro");
    }

    #[test]
    fn declared_selinux_relabeling_skips_foreign_owned_sources() {
        let source = "/etc/passwd";
        use std::os::unix::fs::MetadataExt;
        if fs::metadata(source)
            .is_ok_and(|metadata| metadata.uid() != nix::unistd::getuid().as_raw())
        {
            assert_eq!(
                declared_mount_selinux_flags("/etc/passwd:/mnt/passwd:ro", true),
                "/etc/passwd:/mnt/passwd:ro"
            );
        }
    }

    #[test]
    fn selinux_relabeling_skips_sockets_owned_by_someone_else() {
        // Self-owned sockets (a forwarded SSH/gpg agent, in practice) are
        // unaffected: they still get relabeled like any other writable bind.
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("agent.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let sock = sock_path.to_str().unwrap();
        assert!(!is_foreign_socket(sock));
        assert_eq!(
            enforce_selinux_mount_flags(&format!("{}:/agent.sock:rw", sock), true),
            format!("{}:/agent.sock:rw,Z", sock)
        );

        // A path that is not a socket at all (the common case) is untouched
        // by the check.
        let file_path = dir.path().join("plain");
        fs::write(&file_path, "x").unwrap();
        assert!(!is_foreign_socket(file_path.to_str().unwrap()));

        // A path that does not exist -- most of this module's own test
        // fixtures -- is never treated as foreign either.
        assert!(!is_foreign_socket("/no/such/path"));
    }

    #[test]
    fn log_prompt_requires_both_terminals() {
        assert!(!should_prompt_for_log(false, true));
        assert!(!should_prompt_for_log(true, false));
        assert!(!should_prompt_for_log(false, false));
    }

    /// The saved name has to survive several sandboxes writing into one
    /// directory, so it carries the session word.
    #[test]
    fn saved_log_name_carries_the_session() {
        let mut guard = CleanupGuard::new();
        guard.session_word = "teapot".to_string();
        let name = guard.log_file_name();
        assert!(
            name.starts_with("agent-sandbox-connections-teapot-"),
            "{}",
            name
        );
        assert!(name.ends_with(".jsonl"), "{}", name);

        // A guard that never got a word still produces a usable name.
        assert!(CleanupGuard::new()
            .log_file_name()
            .starts_with("agent-sandbox-connections-session-"));
    }

    #[test]
    fn nix_serve_cleanup_terminates_its_process_group() {
        let mut child = ProcessCommand::new("sh")
            .args(["-c", "sleep 30 & wait"])
            .process_group(0)
            .spawn()
            .expect("spawn process group");
        let process_group = i32::try_from(child.id()).expect("valid process id");
        NIX_SERVE_PROCESS_GROUP.store(process_group, std::sync::atomic::Ordering::SeqCst);

        terminate_nix_serve_process_group();

        assert!(child.try_wait().expect("wait for group leader").is_some());
        assert_eq!(
            NIX_SERVE_PROCESS_GROUP.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[test]
    fn network_summary_proposed_policy_prefers_short_form_routes() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("connections.jsonl");
        let content = concat!(
            r#"{"ts":1,"host":"codeload.github.com","port":443,"verdict":"deny","method":"GET","path":"/**"}"#, "\n",
            r#"{"ts":2,"host":"api.github.com","port":443,"verdict":"deny","method":"GET","path":"/repos/octocat/Hello-World"}"#, "\n",
            r#"{"ts":3,"host":"package.elm-lang-org","port":443,"verdict":"deny","method":"POST","path":"/all-packages"}"#, "\n",
            r#"{"ts":4,"host":"example.com","port":443,"verdict":"deny","method":"CONNECT"}"#, "\n",
            r#"{"ts":5,"host":"10.0.0.1","port":80,"verdict":"deny","method":"GET","path":"/status"}"#, "\n",
            r#"{"ts":6,"host":"github.com","port":22,"verdict":"deny","method":"GET","path":"/"}"#, "\n",
        );
        std::fs::write(&log_path, content).unwrap();

        let mut guard = CleanupGuard::new();
        guard.sidecar_shared = dir.path().to_str().unwrap().to_string();

        let summary = guard.collect_network_summary();
        let proposed = summary.get("proposed_policy").and_then(|p| p.as_str()).unwrap();
        assert!(proposed.contains("\"GET codeload.github.com:443/**\""), "{proposed}");
        assert!(proposed.contains("\"GET api.github.com:443/repos/octocat/Hello-World\""), "{proposed}");
        assert!(proposed.contains("\"POST package.elm-lang-org:443/all-packages\""), "{proposed}");
        assert!(proposed.contains("\"example.com:443\""), "{proposed}");
        assert!(proposed.contains("\"10.0.0.1:80\""), "{proposed}");
        assert!(!proposed.contains("\"GET 10.0.0.1:80\""), "{proposed}");
        assert!(proposed.contains("\"github.com:22\""), "{proposed}");
        assert!(!proposed.contains("\"GET github.com:22\""), "{proposed}");
        assert!(proposed.contains("allow = ["), "{proposed}");
        assert!(!proposed.contains("allowed_hosts"), "{proposed}");
        assert!(!proposed.contains("allowed_routes"), "{proposed}");
    }
}
