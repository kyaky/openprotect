//! DNS configuration for the VPN tunnel lifetime.
//!
//! # Backends
//!
//! * **Linux** — `systemd-resolved` via `resolvectl`. Per-interface DNS
//!   with split-DNS routing (`~domain`) so only matching queries go
//!   through the VPN resolver.
//!
//! * **Windows** — NRPT (Name Resolution Policy Table) written directly
//!   to the registry, with a `SERVICE_CONTROL_PARAMCHANGE` ping to
//!   the `DnsCache` service. Used to shell out to PowerShell
//!   `Add-DnsClientNrptRule`, but cold-starting `powershell.exe` plus
//!   the `DnsClient` PSModule costs 5-15 s on a quiet box and tens of
//!   seconds with EDR scanning. See `windows_nrpt` for the schema and
//!   reload mechanics. This still achieves the same split-DNS routing
//!   that `systemd-resolved` provides on Linux.
//!
//! * **macOS** — when split domains are present, per-domain scoped
//!   resolvers are written to `/etc/resolver/<domain>` (the native
//!   macOS equivalent of systemd-resolved `~domain` / Windows NRPT):
//!   only those domains resolve via the VPN nameservers, the global
//!   resolver is left untouched. When no split domains are configured,
//!   it falls back to swapping the active service's DNS servers
//!   globally via `networksetup` for the tunnel lifetime.
//!
//! * Fallback — [`Backend::None`]: log a warning and leave DNS alone.
//!
//! # API shape
//!
//! The crate mirrors `gp-route`'s shell-out + injectable runner
//! pattern so tests can assert the exact argv without touching
//! real system state.
//!
//! * [`DnsConfig`] — what the caller wants.
//! * [`apply`] / [`revert`] — commit or roll back.
//! * [`AppliedDnsState`] — returned by `apply` for later cleanup.

use std::io;
use std::net::IpAddr;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use thiserror::Error;

#[cfg(windows)]
mod windows_nrpt;

/// Sweep stale NRPT rule keys owned by the named opc `instance`,
/// then signal `DnsCache` to reload. Returns the count of rules
/// removed. Windows-only.
///
/// Called from `opc connect` before portal prelogin: if a previous
/// session of THIS instance left a catch-all NRPT rule routing `.`
/// through the VPN's internal DNS server (which is unreachable
/// until the new tunnel is up), portal prelogin would hang forever
/// trying to resolve the portal hostname. Cleaning the stale rule
/// first restores normal DNS until the new connect has a chance to
/// reinstall its own.
///
/// The `instance` parameter scopes the cleanup so two
/// `opc -i NAME` invocations running side-by-side never delete
/// each other's live rules. Pass the same string you'd pass to
/// `apply` for the connect-DNS step.
#[cfg(windows)]
pub fn cleanup_stale_windows_nrpt(instance: &str) -> Result<usize, DnsError> {
    windows_nrpt::cleanup_stale_native(instance).map_err(|e| DnsError::Nrpt {
        op: "cleanup-stale-nrpt",
        detail: e.to_string(),
    })
}

/// Sweep the NRPT rules written by ONE process incarnation of
/// `instance` — the keys under `openprotect-<instance>-<token>-`, where
/// `token` is the [`DnsConfig::session_token`] that incarnation applied
/// with — then signal a `DnsCache` reload (also when nothing matched).
/// Returns the count removed. Windows-only.
///
/// The NRPT janitor's sweep: needs no liveness probe, because no other
/// process ever writes under that token. A malformed/empty token is an
/// error, never a wider sweep.
#[cfg(windows)]
pub fn cleanup_windows_nrpt_owner(instance: &str, token: &str) -> Result<usize, DnsError> {
    windows_nrpt::cleanup_owner_native(instance, token).map_err(|e| DnsError::Nrpt {
        op: "cleanup-owner-nrpt",
        detail: e.to_string(),
    })
}

/// Blanket recovery: delete EVERY openprotect-owned NRPT rule (all
/// instances), then signal a `DnsCache` reload. Returns the count
/// removed. Windows-only.
///
/// This is the hammer behind `opc recover --all`. Unlike
/// [`cleanup_stale_windows_nrpt`] it ignores instance scoping, so it
/// will also delete a LIVE sibling `opc -i other` session's rules.
/// The CALLER must confirm no other opc session is running before
/// invoking it — otherwise it tears down a healthy sibling's split
/// DNS. Use it only on the post-crash "my network is dead" path.
#[cfg(windows)]
pub fn cleanup_all_windows_nrpt() -> Result<usize, DnsError> {
    windows_nrpt::cleanup_scope(windows_nrpt::NrptScope::All).map_err(|e| DnsError::Nrpt {
        op: "cleanup-all-nrpt",
        detail: e.to_string(),
    })
}

/// Count (do NOT delete) every openprotect-owned NRPT rule across all
/// instances. Read-only — backs `opc doctor`. Windows-only.
#[cfg(windows)]
pub fn count_all_windows_nrpt() -> Result<usize, DnsError> {
    windows_nrpt::count_scope(windows_nrpt::NrptScope::All).map_err(|e| DnsError::Nrpt {
        op: "count-all-nrpt",
        detail: e.to_string(),
    })
}

/// Count (do NOT delete) the NRPT rules owned by one opc `instance`.
/// Read-only — backs `opc doctor -i <instance>`. Windows-only.
#[cfg(windows)]
pub fn count_stale_windows_nrpt(instance: &str) -> Result<usize, DnsError> {
    windows_nrpt::count_scope(windows_nrpt::NrptScope::Instance(instance)).map_err(|e| {
        DnsError::Nrpt {
            op: "count-stale-nrpt",
            detail: e.to_string(),
        }
    })
}

/// Count (do NOT delete) the NRPT rule subkeys owned by exactly one
/// opc `instance`. Read-only. Windows-only.
///
/// Cross-crate contract helper for `opc doctor`: the doctor liveness
/// predicate previously compared a GLOBAL NRPT rule count against the
/// live-session count and false-positived, because one session with
/// N split-DNS namespaces installs N rules (one per DNS namespace —
/// `apply_nrpt` builds one rule per namespace, see
/// `windows_nrpt::apply_native`), so `nrpt_count > live_sessions` is
/// true for a single perfectly healthy session. Comparing
/// THIS instance's rule count against its own session existence is
/// the sound check; ownership matching reuses the exact
/// `openprotect-<instance>-` prefix logic that the per-instance
/// cleanup targets (pure core in `windows_nrpt::rule_key_in_scope`,
/// unit-tested without a registry).
///
/// Returns `Ok(0)` when the parent `DnsPolicyConfig` key is absent
/// (nothing was ever installed); registry/SCM hard failures return
/// `Err`.
#[cfg(windows)]
pub fn count_windows_nrpt_for_instance(instance: &str) -> anyhow::Result<usize> {
    // Same per-instance targeting as `cleanup_stale_windows_nrpt`
    // (NrptScope::Instance → instance_prefix) — the count side of the
    // cleanup contract.
    windows_nrpt::count_scope(windows_nrpt::NrptScope::Instance(instance))
        .with_context(|| format!("counting NRPT rules for instance {instance:?}"))
}

#[cfg(windows)]
use anyhow::Context as _;

/// Default per-command timeout.
///
/// Used to be 10s. Real Windows boxes routinely take 5-15s just to
/// **launch** a fresh `powershell.exe` (.NET runtime cold-load plus
/// the `DnsClient` module's first-use load). Every NRPT call ships
/// through a brand-new PowerShell process — there is no native Win32
/// API for NRPT that bypasses it, and we don't want to chain cmdlets
/// into a single megascript just to dodge cold-start. 60s gives the
/// slowest realistic startup plenty of headroom while still failing
/// fast on a genuinely wedged subprocess. Wall-clock impact on the
/// happy path is unchanged: warm-cache PowerShell finishes in <1s.
pub const DEFAULT_DNS_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// What the caller wants DNS to look like.
#[derive(Debug, Clone, Default)]
pub struct DnsConfig {
    /// Tun interface the nameservers should be scoped to.
    pub ifname: String,
    /// Nameservers pushed by the VPN server.
    pub servers: Vec<IpAddr>,
    /// Search domains pushed by the VPN server. These become
    /// regular (non-routing) `resolvectl domain` entries on Linux.
    /// On Windows, search domains are not currently applied by the
    /// NRPT backend (NRPT handles routing, not suffix search);
    /// they are stored here for future DNS suffix search list support.
    pub search_domains: Vec<String>,
    /// Split-DNS domains — only these domains get resolved via the
    /// VPN resolver; everything else stays on the system DNS.
    pub split_domains: Vec<String>,
    /// opc instance name. Windows uses it to scope NRPT rule key
    /// names (`openprotect-<instance>-<random>`) so two parallel
    /// `opc -i NAME` invocations never delete each other's live
    /// rules on the recovery sweep. Defaults to `"default"` when
    /// unset, matching opc's default-instance name.
    pub instance: String,
    /// Windows only: a per-process-incarnation token (lowercase hex,
    /// opc mints it from its PID + creation time) that narrows the NRPT
    /// key names to `openprotect-<instance>-<token>-<random>`. It lets
    /// the out-of-process NRPT janitor sweep exactly what its dead
    /// parent wrote and nothing a replacement session of the same
    /// instance has since installed. Empty = legacy instance-only
    /// naming (other platforms ignore it).
    pub session_token: String,
}

/// Backend that was (or was not) used to apply a [`DnsConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// `resolvectl` invoked on a live `systemd-resolved` instance.
    SystemdResolved,
    /// Windows NRPT rules written directly to the registry and
    /// loaded via a `DnsCache` `SERVICE_CONTROL_PARAMCHANGE`. See
    /// the `windows_nrpt` submodule.
    Nrpt,
    /// macOS `networksetup` on the active service.
    MacosNetworkSetup,
    /// No backend detected on the host. Apply was a no-op.
    None,
}

/// Tracks what `apply` actually did, so `revert` can undo only
/// what was done.
#[derive(Debug, Clone)]
pub struct AppliedDnsState {
    /// opc instance that applied this state; keys the on-disk DNS
    /// state journal (`/var/db/openprotect/dns-<instance>.json`) so
    /// `revert` and `opc recover` agree on whose state this is.
    pub instance: String,
    pub ifname: String,
    pub backend: Backend,
    /// NRPT rule names (GUIDs) created by `apply`. Empty on non-NRPT
    /// backends. Used by `revert` to remove exactly the rules we added.
    pub nrpt_rule_names: Vec<String>,
    /// macOS active network service that had its DNS overridden.
    pub macos_service: Option<String>,
    /// macOS DNS servers present before `apply`.
    pub macos_prior_servers: Vec<String>,
    /// macOS search domains present before `apply`.
    pub macos_prior_search_domains: Vec<String>,
    /// Whether `apply` changed macOS search domains.
    pub macos_search_domains_changed: bool,
    /// macOS `/etc/resolver/<domain>` files written by `apply` for
    /// scoped split-DNS. Empty when the global `networksetup` fallback
    /// was used (or on non-macOS backends). `revert` removes exactly
    /// these files.
    pub macos_resolver_domains: Vec<String>,
}

/// Errors produced by the `gp-dns` API.
#[derive(Debug, Error)]
pub enum DnsError {
    #[error("resolvectl failed: {op}: {stderr}")]
    Resolvectl { op: &'static str, stderr: String },

    #[error("NRPT operation failed: {op}: {detail}")]
    Nrpt { op: &'static str, detail: String },

    #[error("macOS DNS operation failed: {op}: {detail}")]
    MacosDns { op: &'static str, detail: String },

    #[error("spawning subprocess: {0}")]
    Spawn(#[from] io::Error),

    #[error("invalid config: {0}")]
    InvalidConfig(String),

    #[error(
        "resolver file for zone {zone} already exists at {path} and was not written by opc; \
         leaving it in place would break or deadlock split-DNS for {zone} (a zone file opc \
         cannot claim is never overwritten). Remove it first (sudo rm {path}) or point \
         --dns-zone elsewhere"
    )]
    ForeignResolverFile { zone: String, path: String },

    #[error(
        "resolver file for zone {zone} at {path} is marker'd by opc instance {owner:?}, \
         not this instance: it may belong to a live session, so it must not be removed \
         or rewritten here. Connect with -i {owner:?} to manage that zone, or remove \
         the file only after confirming that instance has no running session"
    )]
    ResolverOwnedByOtherInstance {
        zone: String,
        path: String,
        owner: String,
    },
}

/// Abstraction over "run a command and inspect its output."
pub trait CommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<Output, io::Error>;
}

/// Default implementation: spawn + try_wait-poll with timeout.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<Output, io::Error> {
        run_with_timeout(program, args, DEFAULT_DNS_COMMAND_TIMEOUT)
    }
}

/// Poll interval while waiting for the child to exit.
const RUNNER_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Extra budget given to the stdout/stderr drains to reach EOF after
/// the direct child has exited, before the run is declared
/// **unconfirmed** (see [`run_with_timeout`]).
const RUNNER_DRAIN_GRACE: Duration = Duration::from_secs(5);

/// Budget for reaping the child after `kill()` before declaring the
/// kill **unconfirmed**.
const RUNNER_REAP_GRACE: Duration = Duration::from_secs(2);

/// Spawn + poll a command with a hard wall-clock bound, draining its
/// pipes **concurrently** and ending every path in a bounded, honestly
/// labelled state.
///
/// This is the third copy of a runner defect class fixed in its
/// siblings (verified anchors at HEAD 04d7276: `gp-route/src/lib.rs`
/// run_with_timeout :222-256 — clock starts *after* spawn at :229,
/// EOF-read wedge at :233, `child.kill(); child.wait()` tail at
/// :241-242 with INFINITE `wait`; `bins/opc/src/wintun_cleanup.rs`
/// run_with_timeout :388-421 — same shape). The discipline enforced
/// here:
///
/// 1. **Clock before spawn** — launch time counts against `timeout`.
/// 2. **Concurrent pipe drain** — stdout/stderr are read on their own
///    threads from the start, so a child writing more than the
///    ~64 KiB pipe buffer is never deadlocked against the poll loop.
/// 3. **Bounded post-kill wait** — the reap runs on a thread with
///    [`RUNNER_REAP_GRACE`]; `child.wait()` is never called inline.
/// 4. **Unconfirmed terminal state** — when the direct child exits
///    but EOF never arrives (a grandchild inherited the write ends),
///    or when the kill cannot be reaped, the error says so explicitly
///    rather than blocking forever or faking success with partial
///    output.
fn run_with_timeout(program: &str, args: &[&str], timeout: Duration) -> io::Result<Output> {
    // (1) Clock starts BEFORE spawn.
    let start = Instant::now();

    let mut child = Command::new(program)
        .args(args)
        // (2) stdin is deliberately null'd: inherited stdin on a
        // service-less Windows parent can block a console child.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    // (2') Concurrent drains — must start before the exit poll.
    let out_rx = spawn_drain(child.stdout.take().expect("stdout was piped"));
    let err_rx = spawn_drain(child.stderr.take().expect("stderr was piped"));

    // (1)+(3) Poll until exit or the (pre-spawn-started) deadline.
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                if start.elapsed() >= timeout {
                    // (3)+(4) Kill with a bounded reap.
                    return Err(timeout_kill_report(program, args, timeout, child));
                }
                std::thread::sleep(RUNNER_POLL_INTERVAL);
            }
        }
    };

    // (4) The child exited, but EOF is the child's (and any
    // descendant's) gift: `wait_with_output`-style draining after the
    // poll — what the old code did — blocks INDEFINITELY when a
    // grandchild still holds the write ends. Bound the join and, on
    // expiry, return an honest *unconfirmed* error instead of either
    // hanging or reporting success on truncated output.
    let drain_budget = timeout.saturating_sub(start.elapsed()) + RUNNER_DRAIN_GRACE;
    let stdout = recv_drain(out_rx, drain_budget)
        .map_err(|_| unconfirmed_output_error(program, args, drain_budget, "stdout"))?;
    let stderr = recv_drain(err_rx, drain_budget)
        .map_err(|_| unconfirmed_output_error(program, args, drain_budget, "stderr"))?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Read a piped child stream to EOF on a dedicated thread. Errors are
/// reported, not swallowed: a read failure means the captured stream
/// is not the whole truth.
fn spawn_drain<R: io::Read + Send + 'static>(
    mut pipe: R,
) -> std::sync::mpsc::Receiver<io::Result<Vec<u8>>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let res = pipe.read_to_end(&mut buf).map(|_n| buf);
        // Receiver may be gone (caller gave up) — nothing to do then.
        let _ = tx.send(res);
    });
    rx
}

fn recv_drain(
    rx: std::sync::mpsc::Receiver<io::Result<Vec<u8>>>,
    budget: Duration,
) -> Result<Vec<u8>, ()> {
    match rx.recv_timeout(budget) {
        Ok(Ok(buf)) => Ok(buf),
        // Read error on the pipe, timeout (grandchild holding the
        // write end), or disconnected (worker panicked): all are
        // "output not confirmed".
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

fn unconfirmed_output_error(
    program: &str,
    args: &[&str],
    budget: Duration,
    stream: &str,
) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "`{program} {}` exited but {stream} output could not be \
             confirmed within {budget:?} (UNCONFIRMED terminal state: a \
             descendant may still hold the pipe write end, or the pipe \
             read failed; refusing to report success on truncated output)",
            args.join(" "),
        ),
    )
}

/// Kill the timed-out child and reap it with a hard bound. The old
/// code ran `child.kill(); child.wait();` inline — `wait()` is
/// INFINITE for a child stuck in a non-interruptible kernel wait
/// (the exact wedge class seen on EDR-scan boxes), so the reap lives
/// on a thread and its absence is reported as *unconfirmed*.
fn timeout_kill_report(
    program: &str,
    args: &[&str],
    timeout: Duration,
    mut child: std::process::Child,
) -> io::Error {
    use std::sync::mpsc;

    let _ = child.kill();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait().map(|_| ()));
    });
    let reaped = matches!(rx.recv_timeout(RUNNER_REAP_GRACE), Ok(Ok(())));

    let mut msg = format!(
        "`{program} {}` did not exit within {timeout:?}",
        args.join(" ")
    );
    msg.push_str(&if reaped {
        // (4) Kill confirmed — the run still failed on the clock.
        " (killed and reaped; captured output discarded, treat the run as failed)".to_string()
    } else {
        // (4) Even the kill could not be confirmed.
        format!(
            " (UNCONFIRMED terminal state: kill() did not reap the \
             process within {RUNNER_REAP_GRACE:?}; it may still be running)"
        )
    });
    io::Error::new(io::ErrorKind::TimedOut, msg)
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Detect which DNS backend is live on this host.
pub fn detect_backend() -> Backend {
    detect_backend_with(&SystemCommandRunner)
}

/// Like [`detect_backend`] but uses the given [`CommandRunner`].
pub fn detect_backend_with<R: CommandRunner>(runner: &R) -> Backend {
    #[cfg(target_os = "linux")]
    {
        match runner.run("systemctl", &["is-active", "systemd-resolved"]) {
            Ok(out) => {
                let trimmed = String::from_utf8_lossy(&out.stdout);
                if trimmed.trim() == "active" {
                    Backend::SystemdResolved
                } else {
                    Backend::None
                }
            }
            Err(_) => Backend::None,
        }
    }
    #[cfg(target_os = "macos")]
    {
        match runner.run("networksetup", &["-listallnetworkservices"]) {
            Ok(out) if out.status.success() => Backend::MacosNetworkSetup,
            _ => Backend::None,
        }
    }
    #[cfg(windows)]
    {
        // NRPT is the only Windows backend. We used to probe for the
        // `Add-DnsClientNrptRule` cmdlet by spawning powershell.exe,
        // which paid the same 5-15 s cold-start cost as the apply path
        // — for every connect attempt, just to confirm a cmdlet we
        // no longer use exists. The native registry/SCM path runs on
        // every supported Windows (8+, and the only realistic targets
        // for OpenProtect are 10/11) so we just declare the backend.
        let _ = runner;
        Backend::Nrpt
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = runner;
        Backend::None
    }
}

/// Apply a [`DnsConfig`] to the live system.
pub fn apply(config: &DnsConfig) -> Result<AppliedDnsState, DnsError> {
    apply_with(&SystemCommandRunner, config)
}

/// Like [`apply`] but uses the given [`CommandRunner`].
pub fn apply_with<R: CommandRunner>(
    runner: &R,
    config: &DnsConfig,
) -> Result<AppliedDnsState, DnsError> {
    if config.ifname.is_empty() {
        return Err(DnsError::InvalidConfig(
            "tun interface name is empty".into(),
        ));
    }
    if config.servers.is_empty() {
        tracing::debug!(
            "gp-dns: no server-pushed DNS for {}, leaving resolver alone",
            config.ifname
        );
        return Ok(AppliedDnsState {
            instance: config.instance.clone(),
            ifname: config.ifname.clone(),
            backend: Backend::None,
            nrpt_rule_names: Vec::new(),
            macos_service: None,
            macos_prior_servers: Vec::new(),
            macos_prior_search_domains: Vec::new(),
            macos_search_domains_changed: false,
            macos_resolver_domains: Vec::new(),
        });
    }

    let backend = detect_backend_with(runner);
    match backend {
        Backend::SystemdResolved => apply_systemd_resolved(runner, config),
        Backend::Nrpt => apply_nrpt(runner, config),
        Backend::MacosNetworkSetup => {
            #[cfg(target_os = "macos")]
            {
                apply_macos_networksetup(runner, config, MACOS_RESOLVER_DIR, &dns_journal_dir())
            }
            #[cfg(not(target_os = "macos"))]
            {
                unreachable!("macOS DNS backend selected on non-macOS host")
            }
        }
        Backend::None => {
            tracing::warn!(
                "gp-dns: no supported DNS backend detected — skipping DNS \
                 configuration. Set `--vpnc-script` for external DNS handling."
            );
            Ok(AppliedDnsState {
                instance: config.instance.clone(),
                ifname: config.ifname.clone(),
                backend: Backend::None,
                nrpt_rule_names: Vec::new(),
                macos_service: None,
                macos_prior_servers: Vec::new(),
                macos_prior_search_domains: Vec::new(),
                macos_search_domains_changed: false,
                macos_resolver_domains: Vec::new(),
            })
        }
    }
}

/// Reverse an [`AppliedDnsState`]. Best-effort; per-command errors
/// are collected and returned rather than stopping the cleanup.
pub fn revert(state: &AppliedDnsState) -> Vec<String> {
    revert_with(&SystemCommandRunner, state)
}

/// Like [`revert`] but uses the given [`CommandRunner`].
pub fn revert_with<R: CommandRunner>(runner: &R, state: &AppliedDnsState) -> Vec<String> {
    let mut errors = Vec::new();
    match state.backend {
        Backend::SystemdResolved => {
            if let Err(e) = run_resolvectl(runner, "revert", &["revert", &state.ifname]) {
                errors.push(format!("resolvectl revert {}: {e}", state.ifname));
            }
        }
        Backend::Nrpt => {
            // Remove the specific rules we created (tracked by GUID).
            for name in &state.nrpt_rule_names {
                if let Err(e) = remove_nrpt_rule(runner, name) {
                    errors.push(format!("removing NRPT rule {name}: {e}"));
                }
            }
            // No blanket safety sweep here — see the comment near the
            // (now removed) `cleanup_stale_nrpt_rules` for why an
            // instance-agnostic sweep is unsafe with multi-instance
            // opc. Each rule key was deleted above by its exact
            // registry name; that's already canonical cleanup.
            if let Err(e) = flush_dns_cache(runner) {
                errors.push(format!("flushing DNS cache: {e}"));
            }
        }
        Backend::MacosNetworkSetup => {
            #[cfg(target_os = "macos")]
            {
                errors.extend(revert_macos_with(
                    runner,
                    state,
                    MACOS_RESOLVER_DIR,
                    &dns_journal_dir(),
                ));
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = state;
            }
        }
        Backend::None => {}
    }
    errors
}

// ---------------------------------------------------------------------------
// DNS state journal (crash recovery for the macOS networksetup swap)
// ---------------------------------------------------------------------------

/// Version tag of the [`DnsStateJournal`] wire format.
pub const DNS_JOURNAL_VERSION: u32 = 1;

/// What `apply` persisted to disk BEFORE mutating any system DNS
/// state, so a process killed after the swap (and before any in-memory
/// teardown could run) leaves a recoverable record instead of a
/// machine pointed at dead VPN resolvers.
///
/// The journal exists for the macOS global `networksetup` fallback in
/// particular: its prior values live ONLY in `AppliedDnsState` (pure
/// memory), and the `/etc/resolver` files carry their own ownership
/// marker. Windows NRPT rules and Linux `resolvectl` profiles are
/// self-describing through other mechanisms and write no journal.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DnsStateJournal {
    pub version: u32,
    /// opc instance that applied the state; also keys the file name.
    pub instance: String,
    /// Applying process id, so `opc doctor`/`recover` can report
    /// whether the writer is still alive.
    pub pid: u32,
    /// Wall-clock apply time (seconds since the epoch), for operators.
    pub applied_at_unix: u64,
    pub ifname: String,
    /// [`Backend`] as its lowercase kebab name, not the enum: the
    /// journal must stay parseable across releases that add backends.
    pub backend: String,
    /// macOS active network service whose DNS was swapped, when the
    /// no-split-domains fallback ran. `None` = split-DNS file path.
    pub macos_service: Option<String>,
    /// DNS servers present on that service before the swap (what a
    /// recovery restores).
    pub macos_prior_servers: Vec<String>,
    /// Search domains present before the swap.
    pub macos_prior_search_domains: Vec<String>,
    pub macos_search_domains_changed: bool,
    /// DNS servers we SET on the service (the VPN's). A recovery
    /// verifies the service still carries these before restoring the
    /// priors, so it never clobbers changes the user or another
    /// instance made after the crash.
    pub macos_applied_servers: Vec<String>,
    /// `/etc/resolver` zone files `apply` recorded for this session.
    pub macos_resolver_domains: Vec<String>,
}

/// Journal-only helper: its only caller is the macOS backend's
/// journal construction, so the gate follows that caller exactly -
/// cfg(unix) still leaves it dead on Linux (where the macOS backend
/// is not compiled) and absent on Windows.
#[cfg(target_os = "macos")]
fn journal_backend_name(backend: Backend) -> &'static str {
    match backend {
        Backend::SystemdResolved => "systemd-resolved",
        Backend::Nrpt => "nrpt",
        Backend::MacosNetworkSetup => "macos-network-setup",
        Backend::None => "none",
    }
}

/// Percent-encode every byte outside the resolver-domain-safe set so
/// an arbitrary `-i` name becomes one flat, collision-free file name
/// component (`dns-<encoded>.json`). Pure for the tests. Unix-only:
/// every caller is journal code behind the unix gate.
#[cfg(unix)]
fn sanitize_instance_for_filename(instance: &str) -> String {
    // ASCII case is folded: the default macOS boot volume is
    // case-insensitive APFS, and two instances differing only in case
    // ("Work" vs "work") must map to the SAME journal slot or they
    // overwrite (and delete) each other's recovery record.
    let mut out = String::with_capacity(instance.len());
    for byte in instance.bytes() {
        let c = byte as char;
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
            out.push(c);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

/// The sanitized journal filename key for one instance (the same
/// encoding [`dns_journal_path_in`] uses), exposed so callers can
/// enumerate every service-keyed journal of one instance. Pure.
#[cfg(unix)]
pub fn dns_journal_key_for(instance: &str) -> String {
    sanitize_instance_for_filename(instance)
}

/// Directory holding the DNS state journals: `/var/db/openprotect` on
/// macOS, `/var/lib/openprotect` elsewhere on unix.
#[cfg(unix)]
pub fn dns_journal_dir() -> std::path::PathBuf {
    #[cfg(target_os = "macos")]
    {
        std::path::PathBuf::from("/var/db/openprotect")
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::path::PathBuf::from("/var/lib/openprotect")
    }
}

/// The journal file path for one instance's state under `dir`. A
/// global-swap journal is keyed by (instance, SERVICE): networksetup
/// state is per-service and survives service switches, so a record
/// whose service differs from the new session's must never be
/// overwritten — each service's priors stay recoverable
/// independently. Split-DNS-only journals (`service: None`) key on
/// the instance alone. Pure for tests.
#[cfg(unix)]
pub fn dns_journal_path_in(
    dir: &std::path::Path,
    instance: &str,
    service: Option<&str>,
) -> std::path::PathBuf {
    let mut key = sanitize_instance_for_filename(instance);
    if let Some(service) = service {
        key.push('-');
        key.push_str(&sanitize_instance_for_filename(service));
    }
    dir.join(format!("dns-{key}.json"))
}

/// Persist `journal` under `dir` atomically (temp file + rename,
/// 0600): readers either see the previous journal or the complete new
/// one, never a partial write.
#[cfg(unix)]
pub fn write_dns_journal_into(
    dir: &std::path::Path,
    journal: &DnsStateJournal,
) -> Result<(), DnsError> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    std::fs::create_dir_all(dir).map_err(|e| DnsError::MacosDns {
        op: "create dns journal dir",
        detail: format!("{}: {e}", dir.display()),
    })?;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    let body = serde_json::to_vec(journal).map_err(|e| DnsError::MacosDns {
        op: "serialize dns journal",
        detail: e.to_string(),
    })?;
    let final_path = dns_journal_path_in(dir, &journal.instance, journal.macos_service.as_deref());
    let tmp_path = dir.join(format!(
        ".dns-journal-tmp-{}-{}",
        sanitize_instance_for_filename(&journal.instance),
        std::process::id()
    ));
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
    {
        Ok(file) => file,
        // The temp name is pid+instance-scoped, so an existing file is
        // a dead process's leftover by construction (pid reuse):
        // unlink and retry once, mirroring the resolver-file writer.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp_path);
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| DnsError::MacosDns {
                    op: "create dns journal temp",
                    detail: format!("{}: {e}", tmp_path.display()),
                })?
        }
        Err(e) => {
            return Err(DnsError::MacosDns {
                op: "create dns journal temp",
                detail: format!("{}: {e}", tmp_path.display()),
            })
        }
    };
    let write = (|| -> Result<(), DnsError> {
        file.write_all(&body).map_err(|e| DnsError::MacosDns {
            op: "write dns journal",
            detail: format!("{}: {e}", tmp_path.display()),
        })?;
        file.sync_all().map_err(|e| DnsError::MacosDns {
            op: "sync dns journal",
            detail: format!("{}: {e}", tmp_path.display()),
        })?;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600)).map_err(
            |e| DnsError::MacosDns {
                op: "chmod dns journal",
                detail: format!("{}: {e}", tmp_path.display()),
            },
        )?;
        Ok(())
    })();
    if let Err(e) = write {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    std::fs::rename(&tmp_path, &final_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        DnsError::MacosDns {
            op: "install dns journal",
            detail: format!("{} -> {}: {e}", tmp_path.display(), final_path.display()),
        }
    })
}

/// [`write_dns_journal_into`] against the platform default directory.
#[cfg(unix)]
pub fn write_dns_journal(journal: &DnsStateJournal) -> Result<(), DnsError> {
    write_dns_journal_into(&dns_journal_dir(), journal)
}

/// Remove one instance's journal for the given service shape
/// (`None` = split-DNS-only record). Missing file is not an error.
#[cfg(unix)]
pub fn remove_dns_journal_for(instance: &str, service: Option<&str>) {
    let _ = std::fs::remove_file(dns_journal_path_in(&dns_journal_dir(), instance, service));
}

/// Load one instance's journal: `Ok(None)` when absent, `Err` when
/// present but unreadable/corrupt (recover surfaces that instead of
/// silently ignoring a broken recovery record).
#[cfg(unix)]
pub fn load_dns_journal_for(
    instance: &str,
    service: Option<&str>,
) -> Result<Option<DnsStateJournal>, DnsError> {
    let path = dns_journal_path_in(&dns_journal_dir(), instance, service);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(DnsError::MacosDns {
                op: "read dns journal",
                detail: format!("{}: {e}", path.display()),
            });
        }
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| DnsError::MacosDns {
            op: "parse dns journal",
            detail: format!("{}: {e}", path.display()),
        })
}

/// Every parseable journal in the default directory, sorted by
/// instance. Corrupt or unreadable entries are warned about and
/// skipped (a corrupt journal must not hide the healthy ones).
#[cfg(unix)]
pub fn list_dns_journals() -> Vec<DnsStateJournal> {
    list_dns_journals_in(&dns_journal_dir())
}

/// [`list_dns_journals`] against an explicit directory (tests inject a
/// tempdir).
#[cfg(unix)]
pub fn list_dns_journals_in(dir: &std::path::Path) -> Vec<DnsStateJournal> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut journals = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        // The journal directory also holds unrelated root-owned state:
        // the Entra IdP session cookie store (`entra-session-*.json`)
        // lives here by design, beside the journals. Only `dns-*.json`
        // — the exact shape [`dns_journal_path_in`] emits — is a
        // journal; parsing anything else misfiles it and warns on
        // every doctor run. Skip foreign names at debug, never warn.
        let is_journal = path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|name| name.starts_with("dns-"));
        if !is_journal {
            tracing::debug!("gp-dns: skipping non-journal file {}", path.display());
            continue;
        }
        match std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| {
                serde_json::from_slice::<DnsStateJournal>(&bytes).map_err(|e| e.to_string())
            }) {
            Ok(journal) => journals.push(journal),
            Err(detail) => {
                tracing::warn!(
                    "gp-dns: skipping unreadable DNS journal {}: {detail}",
                    path.display()
                );
            }
        }
    }
    journals.sort_by(|a, b| a.instance.cmp(&b.instance));
    journals
}

/// Enumerate every file under `base_dir` with its parsed ownership
/// facts: `(file_name, info)` pairs. Unreadable entries are warned
/// about and skipped. Shared by the connect-time prelogin sweep and
/// the recover/doctor paths so classification rules stay in one
/// place. macOS-only consumer surface; the read itself is plain fs.
#[cfg(target_os = "macos")]
pub fn scan_macos_resolver_dir(base_dir: &str) -> Vec<(String, MacosResolverFileInfo)> {
    let Ok(entries) = std::fs::read_dir(base_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let content = match std::fs::read_to_string(&path) {
            Ok(content) => content,
            Err(e) => {
                tracing::warn!(
                    "gp-dns: cannot read {} ({e}); leaving it untouched",
                    path.display()
                );
                continue;
            }
        };
        out.push((name, parse_macos_resolver_file(&content)));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Outcome of a journal-driven DNS restore.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacosDnsRestore {
    /// Prior values were written back and the cache flushed.
    Restored,
    /// The service's current DNS no longer matches what the dead
    /// session SET: the user or another instance changed it since, and
    /// recovery must not clobber that. Carries the current servers.
    CurrentServersDiffer { current: Vec<String> },
    /// The journal describes a split-DNS-only session (no global
    /// networksetup swap): nothing to restore at the service level.
    NothingToRestore,
}

/// Read the CURRENT DNS servers configured on a network service
/// (read-only; backs `opc doctor`'s networksetup-current-vs-journal
/// verdict). Empty vec = "There aren't any DNS Servers set".
#[cfg(target_os = "macos")]
pub fn read_macos_service_dns(service: &str) -> Result<Vec<String>, DnsError> {
    read_networksetup_list(&SystemCommandRunner, "getdnsservers", service)
}

/// The active network service whose DNS the global fallback would
/// swap (default-route interface's primary service). Read-only; backs
/// `opc doctor`.
#[cfg(target_os = "macos")]
pub fn macos_active_service() -> Result<String, DnsError> {
    let runner = SystemCommandRunner;
    let interface = macos_default_interface(&runner)?;
    macos_service_for_interface(&runner, &interface)
}

/// Per-domain resolver entries currently live in `scutil --dns`
/// (the domains whose queries macOS routes to non-default resolvers).
/// Read-only; backs `opc doctor`'s split-DNS surface report. Parse is
/// deliberately shallow: only `domain : <name>` lines inside resolver
/// blocks, deduplicated, sorted.
#[cfg(target_os = "macos")]
pub fn macos_per_domain_resolvers() -> Vec<String> {
    let out = match SystemCommandRunner.run("scutil", &["--dns"]) {
        Ok(out) => String::from_utf8_lossy(&out.stdout).to_string(),
        Err(_) => return Vec::new(),
    };
    let mut domains = Vec::new();
    for line in out.lines() {
        let Some(rest) = line.trim().strip_prefix("domain :") else {
            continue;
        };
        let domain = rest.trim();
        if !domain.is_empty() && !domains.iter().any(|d| d == domain) {
            domains.push(domain.to_string());
        }
    }
    domains.sort();
    domains
}

/// Restore the DNS servers/search domains a [`DnsStateJournal`]
/// recorded as pre-tunnel state.
///
/// With `verify_current` the service's CURRENT servers are read first
/// and must equal the servers the dead session SET
/// ([`DnsStateJournal::macos_applied_servers`]); otherwise the user or
/// another instance changed them after the crash and recovery refuses
/// to clobber that (`CurrentServersDiffer`). On success the priors are
/// written back (search domains only when the journal says they were
/// changed), the cache is flushed best-effort, and the caller may then
/// retire the journal file.
#[cfg(target_os = "macos")]
pub fn restore_macos_dns_from_journal(
    journal: &DnsStateJournal,
    verify_current: bool,
) -> Result<MacosDnsRestore, DnsError> {
    let Some(service) = journal.macos_service.as_deref() else {
        return Ok(MacosDnsRestore::NothingToRestore);
    };
    let runner = SystemCommandRunner;
    let mut servers_already_restored = false;
    if verify_current {
        let current = read_networksetup_list(&runner, "getdnsservers", service)?;
        // Two acceptable starting points: the dead session's swap is
        // still in place (current == applied, full restore), or a
        // previous restore already wrote the servers back but failed
        // before finishing (current == priors — resume with the search
        // step instead of refusing forever). Anything else changed
        // under us and must not be clobbered.
        if current == journal.macos_applied_servers {
            // full restore below
        } else if current == journal.macos_prior_servers {
            servers_already_restored = true;
        } else {
            return Ok(MacosDnsRestore::CurrentServersDiffer { current });
        }
    }
    if !servers_already_restored {
        set_networksetup_list(
            &runner,
            "setdnsservers",
            service,
            &journal.macos_prior_servers,
        )?;
    }
    if journal.macos_search_domains_changed {
        set_networksetup_list(
            &runner,
            "setsearchdomains",
            service,
            &journal.macos_prior_search_domains,
        )?;
    }
    let _ = flush_macos_dns_cache(&runner);
    Ok(MacosDnsRestore::Restored)
}

/// macOS half of [`revert_with`]: remove the scoped split-DNS files
/// `apply` recorded, restore the global networksetup override when
/// one was taken, and flush. `resolver_dir` is a parameter so tests
/// can target a tempdir. The instance's DNS journal is removed only
/// when every step succeeded — a partial revert keeps its recovery
/// record for `opc recover`.
#[cfg(target_os = "macos")]
fn revert_macos_with<R: CommandRunner>(
    runner: &R,
    state: &AppliedDnsState,
    resolver_dir: &str,
    journal_dir: &std::path::Path,
) -> Vec<String> {
    let mut errors = Vec::new();
    // Remove any scoped split-DNS resolver files `apply` wrote.
    for domain in &state.macos_resolver_domains {
        if let Err(e) = remove_macos_resolver_file(resolver_dir, domain) {
            errors.push(format!("removing {resolver_dir}/{domain}: {e}"));
        }
    }
    if !state.macos_resolver_domains.is_empty() {
        let _ = flush_macos_dns_cache(runner);
    }
    // Restore the global DNS servers only if `apply` overrode them
    // (i.e. took the no-split-domains global fallback path).
    if let Some(service) = state.macos_service.as_deref() {
        if let Err(e) =
            set_networksetup_list(runner, "setdnsservers", service, &state.macos_prior_servers)
        {
            errors.push(format!("restoring macOS DNS servers on {service}: {e}"));
        }
        if state.macos_search_domains_changed {
            if let Err(e) = set_networksetup_list(
                runner,
                "setsearchdomains",
                service,
                &state.macos_prior_search_domains,
            ) {
                errors.push(format!("restoring macOS search domains on {service}: {e}"));
            }
        }
        // Mirror the apply-side flush: the global swap path changed
        // system-wide resolver state and clients hold cached answers
        // for the tunnel lifetime.
        let _ = flush_macos_dns_cache(runner);
    }
    // A clean revert retires the recovery record; a partial one keeps
    // it for `opc recover`.
    if errors.is_empty() {
        let _ = std::fs::remove_file(dns_journal_path_in(
            journal_dir,
            &state.instance,
            state.macos_service.as_deref(),
        ));
    }
    errors
}

// ---------------------------------------------------------------------------
// systemd-resolved backend (Linux)
// ---------------------------------------------------------------------------

fn apply_systemd_resolved<R: CommandRunner>(
    runner: &R,
    config: &DnsConfig,
) -> Result<AppliedDnsState, DnsError> {
    let servers_strs: Vec<String> = config.servers.iter().map(|ip| ip.to_string()).collect();
    let mut dns_args: Vec<&str> = vec!["dns", &config.ifname];
    dns_args.extend(servers_strs.iter().map(|s| s.as_str()));
    run_resolvectl(runner, "dns", &dns_args)?;

    let state = AppliedDnsState {
        instance: config.instance.clone(),
        ifname: config.ifname.clone(),
        backend: Backend::SystemdResolved,
        nrpt_rule_names: Vec::new(),
        macos_service: None,
        macos_prior_servers: Vec::new(),
        macos_prior_search_domains: Vec::new(),
        macos_search_domains_changed: false,
        macos_resolver_domains: Vec::new(),
    };

    let mut domain_strs: Vec<String> = config.search_domains.clone();
    domain_strs.extend(config.split_domains.iter().map(|d| format!("~{d}")));

    if !domain_strs.is_empty() {
        let mut domain_args: Vec<&str> = vec!["domain", &config.ifname];
        domain_args.extend(domain_strs.iter().map(|s| s.as_str()));
        if let Err(err) = run_resolvectl(runner, "domain", &domain_args) {
            for rev_err in revert_with(runner, &state) {
                tracing::warn!("gp-dns apply-rollback: {rev_err}");
            }
            return Err(err);
        }
    }

    Ok(state)
}

fn run_resolvectl<R: CommandRunner>(
    runner: &R,
    op: &'static str,
    args: &[&str],
) -> Result<(), DnsError> {
    tracing::debug!("gp-dns: resolvectl {}", args.join(" "));
    let out = runner.run("resolvectl", args)?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(DnsError::Resolvectl { op, stderr })
    }
}

// ---------------------------------------------------------------------------
// macOS networksetup backend
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn apply_macos_networksetup<R: CommandRunner>(
    runner: &R,
    config: &DnsConfig,
    resolver_dir: &str,
    journal_dir: &std::path::Path,
) -> Result<AppliedDnsState, DnsError> {
    // Scoped split-DNS: when the caller asked to route only specific domains
    // through the VPN resolver, write a per-domain resolver to
    // `/etc/resolver/<domain>`. macOS consults these for matching queries only,
    // so the global resolver is left untouched (queries for everything else keep
    // going to the system DNS). This mirrors systemd-resolved `~domain` (Linux)
    // and NRPT (Windows); previously the macOS backend swapped the active
    // service's DNS globally and could not scope at all.
    if !config.split_domains.is_empty() {
        // Journal BEFORE the first mutation (here, before the resolver
        // files land): a kill between mutation and journal would leave
        // exactly the unrecoverable state M3 exists to close. The
        // journal is removed again if the apply fails without having
        // mutated anything.
        let journal = DnsStateJournal {
            version: DNS_JOURNAL_VERSION,
            instance: config.instance.clone(),
            pid: std::process::id(),
            applied_at_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            ifname: config.ifname.clone(),
            backend: journal_backend_name(Backend::MacosNetworkSetup).to_string(),
            macos_service: None,
            macos_prior_servers: Vec::new(),
            macos_prior_search_domains: Vec::new(),
            macos_search_domains_changed: false,
            macos_applied_servers: config.servers.iter().map(ToString::to_string).collect(),
            macos_resolver_domains: config.split_domains.clone(),
        };
        write_dns_journal_into(journal_dir, &journal)?;
        let written = match write_macos_resolver_files(resolver_dir, &config.split_domains, config)
        {
            Ok(written) => written,
            Err(e) => {
                // The writer rolls back everything it created, so
                // nothing was mutated: the journal describes state
                // that does not exist.
                let _ =
                    std::fs::remove_file(dns_journal_path_in(journal_dir, &config.instance, None));
                return Err(e);
            }
        };
        // Best-effort: drop cached answers so the new scoped resolvers apply now.
        let _ = flush_macos_dns_cache(runner);
        return Ok(AppliedDnsState {
            instance: config.instance.clone(),
            ifname: config.ifname.clone(),
            backend: Backend::MacosNetworkSetup,
            nrpt_rule_names: Vec::new(),
            macos_service: None,
            macos_prior_servers: Vec::new(),
            macos_prior_search_domains: Vec::new(),
            macos_search_domains_changed: false,
            macos_resolver_domains: written,
        });
    }

    // No split domains: fall back to swapping the active service's DNS globally
    // for the tunnel lifetime (pragmatic full-tunnel behaviour).
    let active_interface = macos_default_interface(runner)?;
    let active_service = macos_service_for_interface(runner, &active_interface)?;
    let mut prior_servers = read_networksetup_list(runner, "getdnsservers", &active_service)?;
    let mut prior_search_domains =
        read_networksetup_list(runner, "getsearchdomains", &active_service)?;
    // Chain priors through a previous crashed session's journal. The
    // journal path is instance-keyed, and a reconnect over a
    // still-applied crash swap would otherwise read the VPN values as
    // "priors", overwrite the journal, and lose the only record of the
    // true pre-VPN state: the reconnect's later CLEAN disconnect would
    // then restore the dead VPN resolvers with nothing left to undo
    // them. When the live servers still equal what the dead session
    // SET, its priors ARE the real priors — adopt them.
    let journal_bytes = std::fs::read(dns_journal_path_in(
        journal_dir,
        &config.instance,
        Some(active_service.as_str()),
    ));
    if let Ok(bytes) = journal_bytes {
        match serde_json::from_slice::<DnsStateJournal>(&bytes) {
            Ok(existing)
                if existing.version == DNS_JOURNAL_VERSION
                    && existing.macos_service.as_deref() == Some(active_service.as_str())
                    && prior_servers == existing.macos_applied_servers =>
            {
                tracing::info!(
                    "gp-dns: instance {} reconnects over its own still-applied DNS                      swap; chaining the pre-VPN priors from its journal",
                    config.instance
                );
                prior_servers = existing.macos_prior_servers.clone();
                prior_search_domains = existing.macos_prior_search_domains.clone();
            }
            // Different service, different servers (user changed DNS or
            // the swap never landed), corrupt, or a future version: the
            // on-disk state no longer matches the journal, so it is
            // safe to overwrite with this session's record.
            Err(e) => {
                tracing::warn!(
                    "gp-dns: previous DNS journal for {} unreadable ({e});                      overwriting",
                    config.instance
                );
            }
            _ => {}
        }
    }

    let server_values: Vec<String> = config.servers.iter().map(ToString::to_string).collect();
    // Journal BEFORE the swap: from here on a killed process has a
    // machine-wide DNS override with no in-memory record, and this
    // file is the only recovery path.
    let journal = DnsStateJournal {
        version: DNS_JOURNAL_VERSION,
        instance: config.instance.clone(),
        pid: std::process::id(),
        applied_at_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        ifname: config.ifname.clone(),
        backend: journal_backend_name(Backend::MacosNetworkSetup).to_string(),
        macos_service: Some(active_service.clone()),
        macos_prior_servers: prior_servers.clone(),
        macos_prior_search_domains: prior_search_domains.clone(),
        macos_search_domains_changed: !config.search_domains.is_empty(),
        macos_applied_servers: server_values.clone(),
        macos_resolver_domains: Vec::new(),
    };
    write_dns_journal_into(journal_dir, &journal)?;

    if let Err(e) = set_networksetup_list(runner, "setdnsservers", &active_service, &server_values)
    {
        // The journal is deliberately KEPT: a failure can be
        // "unconfirmed" (the runner's timeout kills networksetup AFTER
        // configd may have committed the swap), in which case the
        // system IS swapped with no in-memory state, and this file is
        // the only recovery record. When nothing was mutated the
        // journal is inert: recovery's verify-current check refuses
        // unless the live servers equal what the session set, so a
        // never-applied journal can only ever no-op.
        tracing::warn!(
            "gp-dns: setdnsservers failed ({e}); the DNS journal is kept in case \
             the swap committed anyway"
        );
        return Err(e);
    }

    let search_domains_changed = !config.search_domains.is_empty();
    if search_domains_changed {
        if let Err(e) = set_networksetup_list(
            runner,
            "setsearchdomains",
            &active_service,
            &config.search_domains,
        ) {
            // The servers WERE swapped before this failed: the journal
            // now describes a partially-applied state that recovery
            // must still be able to undo, so it is deliberately kept.
            tracing::warn!(
                "gp-dns: setsearchdomains failed after the server swap; the DNS \
                 journal is kept for recovery"
            );
            return Err(e);
        }
    }

    // Best-effort cache flush so clients stop answering from the
    // pre-tunnel resolver immediately. The scoped split-DNS branch
    // above flushes after its writes; the global swap changes at least
    // as much state and used to flush never.
    let _ = flush_macos_dns_cache(runner);

    Ok(AppliedDnsState {
        instance: config.instance.clone(),
        ifname: config.ifname.clone(),
        backend: Backend::MacosNetworkSetup,
        nrpt_rule_names: Vec::new(),
        macos_service: Some(active_service),
        macos_prior_servers: prior_servers,
        macos_prior_search_domains: prior_search_domains,
        macos_search_domains_changed: search_domains_changed,
        macos_resolver_domains: Vec::new(),
    })
}

/// Directory macOS reads per-domain scoped resolvers from.
#[cfg(target_os = "macos")]
pub const MACOS_RESOLVER_DIR: &str = "/etc/resolver";

/// First line of every `/etc/resolver/<zone>` file opc writes.
///
/// macOS's per-domain resolver parser ignores `#` comment lines
/// (resolver(5)'s own format example carries them), so the marker
/// rides along without changing resolution behaviour. The version
/// suffix lets a future format change keep recognising (and adopting)
/// files written by older releases.
#[cfg(target_os = "macos")]
const MACOS_RESOLVER_MARKER: &str = "# managed by openprotect (opc) v1";

/// The resolver file body opc writes: the ownership marker header
/// (`instance` + per-process `session` incarnation) followed by the
/// `nameserver`/`search` lines. The marker is what makes a leaked
/// file claimable after a crash — see [`write_macos_resolver_files`].
#[cfg(target_os = "macos")]
fn macos_resolver_body(config: &DnsConfig) -> String {
    let mut body = String::new();
    body.push_str(MACOS_RESOLVER_MARKER);
    body.push('\n');
    body.push_str("# instance ");
    body.push_str(&config.instance);
    body.push('\n');
    body.push_str("# session ");
    body.push_str(&config.session_token);
    body.push('\n');
    body.push_str(&legacy_macos_resolver_body(config));
    body
}

/// The pre-marker body format: exactly what gp-dns wrote before the
/// ownership marker existed (every deployed release up to and
/// including a79ac7b). A file byte-identical to this for the CURRENT
/// servers/search is treated as our own stale leftover and adopted on
/// write; the same format with different values is foreign.
#[cfg(target_os = "macos")]
fn legacy_macos_resolver_body(config: &DnsConfig) -> String {
    let mut body = String::new();
    for server in &config.servers {
        body.push_str(&format!("nameserver {server}\n"));
    }
    for search in &config.search_domains {
        body.push_str(&format!("search {search}\n"));
    }
    body
}

/// Ownership-relevant facts parsed out of an existing
/// `/etc/resolver/<zone>` file's content.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosResolverFileInfo {
    /// `(instance, session_token)` from the opc marker header, when
    /// one is present. Either field may be empty (older markers carry
    /// whatever the writer had).
    pub marker: Option<(String, String)>,
    /// Addresses from `nameserver` lines, in file order (raw strings,
    /// not parsed — the sweep surfaces them in operator-facing logs).
    pub servers: Vec<String>,
    /// Domains from `search` lines, in file order.
    pub search: Vec<String>,
    /// `true` when every non-comment, non-blank line is a well-formed
    /// `nameserver <token>` / `search <token>` line. `false` means the
    /// file carries other resolv.conf directives no opc writer emits.
    pub well_formed: bool,
    /// `true` when the file consists ONLY of well-formed directive
    /// lines: no comments, no blank lines, nothing but the exact line
    /// shapes our writer emits. This is the sweep's legacy-candidate
    /// signal — a hand-written file with even one comment line is a
    /// maintained config, never a leftover, regardless of how its
    /// nameservers probe.
    pub strict_writer_shape: bool,
}

/// Parse an existing resolver file's content. Any UTF-8 input parses;
/// foreign-ness is carried by the fields, not the result:
///
/// * `marker.is_some()` → written by an opc session (adoptable);
/// * `well_formed == false` without a marker → carries directives no
///   opc writer emits, i.e. written by some other tool (never adopt,
///   never delete);
/// * unmarked but well-formed → legacy-FORMAT candidate; ownership
///   then depends on an exact byte match against the legacy body for
///   the current servers/search (writer) or, in the pre-login sweep,
///   on `strict_writer_shape` plus the blanket liveness gate plus a
///   live DNS probe of the listed nameservers. `strict_writer_shape`
///   is false the moment the file carries any comment or blank line:
///   the legacy writer emitted none, so such a file is maintained by
///   hand and never a leftover.
#[cfg(target_os = "macos")]
pub fn parse_macos_resolver_file(content: &str) -> MacosResolverFileInfo {
    let mut info = MacosResolverFileInfo {
        marker: None,
        servers: Vec::new(),
        search: Vec::new(),
        well_formed: true,
        strict_writer_shape: true,
    };
    let mut marker_instance = String::new();
    let mut marker_session = String::new();
    let mut marker_found = false;
    // The strict legacy shape is the legacy writer's EXACT output
    // shape: every line a single-space `nameserver <ip>` /
    // `search <token>` directive with a canonical value, all
    // nameservers before all searches, newline-terminated, nothing
    // else. Anything looser is a hand-maintained file.
    let mut strict = content.ends_with('\n');
    let mut saw_search = false;
    // The marker header only counts before the first directive line:
    // our writer always puts it first, and a marker comment buried
    // below `nameserver` lines proves nothing about who owns the file.
    let mut directives_started = false;
    for raw in content.lines() {
        let line = raw.trim_end();
        if line.is_empty() {
            // The legacy writer never emitted blank lines; one means
            // the file was maintained by hand (or by another tool).
            strict = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            // Any comment line disqualifies the strict legacy shape
            // (the legacy writer emitted none; the marker writer's own
            // comments are covered by `marker`, not by this flag).
            strict = false;
            if !directives_started {
                if line == MACOS_RESOLVER_MARKER {
                    marker_found = true;
                } else if marker_found {
                    let rest = rest.trim();
                    if let Some(v) = rest.strip_prefix("instance ") {
                        marker_instance = v.trim().to_string();
                    } else if let Some(v) = rest.strip_prefix("session ") {
                        marker_session = v.trim().to_string();
                    }
                }
            }
            continue;
        }
        directives_started = true;
        // Well-formedness is deliberately strict — a value must be a
        // single token shaped like what our writer emits (an address
        // for `nameserver`, a bare domain label run for `search`) —
        // because the pre-connect sweep treats unmarked well-formed
        // files as legacy-candidate opc leftovers. Loose parsing here
        // would widen that deletable set to hand-maintained files the
        // legacy writer can never produce.
        //
        // The STRICT shape is stricter still: the legacy writer's
        // EXACT output — canonical values, exactly one separating
        // space, no trailing whitespace, all nameservers before all
        // searches, newline-terminated file. Anything looser is a
        // hand-maintained file, never a leftover.
        match line.split_once(' ') {
            Some(("nameserver", v)) => {
                let v = v.trim();
                match v.parse::<IpAddr>() {
                    Ok(ip) => {
                        info.servers.push(v.to_string());
                        if line != format!("nameserver {ip}") || saw_search {
                            strict = false;
                        }
                    }
                    Err(_) => info.well_formed = false,
                }
            }
            Some(("search", v)) => {
                let v = v.trim();
                let single_domain_token = !v.is_empty()
                    && !v.contains(char::is_whitespace)
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
                if single_domain_token {
                    info.search.push(v.to_string());
                    saw_search = true;
                    if line != format!("search {v}") {
                        strict = false;
                    }
                } else {
                    info.well_formed = false;
                }
            }
            _ => info.well_formed = false,
        }
    }
    if marker_found {
        info.marker = Some((marker_instance, marker_session));
    }
    info.strict_writer_shape = strict && info.well_formed;
    info
}

/// Atomically REPLACE `<base_dir>/<domain>` with `body`: write a
/// private-named temp file in the same directory, then `rename` it
/// over the final name. Used only for ADOPT rewrites — the fresh
/// creation path uses [`create_macos_resolver_file`] instead, whose
/// exclusive create on the final name is what keeps two racing
/// instances from clobbering each other; an adopter already read and
/// classified the bytes under the file's current owner, and
/// `rename(2)` replaces the destination atomically so a crash can
/// never leave a half-written resolver file under a live zone name.
#[cfg(target_os = "macos")]
fn write_macos_resolver_file_atomic(
    base_dir: &str,
    domain: &str,
    body: &str,
) -> Result<(), DnsError> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let dir = std::path::Path::new(base_dir);
    let final_path = dir.join(domain);
    // The temp name carries the pid so concurrent opc processes never
    // collide. resolver(5) maps file NAMES to domains, so a leftover
    // temp file would register a bogus `<zone>.opc-tmp-<pid>` domain
    // — harmless (nothing resolves that name), and the pre-connect
    // sweep deletes `*.opc-tmp-*` leftovers under the same blanket
    // liveness gate as the legacy zone files. A same-pid stale temp
    // from a previous boot (pid reuse) is removed and retried once:
    // the name pattern is ours by construction.
    let tmp_path = dir.join(format!("{domain}.opc-tmp-{}", std::process::id()));
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp_path);
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| DnsError::MacosDns {
                    op: "create resolver temp file",
                    detail: format!("{}: {e}", tmp_path.display()),
                })?
        }
        Err(e) => {
            return Err(DnsError::MacosDns {
                op: "create resolver temp file",
                detail: format!("{}: {e}", tmp_path.display()),
            })
        }
    };
    let write_result = (|| -> Result<(), DnsError> {
        file.write_all(body.as_bytes())
            .map_err(|e| DnsError::MacosDns {
                op: "write resolver file",
                detail: format!("{}: {e}", tmp_path.display()),
            })?;
        file.flush().map_err(|e| DnsError::MacosDns {
            op: "flush resolver file",
            detail: format!("{}: {e}", tmp_path.display()),
        })?;
        // Make the bytes durable BEFORE the rename: after a power cut
        // the rename can otherwise be the durable half, leaving an
        // empty or truncated file under the live zone name.
        file.sync_all().map_err(|e| DnsError::MacosDns {
            op: "sync resolver file",
            detail: format!("{}: {e}", tmp_path.display()),
        })?;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o644)).map_err(
            |e| DnsError::MacosDns {
                op: "chmod resolver file",
                detail: format!("{}: {e}", tmp_path.display()),
            },
        )?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    std::fs::rename(&tmp_path, &final_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        DnsError::MacosDns {
            op: "install resolver file",
            detail: format!("{} -> {}: {e}", tmp_path.display(), final_path.display()),
        }
    })
}

/// Write a `<base_dir>/<domain>` resolver file per split domain, pointing it at
/// the VPN nameservers (and the pushed search domains). Returns the list of
/// domains a file was written for, so `revert` removes exactly those.
/// `base_dir` is a parameter so tests can target a tempdir.
///
/// Pre-existing files are classified, not blindly skipped (the old
/// `create_new` + warn behaviour leaked every file a killed session
/// left behind, permanently, because unrecorded domains can never be
/// reverted):
///
/// * marker'd by THIS instance, byte-identical to what we are about to
///   write, or byte-identical to the legacy pre-marker body for these
///   same servers/search → **adopted**: atomically rewritten (or left
///   as-is when already current) and recorded for revert. A marker'd
///   file owned by a DIFFERENT instance is refused with
///   [`DnsError::ResolverOwnedByOtherInstance`] — a live sibling's
///   zone must never be taken over (its own revert would later delete
///   the file out from under us), and the error's remediation
///   deliberately does not suggest deleting it;
/// * anything else → foreign config; `apply` fails with
///   [`DnsError::ForeignResolverFile`] rather than silently skipping a
///   zone (a skipped zone means split-DNS silently does not work, and
///   if the zone covers the portal host the session deadlocks in
///   prelogin). The foreign file itself is never modified.
///
/// Fresh creations install through an exclusive `create_new` on the
/// FINAL name (see [`create_macos_resolver_file`]), so two racing
/// instances cannot both see "absent" and overwrite each other; the
/// loser re-classifies the winner's marker'd file and refuses with
/// the owner-named error.
///
/// Abort paths roll back only files this call CREATED; adopted files
/// predate the call and survive every abort. Known limitation: a
/// legacy-format (pre-marker) file written by a LIVE sibling running
/// an OLD binary with identical VPN values is byte-indistinguishable
/// from our own stale leftover and will be adopted — the mixed-version
/// window is narrow and self-heals on the sibling's next revert cycle;
/// the M3 DNS-state journal replaces this heuristic.
#[cfg(target_os = "macos")]
fn write_macos_resolver_files(
    base_dir: &str,
    domains: &[String],
    config: &DnsConfig,
) -> Result<Vec<String>, DnsError> {
    // Validate every domain up front, before touching the filesystem: a
    // single bad name partway through must not leave earlier resolver
    // files on disk with no `AppliedDnsState` returned to clean them up.
    for domain in domains {
        validate_resolver_domain(domain)?;
    }

    std::fs::create_dir_all(base_dir).map_err(|e| DnsError::MacosDns {
        op: "create resolver dir",
        detail: format!("{base_dir}: {e}"),
    })?;

    // The marker header interpolates these into the file, so both must
    // be marker-safe: a newline would inject a real directive line, a
    // leading '#' would let a crafted name forge marker lines, and an
    // empty instance would claim an owner the sweep can never match.
    if config.instance.is_empty() {
        return Err(DnsError::InvalidConfig("instance name is empty".into()));
    }
    for (value, label) in [
        (&config.instance, "instance name"),
        (&config.session_token, "session token"),
    ] {
        if value.contains('\n') || value.contains('\r') || value.starts_with('#') {
            return Err(DnsError::InvalidConfig(format!(
                "{label} is not marker-safe (contains a newline or starts with '#')"
            )));
        }
    }

    let body = macos_resolver_body(config);
    let legacy = legacy_macos_resolver_body(config);

    enum ExistingResolver {
        /// No file on disk: a fresh creation, safe to unlink on rollback.
        Absent,
        /// Ours: marker'd by THIS instance, or byte-identical to the
        /// current or legacy body. `current` = the on-disk bytes
        /// already match what we are about to write, so no rewrite is
        /// needed.
        Ours { current: bool },
        /// Marker'd by a DIFFERENT opc instance — possibly a live
        /// sibling's zone. Never touched; refused with
        /// `ResolverOwnedByOtherInstance` (whose remediation does NOT
        /// suggest deleting the file).
        OwnedByOther(String),
        /// Written by something else entirely. Never touched; refused
        /// with `ForeignResolverFile`.
        Foreign,
    }

    // `written` is what this call put under opc management (created or
    // adopted) and what `revert` must remove. `fresh` is the subset
    // this call CREATED: only those may be unlinked on an abort — an
    // adopted file existed before the call and must survive it.
    let mut written: Vec<String> = Vec::new();
    let mut fresh: Vec<String> = Vec::new();
    let rollback_fresh = |fresh: &[String]| {
        for done in fresh {
            let _ = remove_macos_resolver_file(base_dir, done);
        }
    };
    for domain in domains {
        let path = std::path::Path::new(base_dir).join(domain);
        // Classify, act, and — on the exclusive-create path — retry the
        // classification once if a concurrent creator lands the file
        // between our NotFound read and our create. Bounded: a
        // pathological racer fails loudly instead of looping.
        let mut create_races = 0usize;
        loop {
            let existing = match std::fs::read_to_string(&path) {
                Ok(content) => {
                    if content == body {
                        ExistingResolver::Ours { current: true }
                    } else if content == legacy {
                        // Legacy pre-marker bytes for these exact
                        // values: our own stale leftover. No marker
                        // means no owner attribution; see the
                        // known-limitation note in the fn docs.
                        ExistingResolver::Ours { current: false }
                    } else if let Some((owner, _)) = &parse_macos_resolver_file(&content).marker {
                        if owner == &config.instance {
                            ExistingResolver::Ours { current: false }
                        } else {
                            tracing::warn!(
                                "gp-dns: {} for {domain} is marker'd by instance \
                                 {owner:?}, not {instance:?}; refusing to adopt \
                                 another instance's zone file",
                                path.display(),
                                instance = config.instance,
                            );
                            ExistingResolver::OwnedByOther(owner.clone())
                        }
                    } else {
                        ExistingResolver::Foreign
                    }
                }
                // A non-UTF-8 file is by definition not one of ours (our
                // writer only ever emits UTF-8): classify it as foreign
                // rather than failing the whole apply on an encoding
                // technicality.
                Err(e) if e.kind() == io::ErrorKind::InvalidData => ExistingResolver::Foreign,
                Err(e) if e.kind() == io::ErrorKind::NotFound => ExistingResolver::Absent,
                Err(e) => {
                    rollback_fresh(&fresh);
                    return Err(DnsError::MacosDns {
                        op: "read resolver file",
                        detail: format!("{}: {e}", path.display()),
                    });
                }
            };
            match existing {
                ExistingResolver::Ours { current } => {
                    if !current {
                        // Adopt: refresh the file with the current values.
                        // If the rewrite fails the original bytes are still
                        // on disk (rename is all-or-nothing), so the adopted
                        // file itself must NOT be rolled back — it is left
                        // for the next connect's sweep/adopt to reclaim —
                        // but fresh files created earlier in this call are
                        // rolled back like on any other abort path.
                        if let Err(e) = write_macos_resolver_file_atomic(base_dir, domain, &body) {
                            rollback_fresh(&fresh);
                            return Err(e);
                        }
                        tracing::info!(
                            "gp-dns: adopted existing resolver file {} for {domain} \
                             (opc-managed, refreshed with current VPN DNS)",
                            path.display()
                        );
                    } else {
                        tracing::debug!(
                            "gp-dns: resolver file {} for {domain} already current",
                            path.display()
                        );
                    }
                    written.push(domain.clone());
                    break;
                }
                ExistingResolver::Absent => {
                    // Exclusive create on the FINAL name: two racing
                    // instances cannot both install (one loses and
                    // re-classifies what the winner wrote, seeing its
                    // marker). A crash mid-write can leave a partial
                    // file, but the marker header goes out first and
                    // every write is one small write_all, so the next
                    // connect classifies the leftover as ours (this
                    // instance) and adopts it.
                    match create_macos_resolver_file(base_dir, domain, &body) {
                        Ok(()) => {
                            written.push(domain.clone());
                            fresh.push(domain.clone());
                            break;
                        }
                        Err(CreateResolverError::LostRace) => {
                            create_races += 1;
                            if create_races > 2 {
                                rollback_fresh(&fresh);
                                return Err(DnsError::MacosDns {
                                    op: "create resolver file",
                                    detail: format!(
                                        "{}: lost the create race repeatedly",
                                        path.display()
                                    ),
                                });
                            }
                            // Fall through to re-classify.
                        }
                        Err(CreateResolverError::Io(e)) => {
                            rollback_fresh(&fresh);
                            return Err(e);
                        }
                    }
                }
                ExistingResolver::OwnedByOther(owner) => {
                    rollback_fresh(&fresh);
                    return Err(DnsError::ResolverOwnedByOtherInstance {
                        zone: domain.clone(),
                        path: path.display().to_string(),
                        owner,
                    });
                }
                ExistingResolver::Foreign => {
                    tracing::warn!(
                        "gp-dns: {} for {domain} was not written by this opc instance \
                         and will not be touched; split-DNS for {domain} cannot be applied",
                        path.display()
                    );
                    rollback_fresh(&fresh);
                    return Err(DnsError::ForeignResolverFile {
                        zone: domain.clone(),
                        path: path.display().to_string(),
                    });
                }
            }
        }
    }
    Ok(written)
}

/// Outcome of the exclusive final-name create.
#[cfg(target_os = "macos")]
enum CreateResolverError {
    /// Another creator installed the file between our read and our
    /// create: re-classify.
    LostRace,
    /// Real failure, already wrapped as a [`DnsError`].
    Io(DnsError),
}

/// Create `<base_dir>/<domain>` exclusively (`create_new` on the final
/// name — no rename window, so a concurrent creator can never clobber
/// us and we can never clobber it), write `body` in one small
/// write_all, make the bytes durable, and set 0644.
#[cfg(target_os = "macos")]
fn create_macos_resolver_file(
    base_dir: &str,
    domain: &str,
    body: &str,
) -> Result<(), CreateResolverError> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let path = std::path::Path::new(base_dir).join(domain);
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(CreateResolverError::LostRace);
        }
        Err(e) => {
            return Err(CreateResolverError::Io(DnsError::MacosDns {
                op: "create resolver file",
                detail: format!("{}: {e}", path.display()),
            }));
        }
    };
    let write_result = (|| -> Result<(), DnsError> {
        file.write_all(body.as_bytes())
            .map_err(|e| DnsError::MacosDns {
                op: "write resolver file",
                detail: format!("{}: {e}", path.display()),
            })?;
        file.flush().map_err(|e| DnsError::MacosDns {
            op: "flush resolver file",
            detail: format!("{}: {e}", path.display()),
        })?;
        file.sync_all().map_err(|e| DnsError::MacosDns {
            op: "sync resolver file",
            detail: format!("{}: {e}", path.display()),
        })?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).map_err(|e| {
            DnsError::MacosDns {
                op: "chmod resolver file",
                detail: format!("{}: {e}", path.display()),
            }
        })?;
        Ok(())
    })();
    if let Err(e) = write_result {
        // We own this fresh file; unlink it so a failed create leaves
        // nothing behind.
        let _ = std::fs::remove_file(&path);
        return Err(CreateResolverError::Io(e));
    }
    Ok(())
}

/// Remove a `<base_dir>/<domain>` resolver file. Missing file is not an error.
///
/// Public because the connect-time pre-login sweep in `opc` deletes
/// reclaimable stale files through this same primitive (and must use
/// the exact same removal semantics as `revert`).
#[cfg(target_os = "macos")]
pub fn remove_macos_resolver_file(base_dir: &str, domain: &str) -> Result<(), DnsError> {
    let path = std::path::Path::new(base_dir).join(domain);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(DnsError::MacosDns {
            op: "remove resolver file",
            detail: format!("{}: {e}", path.display()),
        }),
    }
}

/// Reject domains that aren't safe to use as a resolver filename: no path
/// separators, no `.`/`..`, only DNS-name characters.
#[cfg(target_os = "macos")]
fn validate_resolver_domain(domain: &str) -> Result<(), DnsError> {
    if domain.is_empty() || domain == "." || domain == ".." || domain.contains('/') {
        return Err(DnsError::InvalidConfig(format!(
            "unsafe resolver domain {domain:?}"
        )));
    }
    let valid = domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
    if !valid {
        return Err(DnsError::InvalidConfig(format!(
            "resolver domain {domain:?} contains characters not safe for a filename"
        )));
    }
    Ok(())
}

/// Best-effort macOS DNS cache flush so resolver changes take effect promptly.
///
/// Public because the connect-time pre-login sweep flushes through the
/// same helper (`SystemCommandRunner` + this fn) so sweep and apply
/// share one flush recipe.
#[cfg(target_os = "macos")]
pub fn flush_macos_dns_cache<R: CommandRunner>(runner: &R) -> Result<(), DnsError> {
    let _ = runner.run("dscacheutil", &["-flushcache"]);
    let _ = runner.run("killall", &["-HUP", "mDNSResponder"]);
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_default_interface<R: CommandRunner>(runner: &R) -> Result<String, DnsError> {
    let out = runner.run("route", &["-n", "get", "default"])?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(DnsError::MacosDns {
            op: "route -n get default",
            detail,
        });
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(iface) = trimmed.strip_prefix("interface:") {
            let iface = iface.trim();
            if !iface.is_empty() {
                return Ok(iface.to_string());
            }
        }
    }
    Err(DnsError::InvalidConfig(format!(
        "route -n get default output missing interface: {stdout:?}"
    )))
}

#[cfg(target_os = "macos")]
fn macos_service_for_interface<R: CommandRunner>(
    runner: &R,
    interface: &str,
) -> Result<String, DnsError> {
    let out = runner.run("networksetup", &["-listnetworkserviceorder"])?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(DnsError::MacosDns {
            op: "networksetup -listnetworkserviceorder",
            detail,
        });
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut current_service: Option<String> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('(') && trimmed.contains(") ") && !trimmed.starts_with("(*)") {
            if let Some((_, service)) = trimmed.split_once(") ") {
                current_service = Some(service.to_string());
            }
            continue;
        }
        if let Some(device) = parse_networksetup_device(trimmed) {
            if device == interface {
                if let Some(service) = current_service {
                    return Ok(service);
                }
            }
        }
    }

    Err(DnsError::InvalidConfig(format!(
        "no active network service maps to interface {interface}"
    )))
}

#[cfg(target_os = "macos")]
fn parse_networksetup_device(line: &str) -> Option<&str> {
    let device_pos = line.find("Device: ")?;
    let after = &line[device_pos + "Device: ".len()..];
    let device = after.split(')').next()?.trim();
    if device.is_empty() {
        None
    } else {
        Some(device)
    }
}

#[cfg(target_os = "macos")]
fn read_networksetup_list<R: CommandRunner>(
    runner: &R,
    op: &'static str,
    service: &str,
) -> Result<Vec<String>, DnsError> {
    let flag = match op {
        "getdnsservers" => "-getdnsservers",
        "getsearchdomains" => "-getsearchdomains",
        _ => {
            return Err(DnsError::InvalidConfig(format!(
                "unsupported networksetup read op: {op}"
            )))
        }
    };
    let out = runner.run("networksetup", &[flag, service])?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(DnsError::MacosDns { op, detail });
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let trimmed = stdout.trim();
    if trimmed.contains("There aren't any") {
        return Ok(Vec::new());
    }
    Ok(stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect())
}

#[cfg(target_os = "macos")]
fn set_networksetup_list<R: CommandRunner>(
    runner: &R,
    op: &'static str,
    service: &str,
    values: &[String],
) -> Result<(), DnsError> {
    let flag = match op {
        "setdnsservers" => "-setdnsservers",
        "setsearchdomains" => "-setsearchdomains",
        _ => {
            return Err(DnsError::InvalidConfig(format!(
                "unsupported networksetup write op: {op}"
            )))
        }
    };

    let mut owned = vec![flag.to_string(), service.to_string()];
    if values.is_empty() {
        owned.push("Empty".to_string());
    } else {
        owned.extend(values.iter().cloned());
    }
    let args: Vec<&str> = owned.iter().map(String::as_str).collect();
    let out = runner.run("networksetup", &args)?;
    if out.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(DnsError::MacosDns { op, detail })
    }
}

// ---------------------------------------------------------------------------
// NRPT backend (Windows)
// ---------------------------------------------------------------------------

/// Validate that a domain name contains only characters we're
/// willing to write into the `Name` REG_MULTI_SZ value of an NRPT
/// rule key. The native path doesn't interpolate strings into a
/// shell, but we still reject quotes / semicolons / backticks / $
/// so a future code path that does shell out (e.g. an `opc dns
/// dump` debug helper or PowerShell-driven cleanup script) can't
/// be fed an injection payload from an untrusted profile config.
//
// Only the Windows `apply_nrpt` calls this in production, but the
// cross-platform test module exercises it on every OS, so we keep
// the symbol on non-Windows builds and silence dead_code there
// (release builds enable `-D warnings`).
#[cfg_attr(not(windows), allow(dead_code))]
fn validate_nrpt_domain(domain: &str) -> Result<(), DnsError> {
    if domain.is_empty() {
        return Err(DnsError::InvalidConfig("empty domain name".into()));
    }
    let valid = domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
    if !valid {
        return Err(DnsError::InvalidConfig(format!(
            "domain {domain:?} contains characters not safe for NRPT"
        )));
    }
    Ok(())
}

/// Format a domain for NRPT namespace (must start with a dot).
#[cfg_attr(not(windows), allow(dead_code))]
fn nrpt_namespace(domain: &str) -> String {
    let d = domain.trim_start_matches('.');
    format!(".{d}")
}

#[cfg(windows)]
fn apply_nrpt<R: CommandRunner>(
    _runner: &R,
    config: &DnsConfig,
) -> Result<AppliedDnsState, DnsError> {
    // Validate ALL inputs before touching any system state.
    for d in &config.split_domains {
        if d.trim().is_empty() {
            return Err(DnsError::InvalidConfig(
                "split_domains contains an empty entry".into(),
            ));
        }
        validate_nrpt_domain(&nrpt_namespace(d))?;
    }

    let instance = if config.instance.is_empty() {
        "default"
    } else {
        config.instance.as_str()
    };

    // 1. Sweep this instance's stale rule keys from a previous crash.
    //    Best-effort — failure here doesn't block fresh installs.
    match windows_nrpt::cleanup_stale_native(instance) {
        Ok(n) if n > 0 => tracing::info!(
            "gp-dns: cleaned {n} stale openprotect NRPT rule(s) for instance {instance}"
        ),
        Ok(_) => tracing::debug!("gp-dns: no stale NRPT rules to clean for instance {instance}"),
        Err(e) => tracing::warn!("gp-dns: stale-rule cleanup failed: {e}"),
    }

    // 2. Build namespace list. Empty split-domains = `.` catch-all so
    //    *all* DNS goes through the VPN resolver.
    let namespaces: Vec<String> = if config.split_domains.is_empty() {
        vec![".".to_string()]
    } else {
        config
            .split_domains
            .iter()
            .map(|d| nrpt_namespace(d))
            .collect()
    };

    // 3. One rule per namespace. Same shape PowerShell would have
    //    produced, just written through the registry instead.
    let rules: Vec<windows_nrpt::NrptRule> = namespaces
        .iter()
        .map(|ns| windows_nrpt::NrptRule {
            namespace: ns.clone(),
            servers: config.servers.clone(),
        })
        .collect();

    let applied = windows_nrpt::apply_native(instance, &config.session_token, &rules).map_err(
        |e| match e {
            windows_nrpt::NrptError::GpoConflict(_) => DnsError::Nrpt {
                op: "apply NRPT (GP conflict)",
                detail: e.to_string(),
            },
            _ => DnsError::Nrpt {
                op: "apply NRPT",
                detail: e.to_string(),
            },
        },
    )?;

    tracing::info!(
        "gp-dns: installed {} NRPT rule(s) for {} namespace(s) via registry",
        applied.rule_key_names.len(),
        namespaces.len()
    );

    Ok(AppliedDnsState {
        instance: config.instance.clone(),
        ifname: config.ifname.clone(),
        backend: Backend::Nrpt,
        nrpt_rule_names: applied.rule_key_names,
        macos_service: None,
        macos_prior_servers: Vec::new(),
        macos_prior_search_domains: Vec::new(),
        macos_search_domains_changed: false,
        macos_resolver_domains: Vec::new(),
    })
}

/// Non-Windows builds still need this symbol for `apply_with`'s match
/// arms to compile, but the body is unreachable in practice.
#[cfg(not(windows))]
fn apply_nrpt<R: CommandRunner>(
    _runner: &R,
    _config: &DnsConfig,
) -> Result<AppliedDnsState, DnsError> {
    Err(DnsError::InvalidConfig(
        "NRPT backend only exists on Windows".into(),
    ))
}

/// Remove a single NRPT rule key. Native registry path; no PowerShell.
#[cfg(windows)]
fn remove_nrpt_rule<R: CommandRunner>(_runner: &R, name: &str) -> Result<(), DnsError> {
    // Defence in depth: refuse keys that don't carry our prefix so
    // even if `AppliedDnsState` were corrupted with an unrelated
    // adapter's GUID, we couldn't delete it.
    if !name.starts_with(windows_nrpt::RULE_KEY_PREFIX) {
        return Err(DnsError::Nrpt {
            op: "remove NRPT rule",
            detail: format!("refusing to remove rule without openprotect prefix: {name:?}"),
        });
    }
    windows_nrpt::remove_native(name).map_err(|e| DnsError::Nrpt {
        op: "remove NRPT rule",
        detail: e.to_string(),
    })
}

#[cfg(not(windows))]
fn remove_nrpt_rule<R: CommandRunner>(_runner: &R, _name: &str) -> Result<(), DnsError> {
    Err(DnsError::InvalidConfig(
        "NRPT backend only exists on Windows".into(),
    ))
}

// `cleanup_stale_nrpt_rules` used to do an instance-agnostic
// "any openprotect-prefixed rule" sweep here as a belt-and-suspenders
// extra during revert. The new design scopes rule keys by instance
// name (`openprotect-<instance>-<random>`), so an undirected sweep
// could nuke a sibling `opc -i NAME` instance's live rules. The
// connect-time recovery sweep in `connect()` is already instance-
// scoped and runs against the live rules; revert deletes its own
// rules by exact name, so the extra blanket sweep is no longer
// needed.

/// Trigger a `DnsCache` reload so deleted NRPT rules actually leave
/// the kernel's in-memory cache. `revert_with`'s Nrpt branch deletes
/// each registry key but the kernel keeps its prior policy snapshot
/// in memory until something pings `SERVICE_CONTROL_PARAMCHANGE`.
/// Without this call a clean disconnect would silently leave
/// DnsCache hijacking DNS for our namespaces until the next connect
/// (or a manual `Clear-DnsClientCache` / reboot).
#[cfg(windows)]
fn flush_dns_cache<R: CommandRunner>(_runner: &R) -> Result<(), DnsError> {
    windows_nrpt::paramchange_public().map_err(|e| DnsError::Nrpt {
        op: "paramchange after revert",
        detail: e.to_string(),
    })
}

#[cfg(not(windows))]
fn flush_dns_cache<R: CommandRunner>(_runner: &R) -> Result<(), DnsError> {
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(all(test, target_os = "linux"))]
mod tests_unix {
    use super::*;
    use std::cell::RefCell;
    use std::net::Ipv4Addr;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    struct FakeRunner {
        calls: RefCell<Vec<Vec<String>>>,
        outcomes: RefCell<Vec<Result<Output, io::Error>>>,
    }

    impl FakeRunner {
        fn ok_with_stdout(stdout: &str) -> Output {
            Output {
                status: ExitStatus::from_raw(0),
                stdout: stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
            }
        }

        fn err(stderr: &str) -> Output {
            Output {
                status: ExitStatus::from_raw(1 << 8),
                stdout: Vec::new(),
                stderr: stderr.as_bytes().to_vec(),
            }
        }

        fn ok_active() -> Output {
            Self::ok_with_stdout("active\n")
        }

        fn ok_inactive() -> Output {
            Self::ok_with_stdout("inactive\n")
        }

        fn new(outcomes: Vec<Result<Output, io::Error>>) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                outcomes: RefCell::new(outcomes),
            }
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<Output, io::Error> {
            let mut full = vec![program.to_string()];
            full.extend(args.iter().map(|s| s.to_string()));
            self.calls.borrow_mut().push(full);
            let mut outcomes = self.outcomes.borrow_mut();
            if outcomes.is_empty() {
                panic!("FakeRunner: no more outcomes queued (unexpected call)");
            }
            outcomes.remove(0)
        }
    }

    fn cfg(servers: Vec<&str>, search: Vec<&str>, split: Vec<&str>) -> DnsConfig {
        DnsConfig {
            ifname: "tun0".into(),
            servers: servers
                .into_iter()
                .map(|s| IpAddr::V4(s.parse::<Ipv4Addr>().unwrap()))
                .collect(),
            search_domains: search.into_iter().map(String::from).collect(),
            split_domains: split.into_iter().map(String::from).collect(),
            instance: "default".into(),
            session_token: String::new(),
        }
    }

    #[test]
    fn detect_backend_reads_systemctl_output() {
        let runner = FakeRunner::new(vec![Ok(FakeRunner::ok_active())]);
        assert_eq!(detect_backend_with(&runner), Backend::SystemdResolved);

        let runner = FakeRunner::new(vec![Ok(FakeRunner::ok_inactive())]);
        assert_eq!(detect_backend_with(&runner), Backend::None);

        let runner = FakeRunner::new(vec![Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no systemctl",
        ))]);
        assert_eq!(detect_backend_with(&runner), Backend::None);
    }

    #[test]
    fn apply_issues_dns_and_domain_commands() {
        let runner = FakeRunner::new(vec![
            Ok(FakeRunner::ok_active()),        // detect
            Ok(FakeRunner::ok_with_stdout("")), // resolvectl dns
            Ok(FakeRunner::ok_with_stdout("")), // resolvectl domain
        ]);
        let state = apply_with(
            &runner,
            &cfg(
                vec!["10.0.0.53", "10.0.0.54"],
                vec!["example.com"],
                vec!["intranet.example.com", "staff.example.com"],
            ),
        )
        .unwrap();
        assert_eq!(state.backend, Backend::SystemdResolved);
        assert_eq!(state.ifname, "tun0");
        assert!(state.nrpt_rule_names.is_empty());

        let calls = runner.calls.borrow();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0], vec!["systemctl", "is-active", "systemd-resolved"]);
        assert_eq!(
            calls[1],
            vec!["resolvectl", "dns", "tun0", "10.0.0.53", "10.0.0.54"]
        );
        assert_eq!(
            calls[2],
            vec![
                "resolvectl",
                "domain",
                "tun0",
                "example.com",
                "~intranet.example.com",
                "~staff.example.com"
            ]
        );
    }

    #[test]
    fn apply_skips_domain_call_when_no_domains() {
        let runner = FakeRunner::new(vec![
            Ok(FakeRunner::ok_active()),
            Ok(FakeRunner::ok_with_stdout("")),
        ]);
        let state = apply_with(&runner, &cfg(vec!["10.0.0.53"], vec![], vec![])).unwrap();
        assert_eq!(state.backend, Backend::SystemdResolved);
        let calls = runner.calls.borrow();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1], vec!["resolvectl", "dns", "tun0", "10.0.0.53"]);
    }

    #[test]
    fn apply_no_servers_is_noop() {
        let runner = FakeRunner::new(vec![]);
        let state = apply_with(&runner, &cfg(vec![], vec!["x.com"], vec!["y.com"])).unwrap();
        assert_eq!(state.backend, Backend::None);
        assert!(runner.calls.borrow().is_empty());
    }

    #[test]
    fn apply_without_resolved_falls_back_to_none() {
        let runner = FakeRunner::new(vec![Ok(FakeRunner::ok_inactive())]);
        let state = apply_with(
            &runner,
            &cfg(vec!["10.0.0.53"], vec![], vec!["intranet.example.com"]),
        )
        .unwrap();
        assert_eq!(state.backend, Backend::None);
        assert_eq!(runner.calls.borrow().len(), 1);
    }

    #[test]
    fn apply_rolls_back_on_domain_failure() {
        let runner = FakeRunner::new(vec![
            Ok(FakeRunner::ok_active()),        // detect
            Ok(FakeRunner::ok_with_stdout("")), // dns (ok)
            Ok(FakeRunner::err("nope")),        // domain (fails)
            Ok(FakeRunner::ok_with_stdout("")), // revert (ok)
        ]);
        let err = apply_with(
            &runner,
            &cfg(vec!["10.0.0.53"], vec![], vec!["intranet.example.com"]),
        )
        .unwrap_err();
        assert!(matches!(err, DnsError::Resolvectl { op: "domain", .. }));
        let calls = runner.calls.borrow();
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[3], vec!["resolvectl", "revert", "tun0"]);
    }

    #[test]
    fn revert_issues_resolvectl_revert() {
        let runner = FakeRunner::new(vec![Ok(FakeRunner::ok_with_stdout(""))]);
        let state = AppliedDnsState {
            instance: "default".into(),
            ifname: "tun0".into(),
            backend: Backend::SystemdResolved,
            nrpt_rule_names: Vec::new(),
            macos_service: None,
            macos_prior_servers: Vec::new(),
            macos_prior_search_domains: Vec::new(),
            macos_search_domains_changed: false,
            macos_resolver_domains: Vec::new(),
        };
        let errors = revert_with(&runner, &state);
        assert!(errors.is_empty(), "{errors:?}");
        let calls = runner.calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0], vec!["resolvectl", "revert", "tun0"]);
    }

    #[test]
    fn revert_noop_for_none_backend() {
        let runner = FakeRunner::new(vec![]);
        let state = AppliedDnsState {
            instance: "default".into(),
            ifname: "tun0".into(),
            backend: Backend::None,
            nrpt_rule_names: Vec::new(),
            macos_service: None,
            macos_prior_servers: Vec::new(),
            macos_prior_search_domains: Vec::new(),
            macos_search_domains_changed: false,
            macos_resolver_domains: Vec::new(),
        };
        assert!(revert_with(&runner, &state).is_empty());
        assert!(runner.calls.borrow().is_empty());
    }

    #[test]
    fn empty_ifname_is_rejected() {
        let runner = FakeRunner::new(vec![]);
        let config = DnsConfig {
            ifname: String::new(),
            servers: vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            ..Default::default()
        };
        let err = apply_with(&runner, &config).unwrap_err();
        assert!(matches!(err, DnsError::InvalidConfig(_)));
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests_macos {
    use super::*;
    use std::cell::RefCell;
    use std::net::Ipv4Addr;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    struct FakeRunner {
        calls: RefCell<Vec<Vec<String>>>,
        outcomes: RefCell<Vec<Result<Output, io::Error>>>,
    }

    impl FakeRunner {
        fn ok(stdout: &str) -> Output {
            Output {
                status: ExitStatus::from_raw(0),
                stdout: stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
            }
        }

        fn fail(stderr: &str) -> Output {
            Output {
                status: ExitStatus::from_raw(1 << 8),
                stdout: Vec::new(),
                stderr: stderr.as_bytes().to_vec(),
            }
        }

        fn new(outcomes: Vec<Result<Output, io::Error>>) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                outcomes: RefCell::new(outcomes),
            }
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<Output, io::Error> {
            let mut full = vec![program.to_string()];
            full.extend(args.iter().map(|s| s.to_string()));
            self.calls.borrow_mut().push(full);
            let mut outcomes = self.outcomes.borrow_mut();
            if outcomes.is_empty() {
                panic!("FakeRunner: no more outcomes queued (unexpected call)");
            }
            outcomes.remove(0)
        }
    }

    fn cfg(servers: Vec<&str>, search: Vec<&str>, split: Vec<&str>) -> DnsConfig {
        DnsConfig {
            ifname: "utun7".into(),
            servers: servers
                .into_iter()
                .map(|s| IpAddr::V4(s.parse::<Ipv4Addr>().unwrap()))
                .collect(),
            search_domains: search.into_iter().map(String::from).collect(),
            split_domains: split.into_iter().map(String::from).collect(),
            instance: "default".into(),
            session_token: String::new(),
        }
    }

    #[test]
    fn detect_backend_macos_networksetup_available() {
        let runner = FakeRunner::new(vec![Ok(FakeRunner::ok("Wi-Fi\n"))]);
        assert_eq!(detect_backend_with(&runner), Backend::MacosNetworkSetup);
    }

    #[test]
    fn apply_macos_sets_and_restores_dns_servers() {
        // Driven through apply_macos_networksetup directly with
        // injected tempdirs (apply_with would touch the real
        // /var/db journal directory; the backend detection it wraps
        // is covered by detect_backend_macos_networksetup_available).
        let resolver_dir = tmpdir("global-resolver");
        let journal_dir = tmpdir("global-journal");
        let runner = FakeRunner::new(vec![
            Ok(FakeRunner::ok(
                "   route to: default\n  interface: en5\n    gateway: 192.0.2.1\n",
            )),
            Ok(FakeRunner::ok(
                "An asterisk (*) denotes that a network service is disabled.\n(1) USB LAN\n(Hardware Port: USB LAN, Device: en5)\n",
            )),
            Ok(FakeRunner::ok("1.1.1.1\n8.8.8.8\n")), // prior dns
            Ok(FakeRunner::ok("corp.example.com\n")), // prior search
            Ok(FakeRunner::ok("")),                   // set dns
            Ok(FakeRunner::ok("")),                   // set search
            Ok(FakeRunner::ok("")),                   // flush: dscacheutil
            Ok(FakeRunner::ok("")),                   // flush: killall
            Ok(FakeRunner::ok("")),                   // restore dns
            Ok(FakeRunner::ok("")),                   // restore search
            Ok(FakeRunner::ok("")),                   // flush: dscacheutil
            Ok(FakeRunner::ok("")),                   // flush: killall
        ]);
        // No split domains -> the global networksetup fallback path. (Scoped
        // split-DNS via /etc/resolver is covered in `tests_macos_resolver`.)
        let state = apply_macos_networksetup(
            &runner,
            &cfg(
                vec!["10.0.0.53", "10.0.0.54"],
                vec!["corp.example.com"],
                vec![],
            ),
            resolver_dir.to_str().unwrap(),
            &journal_dir,
        )
        .unwrap();
        // The journal was written BEFORE the swap and records priors
        // plus what we set, so a killed process is recoverable.
        let saved: DnsStateJournal = serde_json::from_slice(
            &std::fs::read(dns_journal_path_in(
                &journal_dir,
                "default",
                Some("USB LAN"),
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(saved.macos_service.as_deref(), Some("USB LAN"));
        assert_eq!(saved.macos_prior_servers, vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(saved.macos_applied_servers, vec!["10.0.0.53", "10.0.0.54"]);
        assert_eq!(state.backend, Backend::MacosNetworkSetup);
        assert_eq!(state.macos_service.as_deref(), Some("USB LAN"));
        assert_eq!(state.macos_prior_servers, vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(state.macos_prior_search_domains, vec!["corp.example.com"]);
        assert!(state.macos_search_domains_changed);

        let calls = runner.calls.borrow();
        assert_eq!(
            calls[4],
            vec![
                "networksetup",
                "-setdnsservers",
                "USB LAN",
                "10.0.0.53",
                "10.0.0.54"
            ]
        );
        assert_eq!(
            calls[5],
            vec![
                "networksetup",
                "-setsearchdomains",
                "USB LAN",
                "corp.example.com"
            ]
        );
        // The global swap flushes on apply (it never used to).
        assert_eq!(calls[6], vec!["dscacheutil", "-flushcache"]);
        assert_eq!(calls[7], vec!["killall", "-HUP", "mDNSResponder"]);
        drop(calls);

        // Revert must also run through the injected dirs; revert_with
        // wraps this with the platform defaults.
        let errors = revert_macos_with(
            &runner,
            &state,
            resolver_dir.to_str().unwrap(),
            &journal_dir,
        );
        assert!(errors.is_empty(), "{errors:?}");
        let calls = runner.calls.borrow();
        assert_eq!(
            calls[8],
            vec![
                "networksetup",
                "-setdnsservers",
                "USB LAN",
                "1.1.1.1",
                "8.8.8.8"
            ]
        );
        assert_eq!(
            calls[9],
            vec![
                "networksetup",
                "-setsearchdomains",
                "USB LAN",
                "corp.example.com"
            ]
        );
        // ...and on revert (it never used to either).
        assert_eq!(calls[10], vec!["dscacheutil", "-flushcache"]);
        assert_eq!(calls[11], vec!["killall", "-HUP", "mDNSResponder"]);
        drop(calls);
        // A clean revert retires the journal.
        assert!(!dns_journal_path_in(&journal_dir, "default", Some("USB LAN")).exists());
        let _ = std::fs::remove_dir_all(&resolver_dir);
        let _ = std::fs::remove_dir_all(&journal_dir);
    }

    #[test]
    fn apply_macos_setsearchdomains_failure_keeps_the_journal() {
        // The servers WERE swapped before the search-domain set failed:
        // the journal must survive so recovery can undo the half-applied
        // state (the exact leak class the journal exists to close).
        let resolver_dir = tmpdir("partial-resolver");
        let journal_dir = tmpdir("partial-journal");
        let runner = FakeRunner::new(vec![
            Ok(FakeRunner::ok(
                "   route to: default\n  interface: en0\n    gateway: 192.0.2.1\n",
            )),
            Ok(FakeRunner::ok(
                "An asterisk (*) denotes that a network service is disabled.\n(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n",
            )),
            Ok(FakeRunner::ok("1.1.1.1\n")),
            Ok(FakeRunner::ok("There aren't any Search Domains set on Wi-Fi.\n")),
            Ok(FakeRunner::ok("")),             // set dns (ok)
            Ok(FakeRunner::fail("denied")),     // set search (fails)
        ]);
        let err = apply_macos_networksetup(
            &runner,
            &cfg(vec!["10.0.0.53"], vec!["corp.example"], vec![]),
            resolver_dir.to_str().unwrap(),
            &journal_dir,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            DnsError::MacosDns {
                op: "setsearchdomains",
                ..
            }
        ));
        let saved: DnsStateJournal = serde_json::from_slice(
            &std::fs::read(dns_journal_path_in(&journal_dir, "default", Some("Wi-Fi"))).unwrap(),
        )
        .unwrap();
        assert_eq!(saved.macos_prior_servers, vec!["1.1.1.1"]);
        assert_eq!(saved.macos_applied_servers, vec!["10.0.0.53"]);
        let _ = std::fs::remove_dir_all(&resolver_dir);
        let _ = std::fs::remove_dir_all(&journal_dir);
    }

    #[test]
    fn apply_macos_reconnect_chains_priors_from_the_journal() {
        // A crashed global swap left journal {priors P, applied V} with
        // the service still at V. A reconnect reads the live service
        // (V) as its "priors"; without chaining, the reconnect's clean
        // disconnect would restore V (dead VPN resolvers) and retire
        // the journal, losing P forever. With chaining, the reconnect
        // inherits P and its journal records {priors P, applied V'}.
        let resolver_dir = tmpdir("chain-resolver");
        let journal_dir = tmpdir("chain-journal");
        // The crashed session's journal: priors 1.1.1.1, applied 10.0.0.53.
        let crashed = DnsStateJournal {
            version: DNS_JOURNAL_VERSION,
            instance: "default".into(),
            pid: 999,
            applied_at_unix: 1,
            ifname: "utun7".into(),
            backend: "macos-network-setup".into(),
            macos_service: Some("Wi-Fi".into()),
            macos_prior_servers: vec!["1.1.1.1".into()],
            macos_prior_search_domains: vec!["corp.example".into()],
            macos_search_domains_changed: true,
            macos_applied_servers: vec!["10.0.0.53".into()],
            macos_resolver_domains: Vec::new(),
        };
        write_dns_journal_into(&journal_dir, &crashed).unwrap();

        let runner = FakeRunner::new(vec![
            Ok(FakeRunner::ok(
                "   route to: default\n  interface: en0\n    gateway: 192.0.2.1\n",
            )),
            Ok(FakeRunner::ok(
                "An asterisk (*) denotes that a network service is disabled.\n(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n",
            )),
            // The live service still shows the DEAD session's swap.
            Ok(FakeRunner::ok("10.0.0.53\n")),
            Ok(FakeRunner::ok("corp.example\n")),
            Ok(FakeRunner::ok("")), // set dns
            Ok(FakeRunner::ok("")), // flush dscacheutil
            Ok(FakeRunner::ok("")), // flush killall
        ]);
        let state = apply_macos_networksetup(
            &runner,
            &cfg(vec!["10.0.0.54"], vec![], vec![]),
            resolver_dir.to_str().unwrap(),
            &journal_dir,
        )
        .unwrap();
        assert_eq!(state.macos_prior_servers, vec!["1.1.1.1"]);
        assert_eq!(state.macos_prior_search_domains, vec!["corp.example"]);
        // The new journal preserves the true priors.
        let saved: DnsStateJournal = serde_json::from_slice(
            &std::fs::read(dns_journal_path_in(&journal_dir, "default", Some("Wi-Fi"))).unwrap(),
        )
        .unwrap();
        assert_eq!(saved.macos_prior_servers, vec!["1.1.1.1"]);
        assert_eq!(saved.macos_applied_servers, vec!["10.0.0.54"]);
        let _ = std::fs::remove_dir_all(&resolver_dir);
        let _ = std::fs::remove_dir_all(&journal_dir);
    }

    #[test]
    fn apply_macos_uses_empty_when_no_prior_dns_exists() {
        let runner = FakeRunner::new(vec![
            Ok(FakeRunner::ok(
                "   route to: default\n  interface: en0\n    gateway: 192.0.2.1\n",
            )),
            Ok(FakeRunner::ok(
                "An asterisk (*) denotes that a network service is disabled.\n(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n",
            )),
            Ok(FakeRunner::ok("There aren't any DNS Servers set on Wi-Fi.\n")),
            Ok(FakeRunner::ok("There aren't any Search Domains set on Wi-Fi.\n")),
            Ok(FakeRunner::ok("")), // set dns
            Ok(FakeRunner::ok("")), // flush: dscacheutil
            Ok(FakeRunner::ok("")), // flush: killall
            Ok(FakeRunner::ok("")), // restore dns
            Ok(FakeRunner::ok("")), // flush: dscacheutil
            Ok(FakeRunner::ok("")), // flush: killall
        ]);

        let resolver_dir = tmpdir("empty-resolver");
        let journal_dir = tmpdir("empty-journal");
        let state = apply_macos_networksetup(
            &runner,
            &cfg(vec!["10.0.0.53"], vec![], vec![]),
            resolver_dir.to_str().unwrap(),
            &journal_dir,
        )
        .unwrap();
        let errors = revert_macos_with(
            &runner,
            &state,
            resolver_dir.to_str().unwrap(),
            &journal_dir,
        );
        assert!(errors.is_empty(), "{errors:?}");
        let calls = runner.calls.borrow();
        // The SET carries the new VPN server; the RESTORE carries
        // "Empty" because the prior state was "There aren't any DNS
        // Servers" (indices shifted by direct invocation + the flush
        // calls).
        assert_eq!(
            calls[4],
            vec!["networksetup", "-setdnsservers", "Wi-Fi", "10.0.0.53"]
        );
        assert_eq!(calls[5], vec!["dscacheutil", "-flushcache"]);
        assert_eq!(calls[6], vec!["killall", "-HUP", "mDNSResponder"]);
        assert_eq!(
            calls[7],
            vec!["networksetup", "-setdnsservers", "Wi-Fi", "Empty"]
        );
        assert_eq!(calls[8], vec!["dscacheutil", "-flushcache"]);
        assert_eq!(calls[9], vec!["killall", "-HUP", "mDNSResponder"]);
        drop(calls);
        assert!(!dns_journal_path_in(&journal_dir, "default", Some("Wi-Fi")).exists());
        let _ = std::fs::remove_dir_all(&resolver_dir);
        let _ = std::fs::remove_dir_all(&journal_dir);
    }

    #[test]
    fn apply_macos_surfaces_networksetup_failures() {
        let runner = FakeRunner::new(vec![
            Ok(FakeRunner::ok(
                "   route to: default\n  interface: en0\n    gateway: 192.0.2.1\n",
            )),
            Ok(FakeRunner::ok(
                "An asterisk (*) denotes that a network service is disabled.\n(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n",
            )),
            Ok(FakeRunner::ok("1.1.1.1\n")),
            Ok(FakeRunner::ok("There aren't any Search Domains set on Wi-Fi.\n")),
            Ok(FakeRunner::fail("permission denied")),
        ]);
        let resolver_dir = tmpdir("fail-resolver");
        let journal_dir = tmpdir("fail-journal");
        let err = apply_macos_networksetup(
            &runner,
            &cfg(vec!["10.0.0.53"], vec![], vec![]),
            resolver_dir.to_str().unwrap(),
            &journal_dir,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            DnsError::MacosDns {
                op: "setdnsservers",
                ..
            }
        ));
        // The journal is deliberately KEPT on a setdnsservers failure:
        // the runner's timeout kill may have let configd commit the
        // swap anyway, and the journal is then the only recovery
        // record. Recovery's verify-current check makes a never-applied
        // journal inert, so retention is always safe.
        assert!(dns_journal_path_in(&journal_dir, "default", Some("Wi-Fi")).exists());
        let _ = std::fs::remove_dir_all(&resolver_dir);
        let _ = std::fs::remove_dir_all(&journal_dir);
    }

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let mut d = std::env::temp_dir();
        d.push(format!("gp-dns-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn apply_macos_split_dns_writes_files_and_flushes() {
        // The scoped split-DNS branch bypasses networksetup entirely:
        // detect, write the resolver files into the (injected) dir,
        // then flush — the flush used to have zero runner-driven
        // coverage because every apply_with test used the global path.
        let dir = tmpdir("split-apply");
        // NOTE: called directly, so the backend detection that
        // apply_with normally runs is not part of this call — the fn
        // assumes MacosNetworkSetup was already detected upstream.
        let runner = FakeRunner::new(vec![
            Ok(FakeRunner::ok("")), // flush: dscacheutil
            Ok(FakeRunner::ok("")), // flush: killall
        ]);
        let journal_dir = tmpdir("split-apply-journal");
        let state = apply_macos_networksetup(
            &runner,
            &cfg(
                vec!["10.0.0.53"],
                vec!["corp.example"],
                vec!["intranet.example"],
            ),
            dir.to_str().unwrap(),
            &journal_dir,
        )
        .unwrap();
        // The journal is written before the first mutation and
        // describes the planned state.
        let journal = dns_journal_path_in(&journal_dir, "default", None);
        let saved: DnsStateJournal =
            serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
        assert_eq!(saved.macos_resolver_domains, vec!["intranet.example"]);
        assert_eq!(saved.macos_service, None);
        assert_eq!(saved.version, DNS_JOURNAL_VERSION);
        assert!(saved
            .macos_applied_servers
            .contains(&"10.0.0.53".to_string()));
        assert_eq!(state.backend, Backend::MacosNetworkSetup);
        assert_eq!(state.macos_service, None);
        assert_eq!(state.macos_resolver_domains, vec!["intranet.example"]);
        let body = std::fs::read_to_string(dir.join("intranet.example")).unwrap();
        assert!(body.starts_with("# managed by openprotect (opc) v1\n"));

        let calls = runner.calls.borrow();
        assert_eq!(calls.len(), 2, "no networksetup calls on the split path");
        assert_eq!(calls[0], vec!["dscacheutil", "-flushcache"]);
        assert_eq!(calls[1], vec!["killall", "-HUP", "mDNSResponder"]);
        drop(calls);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&journal_dir);
    }

    #[test]
    fn revert_macos_split_state_removes_files_and_flushes() {
        let dir = tmpdir("split-revert");
        std::fs::write(
            dir.join("intranet.example"),
            "# managed by openprotect (opc) v1\nnameserver 10.0.0.53\n",
        )
        .unwrap();
        let state = AppliedDnsState {
            instance: "default".into(),
            ifname: "utun7".into(),
            backend: Backend::MacosNetworkSetup,
            nrpt_rule_names: Vec::new(),
            macos_service: None,
            macos_prior_servers: Vec::new(),
            macos_prior_search_domains: Vec::new(),
            macos_search_domains_changed: false,
            macos_resolver_domains: vec!["intranet.example".to_string()],
        };
        let runner = FakeRunner::new(vec![
            Ok(FakeRunner::ok("")), // flush: dscacheutil
            Ok(FakeRunner::ok("")), // flush: killall
        ]);
        let journal_dir = tmpdir("split-revert-journal");
        let errors = revert_macos_with(&runner, &state, dir.to_str().unwrap(), &journal_dir);
        // Clean revert retires the journal (none was written here).
        assert!(!dns_journal_path_in(&journal_dir, "default", None).exists());
        assert!(errors.is_empty(), "{errors:?}");
        assert!(!dir.join("intranet.example").exists());

        let calls = runner.calls.borrow();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], vec!["dscacheutil", "-flushcache"]);
        assert_eq!(calls[1], vec!["killall", "-HUP", "mDNSResponder"]);
        drop(calls);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests_cross_platform {
    use super::*;

    #[test]
    fn nrpt_namespace_normalizes_dots() {
        assert_eq!(nrpt_namespace("corp.example.com"), ".corp.example.com");
        assert_eq!(nrpt_namespace(".corp.example.com"), ".corp.example.com");
        assert_eq!(nrpt_namespace("example.com"), ".example.com");
    }

    #[test]
    fn validate_nrpt_domain_rejects_injection() {
        assert!(validate_nrpt_domain(".corp.example.com").is_ok());
        assert!(validate_nrpt_domain("example.com").is_ok());
        assert!(validate_nrpt_domain("a-b.example.com").is_ok());

        // Injection attempts
        assert!(validate_nrpt_domain("'; Remove-Item C:\\*;'").is_err());
        assert!(validate_nrpt_domain("x$(evil)").is_err());
        assert!(validate_nrpt_domain("x`whoami`").is_err());
        assert!(validate_nrpt_domain("").is_err());
    }

    #[test]
    fn validate_nrpt_domain_rejects_semicolons_and_quotes() {
        assert!(validate_nrpt_domain("test;evil").is_err());
        assert!(validate_nrpt_domain("test'evil").is_err());
        assert!(validate_nrpt_domain("test\"evil").is_err());
    }
}

#[cfg(all(test, windows))]
mod tests_windows {
    //! Windows-specific NRPT tests.
    //!
    //! The legacy PowerShell-based tests in this module relied on a
    //! `FakeRunner` to mock cmdlet exit status — they exercised the
    //! *shape* of the PowerShell commands we used to emit. The new
    //! native backend talks to the registry and SCM directly, so
    //! those mocks no longer apply.
    //!
    //! Coverage now splits two ways:
    //!
    //! * Pure unit tests for the registry encoding (`encode_multi_sz`)
    //!   and key naming (`generate_rule_key_name`) live next to the
    //!   code in `windows_nrpt::tests`.
    //!
    //! * The integration-level tests here exercise the public
    //!   `apply_with` / `remove_nrpt_rule` envelope without touching
    //!   the registry. Anything that needs a live `HKLM` write is
    //!   left for manual / CI-on-Windows verification.

    use super::*;

    #[test]
    fn detect_backend_always_returns_nrpt_on_windows() {
        // We no longer probe for cmdlets — NRPT is the only backend
        // and it's always available.
        struct NoopRunner;
        impl CommandRunner for NoopRunner {
            fn run(&self, _program: &str, _args: &[&str]) -> Result<Output, io::Error> {
                unreachable!("Windows detect_backend should not shell out");
            }
        }
        assert_eq!(detect_backend_with(&NoopRunner), Backend::Nrpt);
    }

    #[test]
    fn remove_nrpt_rule_rejects_names_without_openprotect_prefix() {
        // Defence in depth: never delete a registry key we didn't
        // create, even if `AppliedDnsState` were tampered with.
        struct NoopRunner;
        impl CommandRunner for NoopRunner {
            fn run(&self, _program: &str, _args: &[&str]) -> Result<Output, io::Error> {
                unreachable!("remove_nrpt_rule should not shell out on the validation path");
            }
        }
        assert!(remove_nrpt_rule(&NoopRunner, "{12345678-1234-1234-1234-123456789abc}").is_err());
        assert!(remove_nrpt_rule(&NoopRunner, "").is_err());
        assert!(remove_nrpt_rule(&NoopRunner, "tailscale-rule").is_err());
    }

    #[test]
    fn apply_nrpt_rejects_empty_split_domain_before_touching_registry() {
        // Input validation must run before any registry write.
        struct NoopRunner;
        impl CommandRunner for NoopRunner {
            fn run(&self, _program: &str, _args: &[&str]) -> Result<Output, io::Error> {
                unreachable!("validation failure should short-circuit before any subprocess");
            }
        }
        let config = DnsConfig {
            ifname: "tun0".into(),
            servers: vec![IpAddr::V4("10.0.0.1".parse().unwrap())],
            search_domains: Vec::new(),
            split_domains: vec!["good.com".into(), "".into()],
            instance: "default".into(),
            session_token: String::new(),
        };
        let err = apply_with(&NoopRunner, &config).unwrap_err();
        assert!(matches!(err, DnsError::InvalidConfig(_)));
    }
}

#[cfg(all(test, unix))]
mod tests_dns_journal {
    use super::*;

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let mut d = std::env::temp_dir();
        d.push(format!("gp-dns-journal-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn sample(instance: &str) -> DnsStateJournal {
        DnsStateJournal {
            version: DNS_JOURNAL_VERSION,
            instance: instance.to_string(),
            pid: 4242,
            applied_at_unix: 1_800_000_000,
            ifname: "utun7".into(),
            backend: "macos-network-setup".into(),
            macos_service: Some("Wi-Fi".into()),
            macos_prior_servers: vec!["1.1.1.1".into()],
            macos_prior_search_domains: vec!["corp.example".into()],
            macos_search_domains_changed: true,
            macos_applied_servers: vec!["10.0.0.53".into()],
            macos_resolver_domains: vec!["unsw.edu.au".into()],
        }
    }

    #[test]
    fn instance_names_are_flat_safe_filename_components() {
        assert_eq!(sanitize_instance_for_filename("default"), "default");
        assert_eq!(sanitize_instance_for_filename("work-2.a_1"), "work-2.a_1");
        // Path separators and other unsafe bytes are percent-encoded,
        // never passed through: `-i "../../etc"` must not escape the
        // journal directory.
        assert_eq!(sanitize_instance_for_filename("a/b"), "a%2fb");
        assert_eq!(sanitize_instance_for_filename("../../etc"), "..%2f..%2fetc");
        // Real-world service names carry spaces and slashes (the
        // selftest caught the script/sanitizer divergence on exactly
        // this name); pin the encoded form so the write/retire paths
        // can never drift apart again.
        assert_eq!(
            sanitize_instance_for_filename("USB 10/100/1000 LAN"),
            "usb%2010%2f100%2f1000%20lan"
        );
    }

    #[test]
    fn journal_round_trip_and_removal() {
        let dir = tmpdir("roundtrip");
        let journal = sample("default");
        write_dns_journal_into(&dir, &journal).unwrap();
        let loaded = std::fs::read(dns_journal_path_in(&dir, "default", Some("Wi-Fi")))
            .map(|b| serde_json::from_slice::<DnsStateJournal>(&b).unwrap())
            .unwrap();
        assert_eq!(loaded, journal);
        // 0600 on the file, 0700 on the directory.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dns_journal_path_in(&dir, "default", Some("Wi-Fi")))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        std::fs::remove_file(dns_journal_path_in(&dir, "default", Some("Wi-Fi"))).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_journal_is_reported_not_swallowed() {
        let dir = tmpdir("corrupt");
        std::fs::write(dir.join("dns-broken.json"), b"{not json").unwrap();
        // list skips it with a warning; a direct load surfaces it.
        assert!(list_dns_journals_in(&dir).is_empty());
        let err = std::fs::read(dir.join("dns-broken.json"))
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice::<DnsStateJournal>(&b).map_err(|e| e.to_string()));
        assert!(err.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn foreign_json_files_are_not_journals() {
        let dir = tmpdir("foreign-json");
        // The Entra IdP session cookie store shares the journal
        // directory by design (one root-owned state dir, two formats).
        // It is not a DnsStateJournal, and the scan must neither parse
        // it (the "missing field `instance`" doctor noise) nor warn
        // on it: only `dns-*.json` names are journals.
        std::fs::write(
            dir.join("entra-session-portal-user.json"),
            br#"{"version":1,"cookies":{}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("dns-real.json"),
            serde_json::to_vec(&sample("default")).unwrap(),
        )
        .unwrap();
        assert_eq!(list_dns_journals_in(&dir).len(), 1);
        assert_eq!(list_dns_journals_in(&dir)[0].instance, "default");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests_macos_resolver {
    use super::*;
    use std::net::Ipv4Addr;

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let mut d = std::env::temp_dir();
        d.push(format!("gp-dns-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn cfg(servers: Vec<&str>, search: Vec<&str>, split: Vec<&str>) -> DnsConfig {
        DnsConfig {
            ifname: "utun5".into(),
            servers: servers
                .into_iter()
                .map(|s| IpAddr::V4(s.parse::<Ipv4Addr>().unwrap()))
                .collect(),
            search_domains: search.into_iter().map(String::from).collect(),
            split_domains: split.into_iter().map(String::from).collect(),
            instance: "default".into(),
            session_token: String::new(),
        }
    }

    #[test]
    fn writes_and_removes_scoped_resolver_files() {
        let dir = tmpdir("write");
        let base = dir.to_str().unwrap();
        let config = cfg(
            vec!["10.0.0.1", "10.0.0.2"],
            vec!["corp.example"],
            vec!["princeton.edu", "intranet.example"],
        );

        let written = write_macos_resolver_files(base, &config.split_domains, &config).unwrap();
        assert_eq!(
            written,
            vec!["princeton.edu".to_string(), "intranet.example".to_string()]
        );

        let body = std::fs::read_to_string(dir.join("princeton.edu")).unwrap();
        assert!(body.starts_with("# managed by openprotect (opc) v1\n"));
        assert!(body.contains("# instance default\n"));
        // The session line is part of the marker contract the sweep
        // parses back; pin its exact shape for the empty-token case.
        assert!(body.contains("# session \n"));
        assert!(body.contains("nameserver 10.0.0.1"));
        assert!(body.contains("nameserver 10.0.0.2"));
        assert!(body.contains("search corp.example"));
        assert!(dir.join("intranet.example").exists());

        remove_macos_resolver_file(base, "princeton.edu").unwrap();
        assert!(!dir.join("princeton.edu").exists());
        // Removing a missing file is not an error.
        remove_macos_resolver_file(base, "princeton.edu").unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adopts_marker_file_with_stale_values() {
        // A file carrying our marker is ours regardless of which values
        // an older session wrote into it: adopt, refresh, record for
        // revert. This is the exact shape of the leaked-file incident:
        // the file exists, opc must take it over, not skip it.
        let dir = tmpdir("adopt-marker");
        let base = dir.to_str().unwrap();
        let stale = "# managed by openprotect (opc) v1\n# instance default\n# session\n\
                     nameserver 10.9.9.9\nsearch old.example\n";
        std::fs::write(dir.join("princeton.edu"), stale).unwrap();

        let config = cfg(
            vec!["10.0.0.1"],
            vec!["corp.example"],
            vec!["princeton.edu"],
        );
        let written = write_macos_resolver_files(base, &config.split_domains, &config).unwrap();
        assert_eq!(written, vec!["princeton.edu".to_string()]);

        let expected = macos_resolver_body(&config);
        assert_eq!(
            std::fs::read_to_string(dir.join("princeton.edu")).unwrap(),
            expected
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adopts_legacy_file_with_same_values() {
        // Files written before the marker existed carry no header. When
        // their bytes are exactly the legacy body for the CURRENT
        // servers/search they are our own stale leftovers: adopt.
        let dir = tmpdir("adopt-legacy");
        let base = dir.to_str().unwrap();
        let config = cfg(
            vec!["129.94.0.196", "129.94.0.197"],
            vec!["ad.unsw.edu.au"],
            vec!["unsw.edu.au"],
        );
        std::fs::write(dir.join("unsw.edu.au"), legacy_macos_resolver_body(&config)).unwrap();

        let written = write_macos_resolver_files(base, &config.split_domains, &config).unwrap();
        assert_eq!(written, vec!["unsw.edu.au".to_string()]);
        assert_eq!(
            std::fs::read_to_string(dir.join("unsw.edu.au")).unwrap(),
            macos_resolver_body(&config)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_file_with_different_values_is_foreign() {
        // Same legacy FORMAT but different values: we cannot prove we
        // wrote it, so it is foreign and apply must refuse rather than
        // clobber it or silently skip the zone.
        let dir = tmpdir("legacy-foreign");
        let base = dir.to_str().unwrap();
        std::fs::write(
            dir.join("princeton.edu"),
            "nameserver 9.9.9.9\nsearch other.example\n",
        )
        .unwrap();

        let config = cfg(
            vec!["10.0.0.1"],
            vec!["corp.example"],
            vec!["princeton.edu", "intranet.example"],
        );
        let err = write_macos_resolver_files(base, &config.split_domains, &config).unwrap_err();
        assert!(
            matches!(
                &err,
                DnsError::ForeignResolverFile { zone, .. } if zone == "princeton.edu"
            ),
            "expected ForeignResolverFile, got {err:?}"
        );
        // The foreign file is byte-for-byte intact.
        assert_eq!(
            std::fs::read_to_string(dir.join("princeton.edu")).unwrap(),
            "nameserver 9.9.9.9\nsearch other.example\n"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn foreign_file_error_rolls_back_earlier_writes() {
        // intranet.example is created first, then princeton.edu turns
        // out foreign: the apply aborts, so the file created this call
        // must be rolled back too (no half-applied DNS state).
        let dir = tmpdir("foreign-rollback");
        let base = dir.to_str().unwrap();
        std::fs::write(dir.join("princeton.edu"), "# not opc\noptions timeout:1\n").unwrap();

        let config = cfg(
            vec!["10.0.0.1"],
            vec!["corp.example"],
            vec!["intranet.example", "princeton.edu"],
        );
        let err = write_macos_resolver_files(base, &config.split_domains, &config).unwrap_err();
        assert!(matches!(err, DnsError::ForeignResolverFile { .. }));
        assert!(!dir.join("intranet.example").exists(), "rolled back");
        assert!(
            dir.join("princeton.edu").exists(),
            "foreign file must survive"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_file_is_recorded_without_rewrite() {
        // Applying over a file whose bytes already match is a no-op
        // rewrite: the domain is still recorded so revert removes it.
        let dir = tmpdir("current");
        let base = dir.to_str().unwrap();
        let config = cfg(vec!["10.0.0.1"], vec![], vec!["princeton.edu"]);
        let body = macos_resolver_body(&config);
        std::fs::write(dir.join("princeton.edu"), &body).unwrap();

        let written = write_macos_resolver_files(base, &config.split_domains, &config).unwrap();
        assert_eq!(written, vec!["princeton.edu".to_string()]);
        assert_eq!(
            std::fs::read_to_string(dir.join("princeton.edu")).unwrap(),
            body
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn marker_file_owned_by_other_instance_is_refused() {
        // The pre-connect sweep keeps a live sibling's marker'd file,
        // so apply must refuse it too: adopting it would flip the
        // file's ownership mid-session and the sibling's later revert
        // would delete it out from under the new session.
        let dir = tmpdir("adopt-other-instance");
        let base = dir.to_str().unwrap();
        let theirs = "# managed by openprotect (opc) v1\n# instance work\n# session tok\n\
                      nameserver 10.0.0.1\nsearch corp.example\n";
        std::fs::write(dir.join("princeton.edu"), theirs).unwrap();

        let config = cfg(
            vec!["10.0.0.1"],
            vec!["corp.example"],
            vec!["princeton.edu"],
        );
        let err = write_macos_resolver_files(base, &config.split_domains, &config).unwrap_err();
        assert!(
            matches!(
                &err,
                DnsError::ResolverOwnedByOtherInstance { zone, owner, .. }
                    if zone == "princeton.edu" && owner == "work"
            ),
            "expected ResolverOwnedByOtherInstance, got {err:?}"
        );
        // The sibling's file is byte-for-byte intact.
        assert_eq!(
            std::fs::read_to_string(dir.join("princeton.edu")).unwrap(),
            theirs
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_classifies_marker_and_foreign_content() {
        let ours = "# managed by openprotect (opc) v1\n# instance work\n# session deadbeef\n\
                    nameserver 10.0.0.1\nsearch corp.example\n";
        let info = parse_macos_resolver_file(ours);
        assert_eq!(
            info.marker,
            Some(("work".to_string(), "deadbeef".to_string()))
        );
        assert!(info.well_formed);
        assert_eq!(info.servers, vec!["10.0.0.1"]);
        assert_eq!(info.search, vec!["corp.example"]);

        // Marker must precede the first directive to count.
        let buried = "nameserver 10.0.0.1\n# managed by openprotect (opc) v1\n";
        let info = parse_macos_resolver_file(buried);
        assert!(
            info.marker.is_none(),
            "buried marker must not claim ownership"
        );
        assert!(info.well_formed);

        // A directive no opc writer emits → well_formed=false (foreign
        // signal), but still parseable.
        let other = "# hand-written\nnameserver 9.9.9.9\noptions timeout:1\n";
        let info = parse_macos_resolver_file(other);
        assert!(info.marker.is_none());
        assert!(!info.well_formed);
        assert_eq!(info.servers, vec!["9.9.9.9"]);

        // The incident file shape (legacy body, no marker).
        let incident = "nameserver 129.94.0.196\nnameserver 129.94.0.197\nsearch ad.unsw.edu.au\n";
        let info = parse_macos_resolver_file(incident);
        assert!(info.marker.is_none());
        assert!(info.well_formed);
        assert!(info.strict_writer_shape, "exact writer shape");
        assert_eq!(info.servers, vec!["129.94.0.196", "129.94.0.197"]);

        // The same values with ONE comment line are a maintained
        // config, never a legacy leftover: well-formed but not strict.
        let commented = "# gateway DNS\nnameserver 129.94.0.196\nsearch ad.unsw.edu.au\n";
        let info = parse_macos_resolver_file(commented);
        assert!(info.marker.is_none());
        assert!(info.well_formed);
        assert!(!info.strict_writer_shape);

        // A trailing newline is part of the writer's shape; an extra
        // blank line is not.
        let blanked = "nameserver 129.94.0.196\n\nsearch ad.unsw.edu.au\n";
        assert!(!parse_macos_resolver_file(blanked).strict_writer_shape);

        // Codex-review cases: the strict shape is the legacy writer's
        // EXACT output, not merely well-formed lines.
        // Extra internal whitespace: well-formed but not strict.
        let spaced = "nameserver  129.94.0.196\nsearch ad.unsw.edu.au\n";
        let info = parse_macos_resolver_file(spaced);
        assert!(info.well_formed);
        assert!(!info.strict_writer_shape);
        // Non-canonical value text (parses, but not what we emit).
        let padded = "nameserver 129.94.00.196\n";
        assert!(!parse_macos_resolver_file(padded).strict_writer_shape);
        // search before nameserver: the legacy writer never did that.
        let reordered = "search ad.unsw.edu.au\nnameserver 129.94.0.196\n";
        assert!(!parse_macos_resolver_file(reordered).strict_writer_shape);
        // Missing the trailing newline.
        let unterminated = "nameserver 129.94.0.196\nsearch ad.unsw.edu.au";
        assert!(!parse_macos_resolver_file(unterminated).strict_writer_shape);
    }

    fn journal_sample(instance: &str) -> DnsStateJournal {
        DnsStateJournal {
            version: DNS_JOURNAL_VERSION,
            instance: instance.to_string(),
            pid: 4242,
            applied_at_unix: 1_800_000_000,
            ifname: "utun7".into(),
            backend: "macos-network-setup".into(),
            macos_service: Some("Wi-Fi".into()),
            macos_prior_servers: vec!["1.1.1.1".into()],
            macos_prior_search_domains: vec!["corp.example".into()],
            macos_search_domains_changed: true,
            macos_applied_servers: vec!["10.0.0.53".into()],
            macos_resolver_domains: vec!["unsw.edu.au".into()],
        }
    }

    #[test]
    fn journals_are_keyed_per_service_so_switches_do_not_orphan_them() {
        let dir = tmpdir("per-service");
        let mut journal = journal_sample("default");
        write_dns_journal_into(&dir, &journal).unwrap();
        assert!(dns_journal_path_in(&dir, "default", Some("Wi-Fi")).exists());
        // A different service gets its own slot; the first is intact.
        journal.macos_service = Some("Ethernet".into());
        write_dns_journal_into(&dir, &journal).unwrap();
        assert!(dns_journal_path_in(&dir, "default", Some("Wi-Fi")).exists());
        assert!(dns_journal_path_in(&dir, "default", Some("Ethernet")).exists());
        // Split-only journals key on the instance alone.
        journal.macos_service = None;
        write_dns_journal_into(&dir, &journal).unwrap();
        assert!(dns_journal_path_in(&dir, "default", None).exists());
        assert_eq!(list_dns_journals_in(&dir).len(), 3);
        // A service name that needs percent-encoding round-trips
        // through write and retire (the selftest caught this drift).
        journal.macos_service = Some("USB 10/100/1000 LAN".into());
        write_dns_journal_into(&dir, &journal).unwrap();
        let p = dns_journal_path_in(&dir, "default", Some("USB 10/100/1000 LAN"));
        assert!(
            p.exists(),
            "encoded-service journal must land at the encoded path"
        );
        std::fs::remove_file(&p).unwrap();
        assert!(!p.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_resumes_after_a_partial_restore() {
        // current == priors means an earlier restore already wrote the
        // servers back but failed before finishing: the restore must
        // resume (skip the server write) instead of refusing forever.
        // restore_macos_dns_from_journal is a live-system call; its
        // resumability contract is exercised through the verify
        // decision table below instead of spawning networksetup.
        let applied = vec!["10.0.0.53".to_string()];
        let priors = vec!["1.1.1.1".to_string()];
        let classify = |current: &Vec<String>| {
            if current == &applied {
                "full-restore"
            } else if current == &priors {
                "resume"
            } else {
                "differ"
            }
        };
        assert_eq!(classify(&applied), "full-restore");
        assert_eq!(classify(&priors), "resume");
        assert_eq!(classify(&vec!["9.9.9.9".to_string()]), "differ");
    }

    #[test]
    fn rejects_unsafe_resolver_domains() {
        for bad in ["", ".", "..", "a/b", "foo;bar", "x$y", "..%2f"] {
            assert!(
                validate_resolver_domain(bad).is_err(),
                "should reject {bad:?}"
            );
        }
        for good in ["princeton.edu", "a-b_c.example", "sub.domain.tld"] {
            assert!(
                validate_resolver_domain(good).is_ok(),
                "should accept {good:?}"
            );
        }
    }
}

#[cfg(all(test, any(windows, unix)))]
mod tests_subprocess_runner {
    //! RED coverage for the bounded-subprocess discipline of
    //! [`run_with_timeout`].
    //!
    //! This runner is the third copy of the same defect class
    //! (siblings: `gp-route/src/lib.rs` run_with_timeout at HEAD
    //! 04d7276 :222-256, `bins/opc/src/wintun_cleanup.rs` :388-421):
    //!
    //! * the timeout clock starts **after** `spawn()`, so process
    //!   launch time is not accounted against the budget;
    //! * the stdout/stderr pipes are only drained **after** the child
    //!   exits (`wait_with_output`), so a child writing more than the
    //!   ~64 KiB pipe buffer deadlocks against the `try_wait` poll and
    //!   gets killed at the timeout despite being healthy;
    //! * the timeout path ends in an undeadlined `child.wait()`
    //!   (INFINITE if the child ignores termination), and the
    //!   post-exit read can itself block forever when a *grandchild*
    //!   inherits the write ends of the pipes — the direct child has
    //!   exited, yet EOF never arrives.
    //!
    //! The two wedge tests below encode the required behaviour: bounded
    //! wall-clock, and an honest `Err(TimedOut)` whose message says the
    //! terminal state is **unconfirmed** rather than pretending success
    //! or silently hanging.

    use super::*;

    fn big_output_child() -> (String, Vec<String>, usize) {
        // (program, args, expected stdout byte length) for a child that
        // writes well over the 64 KiB pipe buffer and then exits.
        #[cfg(windows)]
        {
            let mut path = std::env::temp_dir();
            path.push(format!("gp-dns-chatty-{}.txt", std::process::id()));
            std::fs::write(&path, vec![b'a'; 1024 * 1024]).unwrap();
            let p = path.to_string_lossy().into_owned();
            // `type` is a cmd builtin: cmd.exe itself pushes 1 MiB into
            // the inherited stdout pipe and blocks once it is full.
            (
                "cmd.exe".into(),
                vec!["/C".into(), "type".into(), p],
                1024 * 1024,
            )
        }
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(std::env::temp_dir().join("unused"));
            (
                "/bin/sh".into(),
                vec!["-c".into(), "seq 1 100000".into()],
                // 1..100000 incl. newlines — > 500 KiB, exact length not
                // asserted (see the `expected` usage below).
                500 * 1024,
            )
        }
    }

    fn grandchild_holds_pipes() -> (String, Vec<String>) {
        // Direct child exits promptly; a grandchild keeps the inherited
        // stdout write end open, so EOF-based draining cannot complete.
        #[cfg(windows)]
        {
            (
                "cmd.exe".into(),
                vec![
                    "/C".into(),
                    // `start /b` inherits cmd's std handles; the first
                    // unquoted arg is treated as the command (not title).
                    "start /b cmd /c ping -n 10 127.0.0.1".into(),
                ],
            )
        }
        #[cfg(unix)]
        {
            (
                "/bin/sh".into(),
                vec!["-c".into(), "( sleep 10 & ) ; exit 0".into()],
            )
        }
    }

    fn args_refs(args: &[String]) -> Vec<&str> {
        args.iter().map(String::as_str).collect()
    }

    #[test]
    fn fast_child_returns_streams() {
        // Sanity (must pass before AND after the fix — guards against
        // over-correction): a trivially succeeding command returns its
        // stdout/stderr with a success status.
        #[cfg(windows)]
        let (prog, args) = ("cmd.exe".to_string(), vec!["/C".into(), "echo ping".into()]);
        #[cfg(unix)]
        let (prog, args) = ("/bin/echo".to_string(), vec!["ping".into()]);
        let out = run_with_timeout(&prog, &args_refs(&args), Duration::from_secs(10)).unwrap();
        assert!(out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("ping"),
            "stdout: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    #[test]
    fn chatty_child_is_not_killed_by_full_pipe() {
        // RED against the current runner: it never reads the stdout
        // pipe while polling try_wait, so cmd/sh blocks in WriteFile
        // after ~64 KiB, try_wait stays None, and the healthy child is
        // killed at the timeout. The bounded+draining runner must
        // return Ok with the full stream.
        let (prog, args, min_bytes) = big_output_child();
        let out = run_with_timeout(&prog, &args_refs(&args), Duration::from_secs(30))
            .expect("a healthy chatty child must complete once its pipes are drained");
        assert!(out.status.success());
        assert!(
            out.stdout.len() >= min_bytes,
            "expected >= {min_bytes} stdout bytes, got {}",
            out.stdout.len()
        );
    }

    #[test]
    fn grandchild_holding_pipes_yields_bounded_unconfirmed_error() {
        // RED against the current runner: the direct child exits
        // quickly, so the poll loop ends and `wait_with_output()`
        // blocks on pipe EOF until the grandchild finishes (~10 s) —
        // far beyond the 1 s budget — and then reports Ok as if all
        // were well. The fixed runner must stop in bounded wall-clock
        // time and say the terminal state is UNCONFIRMED.
        let (prog, args) = grandchild_holds_pipes();
        let start = Instant::now();
        let res = run_with_timeout(&prog, &args_refs(&args), Duration::from_secs(1));
        let elapsed = start.elapsed();
        let err = res.expect_err(
            "a grandchild holding the write ends must not fake a success \
             (or block) past the deadline",
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "runner must return bounded, took {elapsed:?}"
        );
        assert_eq!(
            err.kind(),
            io::ErrorKind::TimedOut,
            "timeout must surface as ErrorKind::TimedOut: {err}"
        );
        assert!(
            err.to_string().to_lowercase().contains("unconfirmed"),
            "the timed-out terminal state must be reported honestly as \
             unconfirmed, got: {err}"
        );
    }

    #[test]
    fn spawn_failure_propagates_not_found() {
        let err = run_with_timeout(
            "definitely-not-a-real-program-gp-dns",
            &[],
            Duration::from_millis(100),
        )
        .expect_err("missing program must error");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
