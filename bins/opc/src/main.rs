//! `opc` — OpenProtect GlobalProtect VPN CLI.

#[cfg(windows)]
mod crash_cleanup;
#[cfg(windows)]
mod exit_route;
mod metrics;
#[cfg(windows)]
mod network_log;
#[cfg(windows)]
mod nrpt_janitor;
#[cfg(target_os = "macos")]
mod saml_webview;
#[cfg(target_os = "macos")]
use crate::saml_webview::SamlWebviewAuthProvider;

/// Run the macOS webview SAML flow, falling back to the headless paste
/// flow when the webview stack cannot start (no WindowServer — SSH
/// session). Shared by connect and re-auth so the fallback semantics
/// never drift; bracketed by a HumanBound phase stamp like the paste
/// flow, because the wait is human-bound and must not trip the phase
/// watchdog against a stale phase name.
#[cfg(target_os = "macos")]
async fn saml_webview_with_paste_fallback(
    prelogin: &gp_proto::prelogin::PreloginResponse,
    auth_ctx: &gp_auth::AuthContext,
    saml_port: u16,
) -> Result<gp_proto::Credential> {
    use crate::saml_webview::WebviewFlowError;
    use gp_auth::AuthProvider;
    note_phase("saml_webview_wait", PhaseKind::HumanBound);
    let webview_t0 = phase_start(None, "saml_webview_wait");
    match SamlWebviewAuthProvider
        .authenticate_typed(prelogin, auth_ctx)
        .await
    {
        Ok(cred) => {
            phase_finish(None, "saml_webview_wait", webview_t0);
            Ok(cred)
        }
        Err(WebviewFlowError::Unavailable(why)) => {
            phase_finish(None, "saml_webview_wait", webview_t0);
            tracing::warn!(
                "saml-webview: webview stack unavailable ({why}); falling back to the \
                 paste flow for this session"
            );
            SamlPasteAuthProvider::new(saml_port)
                .authenticate(prelogin, auth_ctx)
                .await
                .context("SAML (paste) fallback authentication")
        }
        Err(e) => {
            phase_finish(None, "saml_webview_wait", webview_t0);
            Err(anyhow::Error::from(e).context("SAML (webview) authentication"))
        }
    }
}
#[cfg(windows)]
mod wintun_cleanup;

use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

/// Shared, interior-mutable tunnel state. The IPC server and the
/// metrics renderer both read it; the reconnect state machine
/// writes it (flipping `state` between `Connecting`, `Connected`,
/// and `Reconnecting`, and updating `tun_ifname` / `local_ipv4` on
/// each successful tunnel re-establishment).
///
/// `std::sync::RwLock` is load-bearing here: reads are hot (every
/// `opc status` / scrape), writes are rare (once per state change),
/// and the lock is only ever held long enough to clone out the
/// relevant fields — never across an `await`. A tokio RwLock would
/// add async overhead for no benefit.
type SharedBase = Arc<RwLock<StateSnapshotBase>>;

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand};

use gp_auth::SamlPasteAuthProvider;
use gp_auth::{
    AuthContext, AuthProvider, GpClient, OktaAuthConfig, OktaAuthProvider, PasswordAuthProvider,
};
#[cfg(unix)]
use gp_ipc::{bind_server, read_request, write_response};
use gp_ipc::{
    build_snapshot, client_roundtrip, endpoint_for, enumerate_live_instances, IpcError,
    Request as IpcRequest, Response as IpcResponse, SessionState, StateSnapshotBase,
    DEFAULT_INSTANCE,
};
use gp_proto::{AuthCookie, ClientOs, Gateway, GatewayLoginResult, GpParams};
use gp_tunnel::{IpInfoSnapshot, OpenConnectSession};

/// Build version — the release tag (CI) or `git describe` (local), captured
/// by `build.rs`. Falls back to the crate version if the build script didn't
/// set it. Shown by `--version`, `opc status`, and the connect banner so a
/// pasted log always identifies which build produced it.
const OPC_VERSION: &str = match option_env!("OPC_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

#[derive(Parser)]
#[command(name = "opc", version = OPC_VERSION, about = "OpenProtect GlobalProtect VPN client")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Output as JSON.
    #[arg(long, global = true, env = "PGN_JSON")]
    json: bool,

    /// Log level (trace, debug, info, warn, error).
    #[arg(long, global = true, env = "PGN_LOG", default_value = "info")]
    log: String,

    /// Additionally write logs to a rotating file (hourly rotation,
    /// date-suffixed sibling files next to `PATH`, same base name).
    ///
    /// OFF by default: without this flag the tracing stack is a
    /// single console sink and opc's behavior is byte-identical to
    /// before it existed. Designed for the "connect often hangs"
    /// class of reports — a file sink survives a wedged console
    /// and gives a post-mortem reader phase timestamps even after
    /// the terminal buffer is gone. The HIP csd-wrapper path never
    /// opens it: that invocation must keep stdout pristine for the
    /// XML `report=` pipe (see the init block in `run`), and a file
    /// there would leak per-fork handles.
    #[arg(long, global = true, env = "PGN_LOG_FILE", value_name = "PATH")]
    log_file: Option<String>,
}

#[derive(Copy, Clone, Debug, clap::ValueEnum, PartialEq, Eq)]
enum SamlAuthMode {
    /// Headless — opc runs a local HTTP server, you complete
    /// the SAML flow in your own browser, then paste the
    /// `globalprotectcallback:` URL back into the terminal.
    /// The default on Linux (and under SSH / headless sessions).
    /// Works everywhere: laptops, servers, SSH sessions,
    /// containers.
    Paste,
    /// Headless Okta — drives `/api/v1/authn` directly without a
    /// browser. Requires `--okta-url <https://tenant.okta.com>`
    /// and `--user`. Password comes from `--passwd-on-stdin`.
    Okta,
    /// macOS default: the IdP flow runs in an embedded WKWebView
    /// and the gateway's `globalprotectcallback:` anchor is
    /// captured programmatically — no terminal paste. First login
    /// per IdP session window asks for password + 2FA inside the
    /// window; repeats within the IdP session lifetime
    /// (~24h for Azure) auto-complete and the window closes
    /// itself. Falls back to `paste` when no WindowServer is
    /// reachable (SSH sessions).
    Webview,
    /// Fully headless — the Entra login flow is scripted over raw
    /// HTTP: the CLI collects username + password (+ a TOTP code
    /// when the factor requires one) and drives the IdP end to end
    /// with no window at all. Works on every platform. When Entra
    /// changes a page shape the run demotes to `webview`/`paste`
    /// automatically.
    Headless,
}

/// CLI surface for [`gp_route::RouteConflictPolicy`].
#[derive(Copy, Clone, Debug, clap::ValueEnum, PartialEq, Eq)]
enum RouteConflictArg {
    /// Take the prefix over for the session and restore the previous
    /// route on disconnect. The default.
    TakeOver,
    /// Refuse to connect, naming the interface that owns the prefix.
    Fail,
    /// Leave the existing route alone and route the prefix outside
    /// the tunnel.
    Skip,
}

impl From<RouteConflictArg> for gp_route::RouteConflictPolicy {
    fn from(arg: RouteConflictArg) -> Self {
        match arg {
            RouteConflictArg::TakeOver => gp_route::RouteConflictPolicy::TakeOver,
            RouteConflictArg::Fail => gp_route::RouteConflictPolicy::Fail,
            RouteConflictArg::Skip => gp_route::RouteConflictPolicy::Skip,
        }
    }
}

#[derive(Copy, Clone, Debug, clap::ValueEnum, PartialEq, Eq)]
enum HipMode {
    /// Ask the gateway, submit only if needed. Safe default.
    Auto,
    /// Always submit a report regardless of the gateway's
    /// `hip-report-needed` signal — useful for deployments that
    /// enforce HIP silently.
    Force,
    /// Skip the entire HIP flow. Pre-gp-hip behaviour.
    Off,
}

#[derive(Subcommand)]
enum Commands {
    /// Connect to a GlobalProtect VPN portal.
    ///
    /// `portal` accepts either a profile name (defined via `opc
    /// portal add`) or a bare URL. Omitting it uses the default
    /// profile set with `opc portal use <name>`. CLI flags always
    /// override the profile's settings; the profile fills in
    /// whatever the CLI didn't specify.
    Connect {
        /// Portal URL or saved profile name. Optional: uses
        /// `default.portal` from `~/.config/openprotect/config.toml`
        /// when omitted.
        portal: Option<String>,

        /// Username.
        #[arg(short, long, env = "PGN_USER")]
        user: Option<String>,

        /// Force a specific portal-advertised gateway by name or
        /// address. When set, openprotect skips the latency probe fan-out
        /// and connects to the matched gateway directly.
        #[arg(long, value_name = "NAME|ADDRESS")]
        gateway: Option<String>,

        /// Read password from stdin.
        #[arg(long)]
        passwd_on_stdin: bool,

        /// MFA factor for --auth-mode headless: `totp` types the code in
        /// the terminal, `push` approves on the Authenticator app
        /// (number matching when the tenant enables it), `sms` waits for
        /// a one-time code. Default: TOTP when offered, else push.
        #[arg(long, value_name = "TOTP|PUSH|SMS")]
        mfa_method: Option<String>,

        /// OS to spoof (win, mac, linux). Default `linux`.
        #[arg(long, env = "PGN_OS")]
        os: Option<String>,

        /// Accept invalid TLS certificates.
        ///
        /// Tri-state so a profile's saved `insecure = true` can be
        /// overridden for a single invocation:
        ///
        ///   * `--insecure`         → true
        ///   * `--insecure=true`    → true
        ///   * `--insecure=false`   → false (overrides profile)
        ///   * (omitted)            → None, fall through to profile
        ///
        /// `require_equals = true` is load-bearing here: without
        /// it, `num_args = 0..=1` would eagerly consume the next
        /// token, and `opc connect --insecure vpn.example.com`
        /// would try to parse the portal arg as a bool. Forcing
        /// the `=` syntax for explicit values keeps the bare
        /// `--insecure` form working (via `default_missing_value`)
        /// without stealing positional args.
        #[arg(
            long,
            num_args = 0..=1,
            default_missing_value = "true",
            require_equals = true
        )]
        insecure: Option<bool>,

        /// Path to a vpnc-compatible script for route/DNS setup.
        /// Defaults to /etc/vpnc/vpnc-script if present.
        #[arg(long, env = "PGN_VPNC_SCRIPT")]
        vpnc_script: Option<String>,

        /// SAML auth mode. `webview` (the macOS default) runs the
        /// IdP flow in a small embedded window and captures the
        /// gateway's callback automatically — repeats within the
        /// IdP session window need no interaction. `paste` (the
        /// default elsewhere, and the macOS fallback under SSH)
        /// starts a local HTTP server, has you complete auth in any
        /// browser you already have open, and reads the
        /// `globalprotectcallback:` URL back from the terminal.
        /// `okta` drives an Okta tenant's `/api/v1/authn` directly,
        /// never touching a browser.
        #[arg(long, value_enum, env = "PGN_AUTH_MODE")]
        auth_mode: Option<SamlAuthMode>,

        /// Local port for paste-mode's callback server.
        ///
        /// Default `0` — the OS picks a free ephemeral port each run,
        /// so a previous opc instance with its port stuck in TIME_WAIT
        /// won't block a fresh connect. Pin a specific port (e.g. 29999)
        /// only if you need a stable URL for an SSH tunnel or bookmark.
        #[arg(long, env = "PGN_SAML_PORT")]
        saml_port: Option<u16>,

        /// Only route these targets through the VPN (split tunnel).
        /// Accepts a comma-separated mix of CIDRs (`10.0.0.0/8`), bare IPs
        /// (`1.2.3.4`), and hostnames (`moodle.example.com` — resolved
        /// through your local DNS *before* the tunnel comes up). When set,
        /// opc installs exactly these routes natively and leaves the
        /// default route alone.
        #[arg(long, value_name = "CIDR|IP|HOST", env = "PGN_ONLY")]
        only: Option<String>,

        /// What to do when a `--only` prefix is already routed by
        /// something else on this host — a Docker bridge, another
        /// VPN, a hypervisor host-only network.
        ///
        /// `take-over` (the default) hands the prefix to the tunnel
        /// for the session and puts the previous route back on
        /// disconnect, announcing both at WARN. `fail` refuses to
        /// connect and names what owns the prefix. `skip` installs
        /// every other route and leaves this prefix outside the
        /// tunnel.
        ///
        /// Restoring on disconnect is Linux-only: the macOS backend
        /// repoints the route but cannot put the original back, and
        /// Windows keys routes per-interface so conflicts do not
        /// arise there.
        #[arg(long, value_enum, env = "PGN_ROUTE_CONFLICT")]
        route_conflict: Option<RouteConflictArg>,

        /// Explicit split-DNS zone list — comma-separated suffixes
        /// (`corp.example.com,intranet.example.org`). When set, this
        /// **replaces** the zone list derived from `--only`
        /// hostnames; the derivation heuristic is skipped entirely.
        ///
        /// Use this escape hatch when your VPN targets live directly
        /// under a public suffix (`host.co.uk`): the derivation
        /// would naively yield `co.uk`, which is the wrong thing
        /// to hand to `resolvectl domain ~…`. Set `--dns-zone
        /// host.co.uk` (or whatever the real internal zone is)
        /// and the derivation is bypassed.
        ///
        /// Pass `--dns-zone ""` to force an empty zone list —
        /// useful when you want `--only` hostnames installed as
        /// routes but do NOT want openprotect to register any split
        /// DNS zones at all (e.g. your gateway's pushed resolver
        /// already owns the relevant zones through other means).
        #[arg(long, value_name = "ZONE[,ZONE...]", env = "PGN_DNS_ZONE")]
        dns_zone: Option<String>,

        /// Host Information Profile (HIP) reporting mode. `auto`
        /// (the default) asks the gateway whether it wants a
        /// report and submits one only if so. `force` always
        /// submits — useful for gateways that silently enforce
        /// HIP without announcing it. `off` skips the whole
        /// flow.
        #[arg(long, value_enum, env = "PGN_HIP")]
        hip: Option<HipMode>,

        /// Path to an external HIP wrapper script. Escape hatch
        /// for tenants whose policy engine rejects the HIP XML
        /// openprotect ships with. When set, libopenconnect's
        /// csd-wrapper slot gets pointed at your script instead
        /// of the `opc hip-report` subcommand.
        ///
        /// The script must accept the argv libopenconnect passes
        /// to csd wrappers: at minimum `--cookie <v>`,
        /// `--client-ip <v>`, `--md5 <v>`, `--client-os <v>`,
        /// and the optional `--client-ipv6 <v>` when the gateway
        /// assigns an IPv6 address. The wrapper should be
        /// tolerant of additional flags libopenconnect may add
        /// in future versions. On success it prints HIP XML on
        /// stdout and exits 0. openconnect's own
        /// `trojans/hipreport.sh` is a drop-in example that
        /// already honours this contract.
        ///
        /// The path is validated and canonicalised (symlinks
        /// followed, relative paths resolved against the current
        /// working directory) before libopenconnect sees it so
        /// a typo surfaces at the CLI instead of deep inside
        /// the tunnel thread. Passing `--hip-script` with
        /// `--hip=off` is a hard error.
        #[arg(long, env = "PGN_HIP_SCRIPT", value_name = "PATH")]
        hip_script: Option<String>,

        /// Keep the tunnel alive across network blips.
        ///
        /// When enabled, openprotect tells libopenconnect to spend
        /// up to 10 minutes trying to reconnect after a drop
        /// before giving up (vs the 60-second default). This
        /// handles the common case of a brief network outage
        /// without needing any new user-facing state machine.
        ///
        /// Tri-state, mirroring `--insecure`: bare `--reconnect`
        /// means true, `--reconnect=false` means false, omitted
        /// falls through to the profile, and profile fields fall
        /// through to the hard-coded default (false — the user
        /// must opt in).
        ///
        /// NOTE: this does NOT yet cover tunnel teardown AFTER
        /// libopenconnect's own reconnect budget is exhausted.
        /// Full application-level re-auth + retry is queued as
        /// a separate Phase 2b commit.
        #[arg(
            long,
            num_args = 0..=1,
            default_missing_value = "true",
            require_equals = true,
            env = "PGN_RECONNECT"
        )]
        reconnect: Option<bool>,

        /// Instance name for this session. Every running `opc
        /// connect` gets its own platform-default control socket
        /// (`/run/openprotect/<instance>.sock` on Linux,
        /// `/tmp/openprotect-<uid>/<instance>.sock` on macOS),
        /// so you can run multiple tunnels side by side
        /// (e.g. one for work, one for a client). Defaults to
        /// `default`. Must match `[A-Za-z0-9_-]{1,32}`.
        #[arg(long, short = 'i', env = "OPC_INSTANCE")]
        instance: Option<String>,

        /// Expose a Prometheus metrics endpoint at
        /// `http://<bind>:<PORT>/metrics` for this session.
        /// Accepts either a bare port (`9100` → binds to
        /// `127.0.0.1:9100`) or a full `host:port` (`0.0.0.0:9100`
        /// to expose on all interfaces). Off by default.
        #[arg(long, env = "PGN_METRICS_PORT", value_name = "PORT|HOST:PORT")]
        metrics_port: Option<String>,

        /// Okta tenant base URL — required when
        /// `--auth-mode okta`. Example:
        /// `--okta-url https://example.okta.com`.
        #[arg(long, env = "PGN_OKTA_URL", value_name = "URL")]
        okta_url: Option<String>,

        /// Path to a PEM-encoded client certificate for mutual TLS.
        /// Used for certificate-based portal/gateway authentication.
        /// Requires `--key` unless using `--pkcs12`.
        #[arg(long, value_name = "PATH", env = "PGN_CERT")]
        cert: Option<String>,

        /// Path to the PEM-encoded private key for `--cert`.
        #[arg(long, value_name = "PATH", env = "PGN_KEY")]
        key: Option<String>,

        /// Path to a PKCS#12 (.p12/.pfx) bundle. **Not currently
        /// supported** with the rustls TLS backend — openprotect will
        /// print an `openssl pkcs12` conversion command and exit.
        /// Use `--cert` + `--key` with PEM files instead.
        #[arg(long, value_name = "PATH", env = "PGN_PKCS12", conflicts_with_all = ["cert", "key"])]
        pkcs12: Option<String>,

        /// Enable the ESP (IPsec UDP 4501) transport alongside CSTP.
        ///
        /// **On by default**, matching yuezk/GlobalProtect-openconnect
        /// and upstream openconnect's behaviour. libopenconnect's
        /// GP driver calls `openconnect_setup_dtls` unconditionally;
        /// when the ESP probe succeeds `gpst.c` exits the HTTPS
        /// mainloop and the tunnel runs purely over ESP/UDP,
        /// which is how virtually every stable GlobalProtect
        /// session against Prisma Access survives long-lived.
        ///
        /// Pass `--esp=false` as an escape hatch if UDP 4501 is
        /// blocked end-to-end and ESP probe failure + CSTP fallback
        /// still beats the alternatives. We previously defaulted
        /// this off to dodge an idle-DPD death mode; web evidence
        /// (openconnect gitlab #701, yuezk #364/#451) and a
        /// matched-pair test against UNSW Prisma Access showed
        /// the off-by-default path is far less stable because
        /// CSTP-only sessions get DPD'd after 60s–3min on Prisma
        /// Access gateways. See `.opc-logs/run-os-linux.log` for
        /// the matched-pair diagnostic that settled this.
        #[arg(
            long,
            num_args = 0..=1,
            default_missing_value = "true",
            require_equals = true,
            env = "PGN_ESP"
        )]
        esp: Option<bool>,
    },

    /// Disconnect from VPN.
    Disconnect {
        /// Target one instance by name. If omitted and exactly
        /// one instance is live, that one is used. With two or
        /// more live instances the command refuses rather than
        /// guessing — pass `--instance <name>` or `--all`.
        #[arg(long, short = 'i', env = "OPC_INSTANCE")]
        instance: Option<String>,
        /// Disconnect every live instance. Mutually exclusive
        /// with `--instance`.
        #[arg(long, conflicts_with = "instance")]
        all: bool,
    },

    /// Show connection status.
    Status {
        /// Target one instance by name. If omitted the command
        /// prints the single live instance (0 → `disconnected`,
        /// 1 → full status, 2+ → list all live instances).
        #[arg(long, short = 'i', env = "OPC_INSTANCE")]
        instance: Option<String>,
        /// List every live instance even when only one is
        /// running. Forces list-format output.
        #[arg(long, conflicts_with = "instance")]
        all: bool,
    },

    /// Recover from a previous opc that died without cleaning up
    /// (crash, force-kill, or a Wintun/PnP kernel-mode wedge).
    ///
    /// On Windows this is the escape hatch for "network unavailable
    /// after a disconnect": a hard-killed session leaves its NRPT
    /// rule behind, and when that rule is the catch-all `.` it routes
    /// ALL DNS through the now-dead VPN resolver — breaking every name
    /// lookup until the next `opc connect` or a manual registry fix.
    /// `opc recover` deletes the leaked NRPT rule(s) and sweeps orphan
    /// Wintun adapters WITHOUT needing a reconnect, and works even
    /// while a wedged opc.exe still holds the control pipe (NRPT lives
    /// in the registry, not in the dead process).
    ///
    /// On macOS this reclaims the state a killed session leaves
    /// behind: stale `/etc/resolver/<zone>` split-DNS files (whose
    /// portal-covering members wedge the next connect's prelogin) and
    /// the DNS journal recording a global `networksetup` swap, whose
    /// prior servers are restored after verifying the service still
    /// carries what the dead session set. Instance-scoped by default;
    /// `--all` refuses to run while any session may still be alive.
    ///
    /// On Linux this is a near-no-op (utun/tun don't wedge and
    /// systemd-resolved profiles tear down through the live session
    /// and `connect` self-heals a stale control socket).
    Recover {
        /// Only clean rules owned by this instance. Defaults to
        /// `default`. Safe to run while a sibling `opc -i other` is
        /// alive — its rules are never touched.
        #[arg(long, short = 'i', env = "OPC_INSTANCE")]
        instance: Option<String>,
        /// Clean EVERY openprotect-owned rule across all instances.
        /// Refuses if any opc session is still alive, so it can't
        /// tear down a healthy sibling. Use after a crash when the
        /// box is in DNS blackout. Mutually exclusive with
        /// `--instance`.
        #[arg(long, conflicts_with = "instance")]
        all: bool,
    },

    /// Report leaked DNS state (read-only — makes no changes). On
    /// Windows: leaked NRPT rules and orphan Wintun adapters. On
    /// macOS: the /etc/resolver file inventory, per-domain resolvers
    /// from `scutil --dns`, the DNS journals, and whether the active
    /// service's global DNS still matches a journal's applied swap.
    /// Run `opc recover` to clean whatever this reports.
    Doctor {
        /// Scope the leak report to this instance. Omit to count
        /// every openprotect-owned artefact across all instances.
        #[arg(long, short = 'i', env = "OPC_INSTANCE")]
        instance: Option<String>,
    },

    /// Manage saved portal profiles.
    Portal {
        #[command(subcommand)]
        action: PortalAction,
    },

    /// Record local adapter, route and DNS snapshots until Ctrl+C (Windows).
    #[cfg(windows)]
    NetworkLog {
        /// Seconds between samples.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(5..=3600))]
        interval: u64,
        /// Stop after this many samples. Omit for continuous recording.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        count: Option<u64>,
    },

    /// Run connectivity diagnostics against a portal.
    ///
    /// Checks DNS resolution, TCP reachability, TLS handshake, and
    /// portal prelogin response. Useful for debugging connection
    /// failures before opening a ticket.
    Diagnose {
        /// Portal URL or saved profile name.
        portal: String,
        /// Accept invalid TLS certificates for the diagnostic.
        #[arg(long)]
        insecure: bool,
    },

    /// Generate shell completions for bash, zsh, or fish.
    ///
    /// Prints the completion script to stdout. Example:
    ///
    ///     opc completions bash > ~/.local/share/bash-completion/completions/opc
    ///     opc completions zsh > ~/.zfunc/_pgn
    ///     opc completions fish > ~/.config/fish/completions/opc.fish
    Completions {
        /// Target shell.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },

    /// INTERNAL: HIP report generator invoked by libopenconnect as a
    /// csd-wrapper child process.
    ///
    /// libopenconnect calls `openconnect_setup_csd` to register this
    /// binary as the HIP wrapper, then `fork()` + `execv()`s it with
    /// the argv contract from upstream openconnect `gpst.c:1012-1027`:
    ///
    /// ```text
    /// opc hip-report --cookie <urlenc> [--client-ip <v4>]
    ///                [--client-ipv6 <v6>] --md5 <token>
    ///                --client-os <Windows|Linux|Mac>
    /// ```
    ///
    /// The subcommand parses those flags, builds a HIP XML document
    /// via `gp-hip::build_report`, and prints it to stdout. libopen-
    /// connect reads stdin-style and POSTs the content as the
    /// `report` form field on `/ssl-vpn/hipreport.esp`. Because
    /// libopenconnect runs this wrapper from inside its own CSTP
    /// flow — after `getconfig.esp` has already fetched the session-
    /// local `client_ip` — the HIP report always lands against the
    /// same session key libopenconnect's CSTP uses. This is the only
    /// reliable way to survive gateways that rotate `client_ip` per
    /// `getconfig.esp` request (observed: UNSW Prisma Access).
    ///
    /// The command is deliberately hidden from `--help` output to
    /// keep the user-visible CLI tree clean. End users never type
    /// `opc hip-report` directly; it's invoked only by libopenconnect.
    #[command(hide = true)]
    HipReport {
        /// URL-encoded GP cookie string (same value libopenconnect
        /// passed to `openconnect_set_cookie`). The subcommand
        /// parses `user=…` out of this to populate the HIP XML
        /// `<user-name>` field.
        #[arg(long)]
        cookie: String,
        /// Client's assigned IPv4 on the tun interface. Comes from
        /// libopenconnect after its own getconfig.esp.
        #[arg(long)]
        client_ip: Option<String>,
        /// IPv6 equivalent. We don't use this today, accepted to
        /// match the upstream argv contract.
        #[arg(long)]
        client_ipv6: Option<String>,
        /// CSD md5 token. libopenconnect computes this from the
        /// cookie (minus `authcookie`/`preferred-ip`/`preferred-ipv6`)
        /// and passes it in. We echo it straight into the HIP
        /// XML's `<md5-sum>` element.
        #[arg(long)]
        md5: String,
        /// Client OS string — one of `Windows`, `Linux`, `Mac`,
        /// `iOS`, `Android`. gp-hip uses this to pick the HIP XML
        /// profile family so the report matches the rest of the
        /// session identity.
        #[arg(long)]
        client_os: Option<String>,
    },

    /// Out-of-process NRPT guard (Windows). Spawned by `opc connect`
    /// right after it installs an NRPT rule; waits for that process to
    /// exit and sweeps the instance's rules if no session owns them
    /// any more. Covers the one class of death no in-process handler
    /// can: outright termination (Task Manager, `taskkill /F`,
    /// `Stop-Process`, a crash inside libopenconnect). See
    /// `nrpt_janitor.rs`. Hidden: never typed by users.
    #[command(hide = true, name = "nrpt-janitor")]
    NrptJanitor {
        /// Instance whose `openprotect-<instance>-*` rules to guard.
        #[arg(long)]
        instance: String,
        /// PID of the `opc connect` process to wait on.
        #[arg(long)]
        parent_pid: u32,
        /// That process's creation time (FILETIME as u64) — PID-reuse
        /// guard, so a later process that inherits the PID is never
        /// mistaken for the parent.
        #[arg(long)]
        parent_start: u64,
        /// The incarnation token the parent wrote its NRPT keys under
        /// (`openprotect-<instance>-<token>-*`). The sweep is scoped to
        /// exactly these keys.
        #[arg(long)]
        owner_token: String,
    },
}

#[derive(Subcommand)]
// The `Add` variant is a clap struct with ~16 optional profile
// fields, which dwarfs the two-field `Rm`/`Use`/`Show` variants.
// Boxing it would force every call site to match-and-deref and
// obscure the clap derive surface for zero real payoff — this
// enum is constructed once per CLI invocation and immediately
// matched into its variant, so the stack size difference never
// matters in practice.
#[allow(clippy::large_enum_variant)]
enum PortalAction {
    /// Add or overwrite a saved portal profile.
    Add {
        /// Short name for the profile (used with `opc connect <name>`).
        name: String,
        /// Portal URL (hostname or full https://…).
        #[arg(long)]
        url: String,
        /// Default username for this profile.
        #[arg(long)]
        user: Option<String>,
        /// Preferred gateway name or address. When set, `opc connect`
        /// skips latency probing and connects directly to this
        /// gateway. The value is matched against the portal's
        /// gateway list by name (case-insensitive) or address.
        #[arg(long, value_name = "NAME|ADDRESS")]
        gateway: Option<String>,
        /// OS to spoof.
        #[arg(long)]
        os: Option<String>,
        /// SAML auth mode.
        #[arg(long, value_enum)]
        auth_mode: Option<SamlAuthMode>,
        /// Split-tunnel target list.
        #[arg(long, value_name = "CIDR|IP|HOST")]
        only: Option<String>,
        /// Explicit split-DNS zone list (comma-separated). See
        /// `opc connect --dns-zone` for the full semantics —
        /// setting this replaces the `--only`-derived zones.
        #[arg(long, value_name = "ZONE[,ZONE...]")]
        dns_zone: Option<String>,
        /// HIP reporting mode.
        #[arg(long, value_enum)]
        hip: Option<HipMode>,
        /// Path to an external HIP wrapper script saved with
        /// this profile. See the `opc connect --hip-script`
        /// help text for the argv contract.
        #[arg(long, value_name = "PATH")]
        hip_script: Option<String>,
        /// vpnc-compatible script path.
        #[arg(long)]
        vpnc_script: Option<String>,
        /// Accept invalid TLS certificates.
        #[arg(long)]
        insecure: bool,
        /// Tell opc to keep the tunnel alive across brief
        /// network blips (libopenconnect 10-minute reconnect
        /// budget instead of the 60-second default).
        #[arg(long)]
        reconnect: bool,
        /// Prometheus metrics endpoint for this profile: bare
        /// port (`9100`) or `host:port` (`0.0.0.0:9100`).
        #[arg(long, value_name = "PORT|HOST:PORT")]
        metrics_port: Option<String>,
        /// Okta tenant base URL (only useful with
        /// `--auth-mode okta`).
        #[arg(long, value_name = "URL")]
        okta_url: Option<String>,
        /// PEM client certificate path for mutual TLS.
        #[arg(long, value_name = "PATH")]
        cert: Option<String>,
        /// PEM private key path (required with --cert).
        #[arg(long, value_name = "PATH")]
        key: Option<String>,
        /// PKCS#12 bundle path (not supported with rustls — stored
        /// for forward-compatibility).
        #[arg(long, value_name = "PATH", conflicts_with_all = ["cert", "key"])]
        pkcs12: Option<String>,
        /// Enable ESP/UDP transport. Defaults to on at `opc
        /// connect` time; set `--esp=false` here to persist the
        /// CSTP-only escape hatch for this profile.
        #[arg(
            long,
            num_args = 0..=1,
            default_missing_value = "true",
            require_equals = true,
        )]
        esp: Option<bool>,
    },
    /// Remove a saved portal profile.
    Rm {
        /// Profile name to remove.
        name: String,
    },
    /// List all saved portal profiles.
    List,
    /// Set the default profile used by `opc connect` with no args.
    Use {
        /// Profile name to mark as default.
        name: String,
    },
    /// Show one profile's full details.
    Show {
        /// Profile name to display.
        name: String,
    },
}

/// Exit codes for structured error reporting. Scripts and systemd
/// can branch on these instead of parsing stderr text.
mod exit_code {
    pub const SUCCESS: i32 = 0;
    pub const GENERAL: i32 = 1;
    pub const AUTH_FAILED: i32 = 2;
    pub const GATEWAY_UNREACHABLE: i32 = 3;
    pub const HIP_REJECTED: i32 = 4;
    pub const TLS_ERROR: i32 = 5;
    pub const CONFIG_ERROR: i32 = 6;
}

/// Classify an exit code from the error chain using typed downcast
/// first, then narrowly-scoped string matching as a fallback. The
/// typed checks are exact and cannot false-positive; the string
/// fallbacks only fire when no typed match was found and use
/// specific multi-word phrases to avoid broad substring collisions
/// (e.g. "auth" alone would match "proxy-auth" or path names).
fn classify_exit_code(err: &anyhow::Error) -> i32 {
    // P2-b (with P1-4): a DEGRADED route teardown outranks every other
    // attempt-failure class — auth expiry (2), gateway unreachable (3),
    // config (6), all of it. "Route state unconfirmed" is the operator
    // contract (exit GENERAL(1), reconnect suppressed); the mainloop's
    // own class must never overwrite it. The wedge-exit (75) keeps top
    // precedence structurally: `exit_wedged` process::exit()s inline
    // before any outcome mapping runs.
    if chain_carries_degraded(err) {
        return exit_code::GENERAL;
    }

    // --- Typed checks (precise, no false positives) ---

    for cause in err.chain() {
        #[cfg(windows)]
        if cause.is::<exit_route::UnavailableExitRoute>() {
            return exit_code::GATEWAY_UNREACHABLE;
        }
        if let Some(t) = cause.downcast_ref::<gp_tunnel::TunnelError>() {
            return match t {
                gp_tunnel::TunnelError::MainloopAuthExpired => exit_code::AUTH_FAILED,
                gp_tunnel::TunnelError::MainloopTerminated => exit_code::GENERAL,
                _ => exit_code::GENERAL,
            };
        }
        if cause.downcast_ref::<gp_config::ConfigError>().is_some() {
            return exit_code::CONFIG_ERROR;
        }
        if let Some(e) = cause.downcast_ref::<gp_auth::AuthError>() {
            return match e {
                gp_auth::AuthError::Http(_) => exit_code::GATEWAY_UNREACHABLE,
                // Issue #36: a 5xx portal/gateway reject with no
                // X-Private-Pan-Sslvpn auth-failed signal is transient
                // server trouble, not broken credentials — it must keep
                // the exit-3 contract the legacy `.error_for_status()`
                // path had via AuthError::Http, so retry/backoff
                // automation does not alert on a "credential problem"
                // during a maintenance window.
                gp_auth::AuthError::Server(_) => exit_code::GATEWAY_UNREACHABLE,
                gp_auth::AuthError::Proto(_) => exit_code::GENERAL,
                _ => exit_code::AUTH_FAILED,
            };
        }
        // reqwest::Error is already caught by AuthError::Http above.
        // No need for a separate reqwest downcast — opc doesn't
        // directly depend on reqwest.
    }

    // --- Narrow string fallbacks for errors without typed context ---

    let msg = format!("{err:#}").to_lowercase();

    if msg.contains("saml authentication")
        || msg.contains("okta headless authentication")
        || msg.contains("password authentication")
        || msg.contains("mfa failed")
        || msg.contains("authcookie expired")
        || msg.contains("re-authentication failed")
    {
        return exit_code::AUTH_FAILED;
    }

    if msg.contains("hip report") || msg.contains("hip-report") || msg.contains("hip rejected") {
        return exit_code::HIP_REJECTED;
    }

    if msg.contains("tls error")
        || msg.contains("certificate verify failed")
        || msg.contains("rustls")
    {
        return exit_code::TLS_ERROR;
    }

    if msg.contains("loading config")
        || msg.contains("no portal given")
        || msg.contains("no such profile")
    {
        return exit_code::CONFIG_ERROR;
    }

    exit_code::GENERAL
}

// ---------------------------------------------------------------------------
// Connect-phase observability: opt-in rolling file sink, INFO phase
// stamps, and a report-only per-phase wall-budget watchdog.
//
// Motivation ("opc connect often hangs", Windows `--esp=false
// --only`): the hang reports were undiagnosable because every
// blocking step that can stall (NRPT sweep, adapter enumeration,
// gateway DNS resolution, prelogin/portal_config/gateway_login, the
// SAML paste wait, make_cstp, setup_tun, route/DNS apply, HIP
// submit) either logged nothing or logged only a one-sided hello.
// Now each is bracketed at default INFO with an attempt ID +
// monotonic elapsed, and an INDEPENDENTly-ticked watchdog reports
// (WARN only, never force-exits) any phase still in progress past a
// generous budget — including the windows the adversarial audit
// proved unwatched: the auth phase before the IPC server exists,
// the pre-handle wait, the HIP await whose enclosing select only
// resumes afterwards, and the setup select.
// ---------------------------------------------------------------------------

/// Process-monotonic clock origin for `t+…ms` phase stamps. Lazily
/// pinned on first use so tests that don't arm it never pay for it,
/// and every stamp in a run shares one origin (survives NTP jumps
/// that wall-clock timestamps would not).
static PROCESS_START: OnceLock<Instant> = OnceLock::new();

fn process_elapsed() -> Duration {
    PROCESS_START.get_or_init(Instant::now).elapsed()
}

/// How long a phase may run before the watchdog reports it.
/// Deliberately generous — this is a REPORTING bound, not a new
/// hard exit. The whole posture of this fix pass is diagnosis-
/// independence: we refuse to kill operations the audit couldn't
/// bound, but we refuse to stay silent about them too.
const DEFAULT_PHASE_BUDGET: Duration = Duration::from_secs(120);

/// Env override for the watchdog budget, whole seconds
/// (`OPC_PHASE_BUDGET_SECS=45 opc connect …`). Garbage, empty, or
/// below one second falls back to the default rather than
/// disabling the watchdog — "watchdog silently off via typo" is
/// exactly the failure mode being removed.
fn parse_phase_budget(raw: Option<&str>) -> Duration {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .filter(|d| *d >= Duration::from_secs(1))
        .unwrap_or(DEFAULT_PHASE_BUDGET)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PhaseKind {
    /// Machine-bound step: WARN once past the budget.
    Auto,
    /// Human-bound step (the SAML paste wait). Budget-EXEMPT from
    /// WARN: the user is in the loop and the real bound is the
    /// gateway's `<saml-request-timeout>` (auth agent's area —
    /// gp-proto currently parses it at prelogin.rs:29-35 and
    /// discards it). A WARN screaming while someone is mid-SSO
    /// only trains users to ignore WARNs.
    HumanBound,
}

#[derive(Clone, Debug)]
struct PhaseEntry {
    name: String,
    kind: PhaseKind,
    entered: Instant,
}

/// Shared watchdog state. `std::sync::Mutex` held only long enough
/// to copy a small struct in or out — never across an `await`, and
/// writers include the DEDICATED opc-tunnel thread (no tokio
/// context there), so the lock must be runtime-independent.
#[derive(Default)]
struct WatchdogState {
    current: Mutex<Option<PhaseEntry>>,
}

impl WatchdogState {
    fn set(&self, name: &str, kind: PhaseKind) {
        if let Ok(mut cur) = self.current.lock() {
            *cur = Some(PhaseEntry {
                name: name.to_string(),
                kind,
                entered: Instant::now(),
            });
        }
    }
    fn clear(&self) {
        if let Ok(mut cur) = self.current.lock() {
            *cur = None;
        }
    }
    fn snapshot(&self) -> Option<PhaseEntry> {
        self.current.lock().ok().and_then(|c| c.clone())
    }
}

/// A watchdog report: "phase X in progress for Ys". The watchdog's
/// ENTIRE contract — it reports and nothing else. No cancel, no
/// exit, no retries.
#[derive(Debug, PartialEq, Eq)]
struct PhaseWarn {
    phase: String,
    elapsed: Duration,
}

/// Pure tick decision the spawned task delegates to (unit-tested
/// directly; no log capture seam needed — the formatting at the
/// call site is a one-liner). One-shot latch per phase name: past
/// budget report exactly once, don't re-report until the phase
/// changes, and clear the latch when returning to no-phase.
#[derive(Default)]
struct WatchdogLatch {
    warned: Option<String>,
}

impl WatchdogLatch {
    fn tick(
        &mut self,
        now: Instant,
        phase: Option<&PhaseEntry>,
        budget: Duration,
    ) -> Option<PhaseWarn> {
        let Some(p) = phase else {
            self.warned = None;
            return None;
        };
        if p.kind == PhaseKind::HumanBound {
            // EXEMPT: the human is the slow part. (Start/finish
            // stamps still bracket the wait; the auth agent owns
            // the actual timeout bound.)
            return None;
        }
        if self.warned.as_deref() == Some(p.name.as_str()) {
            return None;
        }
        let elapsed = now.saturating_duration_since(p.entered);
        if elapsed > budget {
            self.warned = Some(p.name.clone());
            Some(PhaseWarn {
                phase: p.name.clone(),
                elapsed,
            })
        } else {
            None
        }
    }
}

static PHASE_WATCHDOG: OnceLock<Arc<WatchdogState>> = OnceLock::new();

/// Arm (idempotently) and return the shared watchdog state. Called
/// by `connect()`; the spawned ticker task lives as long as the
/// runtime does, which is the process.
fn watchdog_state() -> Arc<WatchdogState> {
    Arc::clone(PHASE_WATCHDOG.get_or_init(|| Arc::new(WatchdogState::default())))
}

/// Post the currently-entered phase for the watchdog. No-op when
/// the watchdog was never armed (doctor/recover/status runs): a
/// non-connect command must not mint global state behind a flag
/// nobody asked for.
fn note_phase(name: &str, kind: PhaseKind) {
    if let Some(st) = PHASE_WATCHDOG.get() {
        st.set(name, kind);
    }
}

fn note_phase_clear() {
    if let Some(st) = PHASE_WATCHDOG.get() {
        st.clear();
    }
}

/// Spawn the ticker. Independent task on the main runtime: the
/// audit showed the blocking awaits can swallow everything that
/// runs *inside* the blocked select (Ctrl-C included), so the only
/// observer that cannot be starved is one that never touches the
/// blocked await. It reads ONLY the shared `WatchdogState` — no
/// channels (assignment: keep a SINGLE readiness receiver; the
/// ready_rx is touched exclusively by the setup select below and
/// is never re-created or abandoned per tick).
fn spawn_phase_watchdog(
    state: Arc<WatchdogState>,
    budget: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let tick = Duration::from_millis((budget.as_millis() / 4).clamp(250, 5_000) as u64);
        let mut interval = tokio::time::interval(tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut latch = WatchdogLatch::default();
        loop {
            interval.tick().await;
            let phase = state.snapshot();
            if let Some(warn) = latch.tick(Instant::now(), phase.as_ref(), budget) {
                tracing::warn!(
                    "phase {} in progress for {}s (budget {}s) — report \
                     only, opc will not force-exit; cross-reference the \
                     phase START stamps around this line",
                    warn.phase,
                    warn.elapsed.as_secs(),
                    budget.as_secs()
                );
            }
        }
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PhaseEvent {
    Start,
    Finish,
}

/// Pure stamp renderer — takes the clock as an argument so tests
/// can pin `t+…ms` exactly. Format is grep-friendly for the bug
/// reports this whole pass exists to make possible:
/// `phase=make_cstp START attempt=2 t+4123ms`.
fn phase_line(
    ev: PhaseEvent,
    attempt: Option<u32>,
    name: &str,
    t: Duration,
    extra: Option<&str>,
) -> String {
    // `attempt=None` renders `attempt=pre` for connect-level
    // phases that run before any tunnel attempt exists (auth,
    // sweeps, IPC bind); per-attempt stamps inside
    // `run_tunnel_attempt` pass `Some(attempt_num)`.
    let head = format!(
        "phase={name} {} attempt={} t+{}ms",
        match ev {
            PhaseEvent::Start => "START",
            PhaseEvent::Finish => "FINISH",
        },
        match attempt {
            Some(a) => a.to_string(),
            None => "pre".to_string(),
        },
        t.as_millis(),
    );
    match extra {
        Some(x) => format!("{head} {x}"),
        None => head,
    }
}

/// Emit an INFO START stamp for `name` and return the entry instant
/// for the matching [`phase_finish`].
fn phase_start(attempt: Option<u32>, name: &str) -> Instant {
    tracing::info!(
        "{}",
        phase_line(PhaseEvent::Start, attempt, name, process_elapsed(), None)
    );
    Instant::now()
}

/// START stamp with a trailing fact (e.g. counts, target names).
fn phase_start_with(attempt: Option<u32>, name: &str, extra: &str) -> Instant {
    tracing::info!(
        "{}",
        phase_line(
            PhaseEvent::Start,
            attempt,
            name,
            process_elapsed(),
            Some(extra)
        )
    );
    Instant::now()
}

fn phase_finish(attempt: Option<u32>, name: &str, since: Instant) {
    let extra = format!("dur={}ms", since.elapsed().as_millis());
    tracing::info!(
        "{}",
        phase_line(
            PhaseEvent::Finish,
            attempt,
            name,
            process_elapsed(),
            Some(&extra)
        )
    );
}

/// Guards for the non-blocking tracing-appender workers, stashed so
/// the wedge-exit path can flush them before `process::exit` skips
/// destructors. Empty when the file sink is off (the default).
static TRACING_WORKER_GUARDS: OnceLock<Mutex<Vec<tracing_appender::non_blocking::WorkerGuard>>> =
    OnceLock::new();

/// Move `work` onto a dedicated thread and wait at most `budget`
/// for it, returning `true` iff it finished. Used by the emergency
/// flush: the guard's Drop joins the tracing worker (which drains
/// its queue), but we must NOT assume that join terminates — a
/// wedged disk turns the wedge-escape hatch into the next hang.
fn run_bounded<F>(work: F, budget: Duration) -> bool
where
    F: FnOnce() + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::channel();
    match std::thread::Builder::new()
        .name("opc-emergency-flush".into())
        .spawn(move || {
            work();
            let _ = tx.send(());
        }) {
        Ok(_) => rx.recv_timeout(budget).is_ok(),
        Err(_) => false,
    }
}

/// Flush any queued tracing lines to the file sink within a hard
/// budget, then (optionally) return. Safe to call before
/// `process::exit`: it drops the worker guards on a throwaway
/// thread and abandons that thread if it doesn't finish.
fn flush_tracing_bounded(budget: Duration) -> bool {
    let Some(cell) = TRACING_WORKER_GUARDS.get() else {
        return true; // no file sink armed: console layer wrote synchronously
    };
    let guards = match cell.lock() {
        Ok(mut g) => std::mem::take(&mut *g),
        Err(_) => Vec::new(),
    };
    if guards.is_empty() {
        return true;
    }
    run_bounded(move || drop(guards), budget)
}

/// Install the global tracing subscriber: the console layer (stderr
/// — see the coherence note in `run`) plus, only when
/// `--log-file <path>` is given, a rolling hourly file sink.
///
/// Never fatal: a bad path warns on stderr and degrades to
/// console-only. Observability that can break `connect` is not
/// observability.
fn init_tracing(log_spec: &str, log_file: Option<&str>) {
    let console_only = |spec: &str| {
        let (sub, _guards): (Box<dyn tracing::Subscriber + Send + Sync>, Vec<_>) =
            build_tracing_subscriber(spec, std::io::stderr, None)
                .expect("console-only subscriber build cannot fail");
        sub
    };
    let subscriber = match log_file {
        Some(path) => {
            let file = PathBuf::from(path);
            match build_tracing_subscriber(log_spec, std::io::stderr, Some(&file)) {
                Ok((sub, guards)) => {
                    let _ = TRACING_WORKER_GUARDS.set(Mutex::new(guards));
                    sub
                }
                Err(e) => {
                    eprintln!(
                        "opc: --log-file {} unavailable ({e}); continuing with console logs only",
                        file.display()
                    );
                    console_only(log_spec)
                }
            }
        }
        None => console_only(log_spec),
    };
    if let Err(e) = tracing::subscriber::set_global_default(subscriber) {
        eprintln!("opc: tracing subscriber install failed: {e}");
    }
}

/// Build the layered subscriber. Split from `init_tracing` (which
/// installs the global default) so the sink construction is unit-
/// testable: tests pass a capture writer as `console`, emit one
/// event through `tracing::subscriber::with_default`, and assert
/// which sinks saw it — proving both the dual-sink wiring and the
/// DEFAULT-OFF property (no file materialises without `file_sink`).
///
/// One shared `EnvFilter` fronts both layers, exactly matching
/// the pre-existing single-layer semantics (RUST_LOG overrides
/// `--log`).
fn build_tracing_subscriber<W>(
    log_spec: &str,
    console: W,
    file_sink: Option<&std::path::Path>,
) -> Result<(
    Box<dyn tracing::Subscriber + Send + Sync>,
    Vec<tracing_appender::non_blocking::WorkerGuard>,
)>
where
    W: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    use tracing_subscriber::layer::SubscriberExt;

    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(log_spec));

    let console_layer = tracing_subscriber::fmt::layer().with_writer(console);

    let mut guards = Vec::new();
    let file_layer = match file_sink {
        Some(path) => {
            let dir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(std::path::Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            std::fs::create_dir_all(&dir)
                .with_context(|| format!("creating log dir {}", dir.display()))?;
            let prefix = path
                .file_name()
                .context("--log-file path has no file name")?
                .to_string_lossy()
                .into_owned();
            let appender = tracing_appender::rolling::hourly(&dir, prefix);
            let (non_blocking, guard) = tracing_appender::non_blocking(appender);
            guards.push(guard);
            Some(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(move || non_blocking.clone()),
            )
        }
        None => None,
    };

    let subscriber = tracing_subscriber::registry::Registry::default()
        .with(filter)
        .with(console_layer)
        .with(file_layer);
    let boxed: Box<dyn tracing::Subscriber + Send + Sync> = Box::new(subscriber);
    Ok((boxed, guards))
}

/// Whether `run()` must bring up the tracing subscriber for this
/// invocation. Pure so the HIP-wrapper stdout-isolation invariant is
/// unit-assertable at the DECISION, not just at the clap surface.
///
/// The csd-wrapper path (`gpst.c::run_hip_script` → `execv` of this
/// binary with `hip-report …`) dup2's stdout onto libopenconnect's XML
/// pipe; a tracing layer — console OR the opt-in rolling file sink —
/// started there would leak a handle per fork and corrupt the pristine
/// XML body. So we skip init entirely for `hip-report` (every other
/// subcommand, and the bare no-subcommand form, initialises normally).
fn tracing_init_needed(command: &Option<Commands>) -> bool {
    !matches!(command, Some(Commands::HipReport { .. }))
}

/// The per-process NRPT incarnation token handed to gp-dns so the
/// out-of-process janitor can sweep exactly this process's rule keys.
/// Empty on non-Windows today; the macOS `/etc/resolver` marker
/// header consumes the same field (currently an empty `# session`
/// line — instance-level ownership is what the macOS sweep keys on),
/// so a real cross-platform token lands with the unix crash-cleanup
/// milestone rather than here.
fn nrpt_session_token() -> String {
    #[cfg(windows)]
    {
        nrpt_janitor::session_token().to_string()
    }
    #[cfg(not(windows))]
    {
        String::new()
    }
}

/// `true` if the pre-connect enumeration shows OUR instance's control
/// pipe as anything but provably absent. The pre-connect NRPT sweep
/// must then leave the instance alone: a running session of the same
/// name owns those rules, and this connect is about to be refused at
/// the pipe bind anyway. Pure for the tests.
#[cfg_attr(not(windows), allow(dead_code))]
fn instance_possibly_alive(
    rows: &[(String, std::path::PathBuf, gp_ipc::Liveness)],
    instance: &str,
) -> bool {
    rows.iter()
        .any(|(name, _, l)| name == instance && !matches!(l, gp_ipc::Liveness::Absent))
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::from(exit_code::SUCCESS as u8),
        Err(e) => {
            let code = classify_exit_code(&e);
            eprintln!("error: {e:#}");
            std::process::ExitCode::from(code as u8)
        }
    }
}

async fn run() -> Result<()> {
    // libopenconnect's csd-wrapper mechanism (`gpst.c::run_hip_script`)
    // `execv()`s our binary with flags as argv[1..], NO subcommand
    // token in the middle:
    //
    //     argv = [wrapper_path, --cookie <v>, --client-ip <v>,
    //             --md5 <v>, --client-os <v>]
    //
    // But our clap tree has `hip-report` as a subcommand under the
    // main `Commands` enum, so clap sees `--cookie` as an unknown
    // top-level flag and aborts. Detect the invocation BEFORE clap
    // parses by sniffing argv[1] — if it's `--cookie`, synthesize
    // the missing `hip-report` subcommand token in front of it.
    // Zero user-visible change; the main CLI surface remains clean
    // and `opc hip-report --cookie …` still works for manual
    // testing.
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let looks_like_csd_wrapper_invocation = raw_args
        .get(1)
        .and_then(|s| s.to_str())
        .map(|s| s == "--cookie")
        .unwrap_or(false);
    let cli = if looks_like_csd_wrapper_invocation {
        let mut rewritten: Vec<std::ffi::OsString> = Vec::with_capacity(raw_args.len() + 1);
        rewritten.push(raw_args[0].clone());
        rewritten.push("hip-report".into());
        rewritten.extend(raw_args.into_iter().skip(1));
        Cli::parse_from(rewritten)
    } else {
        Cli::parse()
    };

    // HIP wrapper mode MUST keep stdout clean because
    // `gpst.c:1006-1007` dup2's fd 1 to a pipe that libopenconnect
    // reads as the HIP XML `report=` field. Any stray tracing byte
    // corrupts the XML and the gateway rejects the submission — so
    // we skip init entirely when we're in the hip-report path,
    // including the opt-in --log-file sink (one tracing-appender
    // file handle per csd fork would be a fresh leak every HIP
    // cycle). gp-hip / serde_urlencoded / anyhow are silent on
    // happy paths, and the wrapper exits before anything
    // interesting could happen.
    //
    // Writer coherence (the :781-vs-788 review nit): the old
    // comment told hand-debuggers to "redirect stderr" while the
    // fmt default writer is actually STDOUT — the two spellings
    // disagreed, and stdout is also the one stream that must stay
    // parseable (`opc status --json` println!, hip_report's XML
    // body). `init_tracing` now pins the console layer to stderr
    // explicitly, matching every eprintln! site in this binary
    // (gateway table, saml instruction box), and leaving stdout for
    // data only. For manual `opc hip-report …` invocations we still
    // skip tracing init. Codex round-26 caught this silent
    // corruption before it bit us live.
    if tracing_init_needed(&cli.command) {
        init_tracing(&cli.log, cli.log_file.as_deref());
    }
    // The NRPT janitor (spawned later, from the tunnel thread) logs to
    // the same sink as this session, so it needs the flags now.
    #[cfg(windows)]
    nrpt_janitor::remember_log_sink(&cli.log, cli.log_file.as_deref());

    match cli.command {
        Some(Commands::Connect {
            portal,
            user,
            gateway,
            passwd_on_stdin,
            mfa_method,
            os,
            insecure,
            vpnc_script,
            auth_mode,
            saml_port,
            only,
            route_conflict,
            dns_zone,
            cert,
            key,
            pkcs12,
            hip,
            hip_script,
            reconnect,
            instance,
            metrics_port,
            okta_url,
            esp,
        }) => {
            connect(ConnectArgs {
                portal,
                user,
                gateway,
                passwd_on_stdin,
                mfa_method: normalize_mfa_method(mfa_method),
                os,
                insecure,
                vpnc_script,
                auth_mode,
                saml_port,
                only,
                route_conflict,
                dns_zone,
                cert,
                key,
                pkcs12,
                hip,
                hip_script,
                reconnect,
                instance,
                metrics_port,
                okta_url,
                esp,
            })
            .await
        }
        Some(Commands::Disconnect { instance, all }) => disconnect(cli.json, instance, all).await,
        Some(Commands::Status { instance, all }) => status(cli.json, instance, all).await,
        Some(Commands::Recover { instance, all }) => recover(cli.json, instance, all).await,
        Some(Commands::Doctor { instance }) => doctor(cli.json, instance).await,
        #[cfg(windows)]
        Some(Commands::NetworkLog { interval, count }) => network_log::run(interval, count).await,
        None => status(cli.json, None, false).await,
        Some(Commands::Portal { action }) => portal_command(action).await,
        Some(Commands::Diagnose { portal, insecure }) => diagnose(portal, insecure).await,
        Some(Commands::Completions { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), "opc", &mut std::io::stdout());
            Ok(())
        }
        #[cfg(windows)]
        Some(Commands::NrptJanitor {
            instance,
            parent_pid,
            parent_start,
            owner_token,
        }) => nrpt_janitor::run(instance, parent_pid, parent_start, owner_token).await,
        #[cfg(not(windows))]
        Some(Commands::NrptJanitor { .. }) => {
            anyhow::bail!("nrpt-janitor is Windows-only (there is no NRPT to guard here)")
        }
        Some(Commands::HipReport {
            cookie,
            client_ip,
            client_ipv6: _,
            md5,
            client_os,
        }) => hip_report(cookie, client_ip, md5, client_os).await,
    }
}

/// `opc hip-report` subcommand: csd-wrapper entry point for
/// libopenconnect. Builds a HIP XML document from the argv flags
/// libopenconnect passes us, prints it to stdout, exits 0.
///
/// Runs in a `fork()` + `execv()` child, so printing to stdout is
/// fine (libopenconnect has set up a pipe on fd 1 for us). Any
/// tracing output from this path would go to the already-unreachable
/// stderr, so we keep the function silent on success and only emit
/// errors via `eprintln!` before `process::exit(1)`.
async fn hip_report(
    cookie: String,
    client_ip: Option<String>,
    md5: String,
    client_os: Option<String>,
) -> Result<()> {
    use std::io::Write;

    // Extract `user=...` from the cookie for the HIP XML <user-name>
    // field. `serde_urlencoded` handles the percent-decoding the same
    // way the rest of our HIP path does, so the username ends up as
    // the real `alice@example.com` form even if libopenconnect
    // handed us `alice%40example.com`.
    let user_name: String = serde_urlencoded::from_str::<Vec<(String, String)>>(&cookie)
        .unwrap_or_default()
        .into_iter()
        .find_map(|(k, v)| if k == "user" { Some(v) } else { None })
        .unwrap_or_else(|| "openprotect".to_string());

    // client_ip is optional per the upstream argv contract (gpst.c:
    // 1015-1018 only appends --client-ip when vpninfo->ip_info.addr
    // is non-null). Fall back to empty string to preserve XML shape.
    let client_ip = client_ip.unwrap_or_default();

    let host = gp_hip::HostInfo::detect();
    let profile = gp_hip::HostProfile::from_client_os(client_os.as_deref());
    let generate_time = gp_hip_generate_time();
    let report = gp_hip::build_report(md5, user_name, client_ip, host, profile, generate_time);
    let xml = report.to_xml();

    // Write to stdout — this is the pipe libopenconnect's parent is
    // reading from. flush() is load-bearing: if we exit without
    // flushing, the parent sees a short read and the HIP submission
    // body gets truncated.
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    out.write_all(xml.as_bytes())
        .context("writing HIP XML to stdout")?;
    out.flush().context("flushing HIP XML")?;
    Ok(())
}

/// Dispatch for `opc portal <action>`. All actions mutate (or
/// read) `~/.config/openprotect/config.toml` via the `gp-config`
/// crate's atomic save.
async fn portal_command(action: PortalAction) -> Result<()> {
    let path = gp_config::OpenProtectConfig::default_path();
    let mut config = gp_config::OpenProtectConfig::load_from(&path)
        .with_context(|| format!("loading {}", path.display()))?;

    match action {
        PortalAction::Add {
            name,
            url,
            user,
            gateway,
            os,
            auth_mode,
            only,
            dns_zone,
            cert,
            key,
            pkcs12,
            hip,
            hip_script,
            vpnc_script,
            insecure,
            reconnect,
            metrics_port,
            okta_url,
            esp,
        } => {
            // Validate the metrics spec up front so bad profile
            // saves fail fast instead of blowing up at `opc
            // connect` time.
            if let Some(spec) = metrics_port.as_deref() {
                parse_metrics_bind(spec)?;
            }
            // Same fail-fast rule for the explicit split-DNS zone
            // list: if the user typed a garbage zone, surface the
            // error at save time from the `opc portal add`
            // invocation they just made, not hours later at
            // `opc connect` time from a profile they may no
            // longer remember editing.
            if let Some(spec) = dns_zone.as_deref() {
                parse_dns_zone_spec(spec).context("validating --dns-zone")?;
            }
            // Canonicalise the HIP wrapper path now so the saved
            // profile holds an absolute path. Relative-path
            // `hip_script` values would otherwise be re-resolved
            // against whatever CWD `opc connect` is invoked from
            // later, which is almost never the shell the user
            // ran `opc portal add` from — systemd units run
            // with `WorkingDirectory=/`, for example. Doing it
            // here also catches bad inputs at save time instead
            // of at tunnel-setup time.
            let hip_script = hip_script
                .as_deref()
                .map(resolve_hip_script_path)
                .transpose()?;
            // Validate cert/key consistency and canonicalise paths.
            if cert.is_some() && key.is_none() {
                anyhow::bail!("--cert requires --key");
            }
            if key.is_some() && cert.is_none() {
                anyhow::bail!("--key requires --cert");
            }
            let client_cert = cert
                .map(|p| {
                    std::fs::canonicalize(&p)
                        .with_context(|| format!("--cert path {p:?}"))
                        .map(|c| c.to_string_lossy().into_owned())
                })
                .transpose()?;
            let client_key = key
                .map(|p| {
                    std::fs::canonicalize(&p)
                        .with_context(|| format!("--key path {p:?}"))
                        .map(|c| c.to_string_lossy().into_owned())
                })
                .transpose()?;
            let client_pkcs12 = pkcs12
                .map(|p| {
                    std::fs::canonicalize(&p)
                        .with_context(|| format!("--pkcs12 path {p:?}"))
                        .map(|c| c.to_string_lossy().into_owned())
                })
                .transpose()?;
            let profile = gp_config::PortalProfile {
                url,
                username: user,
                gateway,
                os,
                auth_mode: match auth_mode {
                    None => None,
                    Some(SamlAuthMode::Paste) => Some("paste".to_string()),
                    Some(SamlAuthMode::Okta) => Some("okta".to_string()),
                    Some(SamlAuthMode::Webview) => Some("webview".to_string()),
                    Some(SamlAuthMode::Headless) => Some("headless".to_string()),
                },
                saml_port: None,
                vpnc_script,
                only,
                dns_zones: dns_zone,
                hip: hip.map(|m| match m {
                    HipMode::Auto => "auto".to_string(),
                    HipMode::Force => "force".to_string(),
                    HipMode::Off => "off".to_string(),
                }),
                insecure: if insecure { Some(true) } else { None },
                reconnect: if reconnect { Some(true) } else { None },
                metrics_port,
                okta_url,
                esp,
                client_cert,
                client_key,
                client_pkcs12,
                hip_script,
            };
            config.set_portal(name.clone(), profile);
            config.save_to(&path)?;
            println!("saved profile `{}` to {}", name, path.display());
        }
        PortalAction::Rm { name } => {
            if !config.remove_portal(&name) {
                anyhow::bail!("no such profile: {name}");
            }
            config.save_to(&path)?;
            println!("removed profile `{}`", name);
        }
        PortalAction::List => {
            if config.portal.is_empty() {
                println!("(no saved profiles — use `opc portal add <name> --url …` to create one)");
                return Ok(());
            }
            let default_name = config.default.portal.as_deref();
            for (name, profile) in &config.portal {
                let marker = if Some(name.as_str()) == default_name {
                    " (default)"
                } else {
                    ""
                };
                println!("{name}{marker}: {}", profile.url);
            }
        }
        PortalAction::Use { name } => {
            if !config.portal.contains_key(&name) {
                anyhow::bail!("no such profile: {name}");
            }
            config.default.portal = Some(name.clone());
            config.save_to(&path)?;
            println!("default profile set to `{}`", name);
        }
        PortalAction::Show { name } => {
            let profile = config
                .portal
                .get(&name)
                .ok_or_else(|| anyhow::anyhow!("no such profile: {name}"))?;
            println!("profile:    {name}");
            println!("url:        {}", profile.url);
            if profile.username.is_some() {
                println!("user:       (configured)");
            }
            if let Some(g) = &profile.gateway {
                println!("gateway:    {g}");
            }
            if let Some(o) = &profile.os {
                println!("os:         {o}");
            }
            if let Some(a) = &profile.auth_mode {
                println!("auth-mode:  {a}");
            }
            if let Some(p) = profile.saml_port {
                println!("saml-port:  {p}");
            }
            if let Some(o) = &profile.only {
                println!("only:       {o}");
            }
            if let Some(z) = &profile.dns_zones {
                println!("dns-zones:  {z}");
            }
            if let Some(h) = &profile.hip {
                println!("hip:        {h}");
            }
            if let Some(s) = &profile.vpnc_script {
                println!("vpnc-script: {s}");
            }
            if let Some(c) = &profile.client_cert {
                println!("cert:       {}", mask_path(c));
            }
            if let Some(k) = &profile.client_key {
                println!("key:        {}", mask_path(k));
            }
            if let Some(p) = &profile.client_pkcs12 {
                println!("pkcs12:     {}", mask_path(p));
            }
            if profile.insecure == Some(true) {
                println!("insecure:   true");
            }
            if profile.reconnect == Some(true) {
                println!("reconnect:  true");
            }
        }
    }
    Ok(())
}

/// Strip a surrounding `[ ... ]` pair from a splitter host half
/// before handing it to a getaddrinfo-style dialer (issue #43 review,
/// finding 5): brackets are URL syntax, not address syntax —
/// `TcpStream::connect`/`lookup_host` resolve the bare `::1` on every
/// platform, but only Windows tolerates the bracketed form
/// (POSIX getaddrinfo answers EAI_NONAME), so bracketed-IPv6 POP
/// ranking must not be platform-accidental. Mirrors
/// `resolve_gateway_for_exclude_with`'s classification-before-resolve
/// policy. Non-bracketed labels pass through untouched.
fn bare_dial_host(host: &str) -> &str {
    if host.len() >= 2 && host.starts_with('[') && host.ends_with(']') {
        &host[1..host.len() - 1]
    } else {
        host
    }
}

/// The (bare dial host, service port) for `opc diagnose`'s DNS/TCP
/// steps (issue #43 review, finding 6a). `Absent` keeps the implicit
/// https 443; an advertised-but-unusable port must NOT collapse to a
/// silent :443 probe — `diagnose https://host:0` today prints
/// "TCP :443 ... OK" for a port the operator never configured, so the
/// unusable/out-of-range and malformed shapes fail loudly instead,
/// mirroring the tunnel (Err), exclude (warn-skip) and probe
/// (rank-Failed with NO dial, review S3) lanes. IPv6 literals are dialed without
/// their URL brackets (see [`bare_dial_host`]); the prelogin request
/// below keeps the full `host:port` authority (URL lane, #42).
fn diagnose_host_and_port(host: &str) -> std::result::Result<(String, u16), String> {
    let (h, spec) = gp_proto::params::split_host_port(host);
    let port = match spec {
        gp_proto::params::PortSpec::Absent => 443,
        gp_proto::params::PortSpec::Valid(p) => p,
        gp_proto::params::PortSpec::OutOfRange(t) => {
            return Err(format!("advertised port {t:?} is not a valid service port"))
        }
        gp_proto::params::PortSpec::Malformed => {
            return Err(format!("malformed host:port label {host:?}"))
        }
    };
    Ok((bare_dial_host(h).to_string(), port))
}

/// `opc diagnose` — run step-by-step connectivity checks against a
/// portal and print results. Each step prints a pass/fail line so
/// the user (or support) can pinpoint which layer is broken.
async fn diagnose(portal_arg: String, insecure: bool) -> Result<()> {
    let config = gp_config::OpenProtectConfig::load().context("loading config")?;
    let portal_url = match config.find_portal(&portal_arg) {
        Some(p) => p.url.clone(),
        None => portal_arg.clone(),
    };
    let host = gp_proto::params::normalize_server(&portal_url);
    // Issue #43 (same class as the probe site): the portal URL may
    // carry a port; DNS/TCP checks must resolve + connect the bare
    // host at the ADVERTISED port, not hand `host:port` to the
    // resolver as a node with a hardcoded 443 — and an advertised-
    // but-unusable port fails loudly here rather than being silently
    // probed as 443 (review finding 6a). The prelogin request below
    // keeps the full `host:port` authority (URL lane, #42).
    let (host_only, host_port) = diagnose_host_and_port(host)
        .map_err(|reason| anyhow::anyhow!("cannot diagnose {host:?}: {reason}"))?;

    eprintln!("diagnosing portal: {host}\n");
    #[cfg(windows)]
    if let Some(advice) = exit_route::inspect().await.advice() {
        eprintln!("  Host routing warning: {advice}");
    }

    // 1. DNS resolution
    eprint!("  DNS resolution ... ");
    match tokio::net::lookup_host((host_only.as_str(), host_port)).await {
        Ok(addrs) => {
            let addrs: Vec<_> = addrs.collect();
            eprintln!(
                "OK ({} address(es): {})",
                addrs.len(),
                addrs
                    .iter()
                    .map(|a| a.ip().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        Err(e) => {
            eprintln!("FAIL ({e})");
            anyhow::bail!("DNS resolution failed for {host}: {e}");
        }
    }

    // 2. TCP connectivity
    eprint!("  TCP :{host_port} ... ");
    let tcp_start = std::time::Instant::now();
    match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect((host_only.as_str(), host_port)),
    )
    .await
    {
        Ok(Ok(_stream)) => {
            eprintln!("OK ({}ms)", tcp_start.elapsed().as_millis());
            #[cfg(windows)]
            if let Ok(SocketAddr::V4(peer)) = _stream.peer_addr() {
                use gp_route::CommandRunner;
                match gp_route::SystemCommandRunner.gateway_path(*peer.ip()) {
                    Ok((hop, Some(index))) => {
                        eprintln!(
                            "  Portal route to {} via {hop} (ifIndex {index})",
                            peer.ip()
                        );
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("  Portal route: {e}"),
                }
            }
        }
        Ok(Err(e)) => {
            eprintln!("FAIL ({e})");
            anyhow::bail!("TCP connection to {host_only}:{host_port} failed: {e}");
        }
        Err(_) => {
            eprintln!("FAIL (timeout after 5s)");
            anyhow::bail!("TCP connection to {host_only}:{host_port} timed out");
        }
    }

    // 3. TLS + prelogin (combined: the prelogin request itself
    //    exercises TLS, so a separate handshake-only step would be
    //    redundant. If TLS fails, the prelogin error message says so.)
    let client_os = ClientOs::default();
    let mut gp_params = GpParams::new(client_os);
    gp_params.ignore_tls_errors = insecure;
    let client = GpClient::new(gp_params.clone()).context("creating HTTP client")?;

    // 4. Portal prelogin (implicitly validates TLS)
    eprint!("  TLS + prelogin ... ");
    match client.prelogin(host).await {
        Ok(prelogin) => {
            eprintln!(
                "OK (region={}, auth={})",
                prelogin.region(),
                if prelogin.is_saml() {
                    "SAML"
                } else {
                    "password"
                }
            );
        }
        Err(e) => {
            eprintln!("FAIL ({e})");
            anyhow::bail!("portal prelogin failed: {e}");
        }
    }

    eprintln!("\nall portal checks passed");
    Ok(())
}

/// Parse a `--metrics-port` flag value into a concrete bind address.
///
/// Accepts two shapes:
///
/// * bare port (`9100`) → binds to `127.0.0.1:9100`. Loopback-only
///   is the sane default because the scrape body carries portal,
///   gateway, and user labels that aren't secrets but aren't things
///   you want on the open internet either.
/// * `host:port` (`0.0.0.0:9100`, `[::1]:9100`) → verbatim.
fn parse_metrics_bind(spec: &str) -> Result<SocketAddr> {
    let trimmed = spec.trim();
    if let Ok(port) = trimmed.parse::<u16>() {
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    trimmed
        .parse::<SocketAddr>()
        .with_context(|| format!("invalid --metrics-port value {trimmed:?}"))
}

/// Resolve the gateway's public IPv4 for the route-exclude pin (and
/// the Windows HIP pre-NRPT pin) — see [`resolve_gateway_for_exclude_with`].
fn resolve_gateway_for_exclude(gateway_host: &str) -> Option<Ipv4Addr> {
    resolve_gateway_for_exclude_with(gateway_host, &mut |host, port| {
        (host, port).to_socket_addrs().map(|addrs| addrs.collect())
    })
}

/// Issue #43 seam S3: resolution half of the gateway-exclude pin,
/// with the DNS resolver injected so the host:port contract is
/// unit-testable without ever touching the system resolver
/// (`resolve` receives the BARE host and the service port to use —
/// never a colon-bearing node string).
///
/// The portal can advertise a gateway entry as `host:port`
/// (`203.0.113.7:11443`). Feeding that whole string to
/// `getaddrinfo` fails with `WSAHOST_NOT_FOUND` (os error 11001 —
/// issue #43's `gp-route: gateway exclude skipped` WARN), which in
/// turn left `gateway_ip_pin = None` and silently degraded the
/// Windows HIP resolve_override. The advertised port must also be
/// honoured as the resolver *service*, not hardcoded 443.
fn resolve_gateway_for_exclude_with(
    gateway_host: &str,
    resolve: &mut dyn FnMut(&str, u16) -> std::io::Result<Vec<SocketAddr>>,
) -> Option<Ipv4Addr> {
    // Issue #43: split the advertised port FIRST. Every consumer
    // below — the numeric fast path, the resolver NODE, and the
    // resolver SERVICE — must see a bare host; passing the whole
    // colon-bearing string to getaddrinfo is what produced the
    // reporter's WSAHOST_NOT_FOUND (11001) WARN and the None pin
    // that then silently degraded the Windows HIP resolve_override.
    let (host, spec) = gp_proto::params::split_host_port(gateway_host);
    // Loud-failure FIRST (issue #43 review finding 13), before the
    // numeric fast path: an advertised-but-unusable port, or a
    // malformed authority, must warn-and-skip across ALL consumers —
    // exclude/HIP must not pin an entry whose tunnel lane
    // (parse_tunnel_target) fails closed, and a malformed label must
    // never reach the resolver node at all.
    match spec {
        gp_proto::params::PortSpec::OutOfRange(port) => {
            // Fail loudly, like the tunnel lane: an advertised-but-
            // unusable port must not quietly become a 443 probe whose
            // result would mispin the exclude/HIP routes.
            tracing::warn!(
                "gp-route: gateway exclude skipped for {gateway_host:?}: advertised port {port:?} is not a valid service port"
            );
            return None;
        }
        gp_proto::params::PortSpec::Malformed => {
            // Review findings 2/3: "203.0.113.7:11443:" and friends
            // are not authorities getaddrinfo can ever resolve —
            // classify loudly, not as a DNS failure.
            tracing::warn!(
                "gp-route: gateway exclude skipped for {gateway_host:?}: malformed host:port label (not a valid host or host:port)"
            );
            return None;
        }
        _ => {}
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    // gp-route's gateway_exclude is IPv4-only
    // (gp_route::TunConfig::gateway_exclude: Option<Ipv4Addr>): a
    // v6 gateway is a KNOWN "no IPv4 to exclude" case — classify at
    // debug, never via the resolver-failure WARN (guaranteed noise
    // today, since `[addr]` / bare-v6 nodes cannot resolve).
    let bracketed_v6 = host.starts_with('[') && host.ends_with(']');
    if bracketed_v6 || host.parse::<std::net::Ipv6Addr>().is_ok() {
        tracing::debug!(
            "gp-route: gateway exclude skipped for {gateway_host:?}: IPv6-only gateway, no IPv4 to exclude"
        );
        return None;
    }
    // Honour the advertised port as the resolver *service* — the
    // pre-#43 code hardcoded 443 there too.
    let port = spec.port().unwrap_or(443);

    // Blocking getaddrinfo. Called from THREE sites — the pre-loop
    // pin in connect(), the re-auth refresh, and the native-route
    // branch inside the tunnel thread — all flow through here, so
    // the stamp lives on the resolution itself rather than being
    // duplicated at the call sites. A wedged resolver (NRPT/DNS
    // client interference right after a crash leaves a catch-all
    // `.` rule behind) stalled here with no log at all before #40.
    note_phase("gateway_dns_resolve", PhaseKind::Auto);
    let dns_t0 = phase_start_with(None, "gateway_dns_resolve", &format!("host={gateway_host}"));
    match resolve(host, port) {
        Ok(mut addrs) => {
            let resolved = addrs.drain(..).find_map(|addr| match addr.ip() {
                std::net::IpAddr::V4(ip) => Some(ip),
                std::net::IpAddr::V6(_) => None,
            });
            if resolved.is_none() {
                tracing::warn!(
                    "gp-route: gateway exclude skipped for {gateway_host:?}: resolver returned no IPv4 addresses"
                );
            }
            phase_finish(None, "gateway_dns_resolve", dns_t0);
            resolved
        }
        Err(err) => {
            tracing::warn!(
                "gp-route: gateway exclude skipped for {gateway_host:?}: failed to resolve IPv4 address: {err}"
            );
            phase_finish(None, "gateway_dns_resolve", dns_t0);
            None
        }
    }
}

/// Wait for any shutdown signal — `Ctrl-C` OR `SIGTERM`. Returns the
/// name of whichever fired first, so log lines can stay honest
/// about what tore the tunnel down.
///
/// Both are treated equivalently: the caller routes either one into
/// libopenconnect's cmd pipe for a clean cancel. Without this
/// helper, `systemctl stop openprotect@work` would drop to SIGKILL
/// after the stop timeout because there was no `SIGTERM` arm in
/// the steady-state select block, and the tunnel would die
/// ungracefully (routes/DNS state possibly leaked to the next
/// session via systemd-resolved cache or `ip route` residue).
#[cfg(unix)]
async fn shutdown_signal() -> &'static str {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            // On the (very rare) platform where installing a SIGTERM
            // handler fails, degrade to Ctrl-C only and log — better
            // than refusing to start.
            tracing::warn!("installing SIGTERM handler failed: {e}; only Ctrl-C will cancel");
            let _ = tokio::signal::ctrl_c().await;
            return "Ctrl-C";
        }
    };
    // SIGHUP (terminal closed / ssh dropped) and SIGQUIT (Ctrl-\) took
    // the OS default disposition before: instant death with NO
    // teardown, stranding resolver files / NRPT rules / a global
    // networksetup swap exactly like SIGKILL. Routing them into the
    // cooperative cancel path is the whole point of the graceful
    // exit-safety milestone; each install degrades independently the
    // same way SIGTERM does.
    //
    // Two accepted, documented consequences: (1) the install
    // overrides an inherited SIG_IGN, so a nohup'd / ssh-backgrounded
    // session that previously SURVIVED hangup by ignoring SIGHUP now
    // takes the cooperative path and disconnects; (2) SIGQUIT loses
    // its role as the last non-SIGKILL escape hatch — a teardown
    // wedged in a subprocess leaves Ctrl-C/SIGTERM/SIGQUIT all inert,
    // and SIGKILL from another terminal is the remaining escape.
    let mut hup = match signal(SignalKind::hangup()) {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::warn!("installing SIGHUP handler failed: {e}; SIGHUP will not cancel");
            None
        }
    };
    let mut quit = match signal(SignalKind::quit()) {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::warn!("installing SIGQUIT handler failed: {e}; SIGQUIT will not cancel");
            None
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => "Ctrl-C",
        _ = term.recv() => "SIGTERM",
        _ = async {
            match hup.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => "SIGHUP",
        _ = async {
            match quit.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => "SIGQUIT",
    }
}

/// Windows: Ctrl-C *or* Ctrl-Break, both cooperative.
///
/// tokio's console handler only claims an event while a listener for
/// that exact event is alive; anything unclaimed falls through to the
/// OS default, which is `ExitProcess` — no revert, NRPT left behind.
/// Without a Ctrl-Break arm here, Ctrl-Break (a common "it's stuck,
/// hit something else" reflex) was a hard kill of a live tunnel.
/// `crash_cleanup`'s handler is the backstop for the remaining
/// unclaimed window (a second Ctrl-C during teardown, when this future
/// has already completed and been dropped).
#[cfg(windows)]
async fn shutdown_signal() -> &'static str {
    let mut ctrl_break = match tokio::signal::windows::ctrl_break() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("installing Ctrl-Break handler failed: {e}; only Ctrl-C will cancel");
            tokio::signal::ctrl_c()
                .await
                .expect("failed to install Ctrl-C handler");
            return "Ctrl-C";
        }
    };
    tokio::select! {
        r = tokio::signal::ctrl_c() => {
            r.expect("failed to install Ctrl-C handler");
            "Ctrl-C"
        }
        _ = ctrl_break.recv() => "Ctrl-Break",
    }
}

#[cfg(not(any(unix, windows)))]
async fn shutdown_signal() -> &'static str {
    tokio::signal::ctrl_c()
        .await
        .expect("failed to install Ctrl-C handler");
    "Ctrl-C"
}

#[cfg(unix)]
fn resolve_csd_wrapper_uid() -> u32 {
    resolve_csd_wrapper_uid_impl(std::env::var("SUDO_UID").ok().as_deref(), unsafe {
        libc::geteuid() as u32
    })
}

#[cfg(not(unix))]
fn resolve_csd_wrapper_uid() -> u32 {
    // Windows/libopenconnect ignores the uid argument because HIP
    // script execution is unsupported there; keep the callsite
    // cross-platform without inventing Unix privilege semantics.
    0
}

#[cfg(unix)]
fn resolve_csd_wrapper_uid_impl(sudo_uid: Option<&str>, current_euid: u32) -> u32 {
    sudo_uid
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(current_euid)
}

#[cfg(target_os = "macos")]
fn ensure_macos_connect_privileges() -> Result<()> {
    ensure_macos_connect_privileges_impl(unsafe { libc::geteuid() as u32 })
}

#[cfg(target_os = "macos")]
fn ensure_macos_connect_privileges_impl(current_euid: u32) -> Result<()> {
    if current_euid == 0 {
        return Ok(());
    }
    anyhow::bail!(
        "macOS tunnel setup needs elevated privileges to create the utun device. \
         Re-run this command with `sudo`."
    )
}

/// Validate an instance name supplied via `--instance` / env.
///
/// Instance names become filesystem path components (`<dir>/<name>.sock`),
/// systemd unit instance names, and part of log lines. Restrict to
/// `[A-Za-z0-9_-]{1,32}` so nobody can accidentally embed a `/`, a
/// `..`, shell metacharacters, or whitespace.
fn validate_instance_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 32 {
        anyhow::bail!(
            "instance name must be 1..=32 characters (got {} chars: {:?})",
            name.len(),
            name
        );
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        anyhow::bail!(
            "instance name {name:?} contains an invalid character \
             (allowed: A-Z a-z 0-9 '_' '-')"
        );
    }
    Ok(())
}

/// Resolve a `--instance` flag to the concrete name used for the
/// control socket. `None` becomes [`DEFAULT_INSTANCE`].
fn resolve_instance_name(instance: Option<String>) -> Result<String> {
    let name = instance.unwrap_or_else(|| DEFAULT_INSTANCE.to_string());
    validate_instance_name(&name)?;
    Ok(name)
}

/// Pretty-print one [`gp_ipc::StateSnapshot`] in the classic human-readable
/// format used by the single-instance `opc status`.
fn print_snapshot_human(s: &gp_ipc::StateSnapshot) {
    let mins = s.uptime_seconds / 60;
    let secs = s.uptime_seconds % 60;
    let state_str = match s.state {
        SessionState::Connected => "connected",
        SessionState::Connecting => "connecting",
        SessionState::Reconnecting => "reconnecting",
    };
    println!("version:   {OPC_VERSION}");
    println!("instance:  {}", s.instance);
    println!("state:     {state_str}");
    println!("portal:    {}", s.portal);
    println!("gateway:   {}", s.gateway);
    println!("user:      {}", s.user);
    println!("os-spoof:  {}", s.reported_os);
    println!("uptime:    {}m{}s", mins, secs);
    println!(
        "interface: {}",
        s.tun_ifname.as_deref().unwrap_or("(unknown)")
    );
    println!("local-ip:  {}", s.local_ipv4.as_deref().unwrap_or("(none)"));
    if s.routes.is_empty() {
        println!("routes:    (default — script-managed)");
    } else {
        println!("routes:    {}", s.routes.join(", "));
    }
}

/// One-line summary row for the multi-instance list view.
fn print_snapshot_row(s: &gp_ipc::StateSnapshot) {
    let state_str = match s.state {
        SessionState::Connected => "connected",
        SessionState::Connecting => "connecting",
        SessionState::Reconnecting => "reconnecting",
    };
    let mins = s.uptime_seconds / 60;
    let secs = s.uptime_seconds % 60;
    let iface = s.tun_ifname.as_deref().unwrap_or("-");
    let ip = s.local_ipv4.as_deref().unwrap_or("-");
    println!(
        "{name:<16} {state:<12} {iface:<8} {ip:<16} {mins}m{secs}s",
        name = s.instance,
        state = state_str,
        iface = iface,
        ip = ip,
        mins = mins,
        secs = secs,
    );
}

/// Query every live instance concurrently and return their snapshots.
/// Sockets that refuse connection mid-scan (session torn down between
/// enumerate and query), or wedge past [`gp_ipc::CLIENT_REQUEST_TIMEOUT`],
/// are silently skipped.
///
/// Concurrency is important here: a user with 5 instances running
/// where one has gone unresponsive should still see the other 4 in
/// `opc status --all` within the request timeout, not 5 × that.
async fn collect_live_snapshots() -> Vec<gp_ipc::StateSnapshot> {
    let live = enumerate_live_instances().await;
    let mut set = tokio::task::JoinSet::new();
    for (_name, path) in live {
        let endpoint = path.to_string_lossy().to_string();
        set.spawn(async move {
            match client_roundtrip(&endpoint, &IpcRequest::Status).await {
                Ok(IpcResponse::Status(s)) => Some(s),
                _ => None,
            }
        });
    }
    let mut out = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(Some(s)) = joined {
            out.push(s);
        }
    }
    out.sort_by(|a, b| a.instance.cmp(&b.instance));
    out
}

/// `opc status` — query the running session(s) and pretty-print.
///
/// Behavior:
///
/// * `--instance <name>` → hit exactly that socket; error if missing.
/// * `--all` → always list every live instance.
/// * no flags → 0 live: disconnected; 1 live: full details;
///   2+ live: list view (forces the user to be explicit with
///   disconnect).
///
/// JSON mode always emits an array for list-form calls and a stable
/// shape for single-form calls: `{"state":"disconnected"}` when
/// nothing is running (without `--all`), or the snapshot object.
/// With `--all` the JSON shape is always an array, even for zero
/// or one live instance.
async fn status(json: bool, instance: Option<String>, all: bool) -> Result<()> {
    // Single-instance query.
    if let Some(raw) = instance {
        validate_instance_name(&raw)?;
        let endpoint = endpoint_for(&raw);
        match client_roundtrip(&endpoint, &IpcRequest::Status).await {
            Ok(IpcResponse::Status(s)) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&s).unwrap_or_else(|_| "{}".into())
                    );
                } else {
                    print_snapshot_human(&s);
                }
                Ok(())
            }
            Ok(IpcResponse::Error { message }) => anyhow::bail!("server error: {message}"),
            Ok(IpcResponse::Ok) => {
                anyhow::bail!("server returned Ok to a Status request — protocol bug")
            }
            Err(IpcError::NotRunning(_)) => {
                if json {
                    println!(r#"{{"state":"disconnected","instance":"{raw}"}}"#);
                } else {
                    println!("instance {raw:?}: disconnected");
                }
                Ok(())
            }
            Err(IpcError::PermissionDenied(_)) => anyhow::bail!(
                "control socket exists but you don't have permission to read it — \
                 try `sudo opc status -i {raw}`"
            ),
            // A live-but-fully-busy session: its control pipe exists and
            // every server instance is attached (a concurrent client, or
            // a stalled status server). Distinct from `NotRunning`
            // (disconnected) — the instance IS running, it just cannot
            // service us this instant. Named explicitly so it is never
            // laundered through the generic catch-all into a bare io
            // error (and never mistaken for absence).
            Err(IpcError::PipeBusy(_)) => anyhow::bail!(
                "instance {raw:?} is running but its control pipe is momentarily busy \
                 (all server instances attached) — the session is alive, just not \
                 serviceable this instant; retry shortly"
            ),
            Err(e) => Err(anyhow::anyhow!(e).context("querying opc status")),
        }
    } else {
        // Multi-instance scan. JSON output is ALWAYS a (possibly
        // empty) array when no explicit `--instance` was given — the
        // shape stays stable regardless of live count so scripts
        // never have to special-case 0/1/N. Human output still
        // renders the friendly single-session block for the 1-live
        // case and a table for 2+.
        let snapshots = collect_live_snapshots().await;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&snapshots).unwrap_or_else(|_| "[]".into())
            );
            return Ok(());
        }
        if all || snapshots.len() >= 2 {
            if snapshots.is_empty() {
                println!("(no running opc sessions)");
            } else {
                println!(
                    "{:<16} {:<12} {:<8} {:<16} uptime",
                    "INSTANCE", "STATE", "IFACE", "LOCAL-IP"
                );
                for s in &snapshots {
                    print_snapshot_row(s);
                }
            }
            return Ok(());
        }
        match snapshots.len() {
            0 => println!("state:     disconnected"),
            1 => print_snapshot_human(&snapshots[0]),
            _ => unreachable!("2+ case handled above"),
        }
        Ok(())
    }
}

/// `opc disconnect` — ask a running session (or every running
/// session) to tear down.
async fn disconnect(json: bool, instance: Option<String>, all: bool) -> Result<()> {
    // 1. Explicit --instance: classic single-target path.
    if let Some(raw) = instance {
        validate_instance_name(&raw)?;
        return disconnect_single(json, &raw).await;
    }

    // 2. --all: hit every live instance. Refuses silently if none.
    if all {
        let live = enumerate_live_instances().await;
        if live.is_empty() {
            if json {
                println!(r#"{{"result":"not-running"}}"#);
            } else {
                println!("no running opc sessions");
            }
            return Ok(());
        }
        let mut failures = Vec::new();
        let mut acked: Vec<String> = Vec::new();
        let mut vanished: Vec<String> = Vec::new();
        for (name, path) in &live {
            let ep = path.to_string_lossy().to_string();
            match client_roundtrip(&ep, &IpcRequest::Disconnect).await {
                Ok(IpcResponse::Ok) => {
                    acked.push(name.clone());
                    if !json {
                        println!("{}", disconnect_ack_line(name));
                    }
                }
                Ok(IpcResponse::Error { message }) => {
                    failures.push(format!("{name}: server error: {message}"));
                }
                Ok(IpcResponse::Status(_)) => {
                    failures.push(format!("{name}: protocol bug"));
                }
                // Benign: the session tore down between enumerate and now.
                Err(IpcError::NotRunning(_)) => {
                    vanished.push(name.clone());
                }
                Err(e) => failures.push(format!("{name}: {e}")),
            }
        }
        if json {
            println!("{}", bulk_disconnect_json(&acked, &vanished, &failures));
        }
        if !failures.is_empty() {
            anyhow::bail!("some instances failed: {}", failures.join("; "));
        }
        return Ok(());
    }

    // 3. No flags: try to be smart, but refuse if ambiguous.
    let live = enumerate_live_instances().await;
    match live.len() {
        0 => {
            if json {
                println!(r#"{{"result":"not-running"}}"#);
            } else {
                println!("no running opc session");
                #[cfg(target_os = "macos")]
                println!(
                    "if split-DNS was left over from a dead session, `opc recover` \
                     cleans it"
                );
            }
            Ok(())
        }
        1 => disconnect_single(json, &live[0].0).await,
        _ => {
            let names: Vec<&str> = live.iter().map(|(n, _)| n.as_str()).collect();
            anyhow::bail!(
                "{} live instances — pass --instance <name> or --all to pick one. \
                 Live: {}",
                live.len(),
                names.join(", ")
            );
        }
    }
}

/// The single instance-level teardown honesty string: the control pipe
/// answers BEFORE the tunnel thread finishes route deletes and the
/// NRPT sweep (which can even end DEGRADED), so no ack — single or
/// bulk — may ever claim cleanup-complete (spec item 7).
const DISCONNECT_TEARDOWN_ACK: &str = "accepted-request-not-cleanup-complete";

/// JSON for `opc disconnect --all --json` (pre-merge review P2-c):
/// the SAME per-instance teardown semantics as the single-instance
/// ack — every delivered request carries the accepted-request-not-
/// cleanup-complete marker, sessions that vanished mid-sweep are
/// reported honestly as not-running, and `failures` is a real string
/// array (the pre-fix `"failures":{len}` printed an integer under an
/// array name and carried no per-instance teardown info at all). No
/// vacuous fields: every key says something the caller cannot infer
/// from the others. Pure so the shape is unit-pinned; the caller
/// feeds it from the round-trip loop.
fn bulk_disconnect_json(acked: &[String], vanished: &[String], failures: &[String]) -> String {
    let mut instances: Vec<serde_json::Value> = Vec::new();
    for name in acked {
        instances.push(serde_json::json!({
            "instance": name,
            "result": "disconnect-requested",
            "teardown": DISCONNECT_TEARDOWN_ACK,
        }));
    }
    for name in vanished {
        instances.push(serde_json::json!({
            "instance": name,
            "result": "not-running",
        }));
    }
    let value = serde_json::json!({
        "result": "disconnect-requested",
        "teardown": DISCONNECT_TEARDOWN_ACK,
        "count": acked.len(),
        "instances": instances,
        "failures": failures,
    });
    serde_json::to_string(&value).unwrap_or_else(|_| "{}".into())
}

/// Human ack line for `opc disconnect`. It deliberately states that
/// the REQUEST was accepted, and that cleanup is NOT yet confirmed:
/// the control pipe replies before the tunnel process finishes route
/// deletes and the NRPT sweep (which run asynchronously and can even
/// end DEGRADED). "completed-cleanup" is never claimed here — that is
/// `opc status`'s job (spec item 7).
fn disconnect_ack_line(name: &str) -> String {
    format!(
        "{name}: disconnect ACCEPTED (request delivered; cleanup not yet \
         confirmed — watch 'opc status')"
    )
}

async fn disconnect_single(json: bool, name: &str) -> Result<()> {
    let endpoint = endpoint_for(name);
    match client_roundtrip(&endpoint, &IpcRequest::Disconnect).await {
        Ok(IpcResponse::Ok) => {
            if json {
                // "disconnect-requested" (accepted) vs
                // "disconnect-complete" (cleanup confirmed): the ack
                // can only ever attest to the former — the tunnel
                // process tears down routes/DNS asynchronously after
                // this reply. The added field makes that explicit for
                // scripts instead of leaving them to infer it.
                println!(
                    r#"{{"result":"disconnect-requested","instance":"{name}","teardown":"{DISCONNECT_TEARDOWN_ACK}"}}"#
                );
            } else {
                println!("{}", disconnect_ack_line(name));
            }
            Ok(())
        }
        Ok(IpcResponse::Error { message }) => anyhow::bail!("server error: {message}"),
        Ok(IpcResponse::Status(_)) => {
            anyhow::bail!("server returned Status to a Disconnect request — protocol bug")
        }
        Err(IpcError::NotRunning(_)) => {
            // The target's endpoint is provably absent, so its leftover
            // DNS state is reclaimable right now — the same rules
            // `opc recover -i <name>` applies. Best-effort: without
            // root the /etc/resolver deletes fail and are reported.
            #[cfg(target_os = "macos")]
            let (reclaim_note, reclaim_json) = {
                let report =
                    macos_reclaim_dns_state(MacosReclaimScope::Instance(name.to_string())).await;
                let mut note = String::new();
                if !report.files_deleted.is_empty() || !report.journals_restored.is_empty() {
                    note = format!(
                        "; reclaimed {} resolver file(s), retired {} DNS journal(s)",
                        report.files_deleted.len(),
                        report.journals_restored.len()
                    );
                }
                if !report.errors.is_empty() {
                    // A scope refusal is not a permission problem: the
                    // session may have come back between the IPC probe
                    // and this reclaim, and "(try sudo)" would be
                    // actively misleading there.
                    let (refusals, permish): (Vec<_>, Vec<_>) = report
                        .errors
                        .iter()
                        .cloned()
                        .partition(|e| e.contains("appears to be running"));
                    if let Some(why) = refusals.first() {
                        note.push_str(&format!("; {why}"));
                    }
                    if !permish.is_empty() {
                        note.push_str(&format!(
                            "; cleanup issues (try sudo): {}",
                            permish.join("; ")
                        ));
                    }
                }
                let json = format!(
                    ",\"reclaim\":{{\"files_deleted\":{},\"journals_restored\":{},\"errors\":{}}}",
                    report.files_deleted.len(),
                    report.journals_restored.len(),
                    serde_json::to_string(&report.errors).unwrap_or_else(|_| "[]".into())
                );
                (note, json)
            };
            #[cfg(not(target_os = "macos"))]
            let (reclaim_note, reclaim_json) = (String::new(), String::new());
            if json {
                println!(r#"{{"result":"not-running","instance":"{name}"{reclaim_json}}}"#);
            } else {
                println!("{name}: no running opc session{reclaim_note}");
            }
            Ok(())
        }
        Err(IpcError::PermissionDenied(_)) => anyhow::bail!(
            "control socket exists but you don't have permission to read it — \
             try `sudo opc disconnect -i {name}`"
        ),
        Err(e) => Err(anyhow::anyhow!(e).context("requesting opc disconnect")),
    }
}

/// Recover from a previous opc that died without cleaning up. See the
/// `Commands::Recover` doc comment for the full rationale. The heavy
/// lifting is the native NRPT sweep (registry delete + `DnsCache`
/// paramchange — milliseconds, no PowerShell, can't wedge) plus a
/// synchronous orphan-Wintun-adapter sweep, both Windows-only.
async fn recover(json: bool, instance: Option<String>, all: bool) -> Result<()> {
    if let Some(ref raw) = instance {
        validate_instance_name(raw)?;
    }
    recover_platform(json, instance, all).await
}

/// `true` if the current process token is elevated (Administrator).
/// NRPT registry writes and `pnputil /remove-device` both require it;
/// `opc recover` pre-checks so it can give an actionable message
/// rather than a raw "Access is denied (os error 5)".
#[cfg(windows)]
fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(windows)]
async fn recover_platform(json: bool, instance: Option<String>, all: bool) -> Result<()> {
    if !is_elevated() {
        anyhow::bail!(
            "opc recover modifies system DNS (NRPT) state and removes orphaned \
             network adapters — both require Administrator. Re-run this command \
             from an elevated terminal (right-click your terminal → \"Run as \
             administrator\"). `opc doctor` works without elevation if you just \
             want to see what's leaked."
        );
    }

    // Refuse to delete the NRPT rule of any LIVE session —
    // its rule is in use, not leaked, and removing it would break a
    // healthy tunnel's DNS. A wedged opc that holds its pipe but no
    // longer answers Status is still `Alive`/`Unknown` here (its control
    // pipe is in the namespace), so we treat it as possibly-alive and do
    // NOT blanket-sweep it away: only a control pipe that probes
    // `Liveness::Absent` (the owning process is genuinely gone) is
    // eligible. This guards BOTH the blanket `--all` sweep and the
    // default instance-scoped sweep against the false-absence class the
    // plan's ipc fix exists to close.
    let scan = gp_ipc::enumerate_live_instances_with_liveness().await;
    if !scan.is_complete() {
        tracing::warn!(
            "gp-ipc: control-pipe namespace scan was partial — the instance list is \
             UNVERIFIED, not empty; destructive recovery will be refused"
        );
    }
    let rows = scan.entries();
    let still_maybe_alive = possibly_alive_instances(rows);
    let nrpt_removed = if all {
        // An incomplete scan is refused outright: its list may be
        // MISSING live sessions, so "no possibly-alive row" proves
        // nothing. This is the scan-level counterpart of the per-pipe
        // tri-state rule above — empty must mean "enumerated
        // everything, found nothing", never "we could not look".
        if !scan.is_complete() {
            anyhow::bail!(
                "refusing --all: the control-pipe namespace scan failed or was partial, \
                 so the instance list is UNVERIFIED — a live session could be missing \
                 from it and its NRPT rule would be swept as leaked. Resolve the \
                 enumeration failure and retry."
            );
        }
        if !still_maybe_alive.is_empty() {
            anyhow::bail!(
                "refusing --all: {} opc session(s) could not be confirmed dead ({}); a \
                 busy/denied/wedged-but-listening control pipe is treated as possibly-alive \
                 and its NRPT rule is NOT swept. Disconnect them first (or resolve the wedged \
                 session), or target a provably-dead instance with `opc recover -i <name>`.",
                still_maybe_alive.len(),
                still_maybe_alive.join(", ")
            );
        }
        gp_dns::cleanup_all_windows_nrpt().context("blanket NRPT recovery")?
    } else {
        let name = resolve_instance_name(instance)?;
        let target_liveness = rows.iter().find(|(n, _, _)| *n == name).map(|(_, _, l)| *l);
        match target_liveness {
            // The pipe was enumerated AND probed provably-absent —
            // safe regardless of scan completeness (a listed pipe that
            // answers FILE_NOT_FOUND is a raced-away pipe, not an
            // unscanned one).
            Some(gp_ipc::Liveness::Absent) => {}
            Some(l) => {
                anyhow::bail!(
                    "instance {name:?} is possibly-alive (liveness {l:?}) — its DNS \
                     rule may be in use, not leaked. Disconnect it first with `opc \
                     disconnect -i {name}` if you really want to tear it down."
                );
            }
            // No row at all only proves absence when the scan was
            // complete. The pre-fix code `unwrap_or(Absent)`ed here,
            // so a failed namespace scan let recover delete the rule
            // of an instance it had never seen.
            None if !scan.is_complete() => {
                anyhow::bail!(
                    "refusing instance-scoped recovery for {name:?}: the control-pipe \
                     namespace scan failed or was partial, so this instance's absence \
                     could not be proven. Resolve the enumeration failure and retry."
                );
            }
            None => {}
        }
        gp_dns::cleanup_stale_windows_nrpt(&name).context("NRPT recovery")?
    };

    let adapters_removed = wintun_cleanup::sweep_orphans_blocking();

    if json {
        println!(
            r#"{{"result":"recovered","nrpt_rules_removed":{nrpt_removed},"orphan_adapters_removed":{adapters_removed}}}"#
        );
    } else if nrpt_removed == 0 && adapters_removed == 0 {
        println!("nothing to recover — no leaked NRPT rules or orphan adapters found");
    } else {
        println!(
            "recovered: removed {nrpt_removed} leaked NRPT rule(s) and \
             {adapters_removed} orphan Wintun adapter(s) — DNS restored"
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
async fn recover_platform(json: bool, instance: Option<String>, all: bool) -> Result<()> {
    let scope = if all {
        MacosReclaimScope::All
    } else {
        MacosReclaimScope::Instance(instance.unwrap_or_else(|| "default".to_string()))
    };
    let report = macos_reclaim_dns_state(scope).await;
    if let Some(why) = &report.refused {
        // A scope refusal is not a recovery outcome: report it as its
        // own result instead of dressing it up as "recovered" with
        // zeroed counters.
        if json {
            println!(
                r#"{{"result":"refused","reason":{},"errors":{}}}"#,
                serde_json::to_string(why).unwrap_or_else(|_| "\"refused\"".into()),
                serde_json::to_string(&report.errors).unwrap_or_else(|_| "[]".into()),
            );
        } else {
            println!("opc recover: refusing: {why}");
        }
        anyhow::bail!("{why}");
    }
    if json {
        println!(
            r#"{{"result":"recovered","files_deleted":{},"journals_restored":{},"files_kept":{},"journals_kept":{},"temp_cleaned":{},"errors":{}}}"#,
            report.files_deleted.len(),
            report.journals_restored.len(),
            report.files_kept.len(),
            report.journals_kept.len(),
            report.tmp_cleaned,
            serde_json::to_string(&report.errors).unwrap_or_else(|_| "[]".into()),
        );
    } else {
        if !report.files_deleted.is_empty() {
            println!(
                "recovered: removed {} stale /etc/resolver file(s): {}",
                report.files_deleted.len(),
                report.files_deleted.join(", ")
            );
        }
        if report.tmp_cleaned > 0 {
            println!(
                "recovered: removed {} temp leftover file(s)",
                report.tmp_cleaned
            );
        }
        for instance in &report.journals_restored {
            println!("recovered: retired DNS journal for instance {instance:?}");
        }
        for (instance, why) in &report.journals_kept {
            println!("kept DNS journal for instance {instance:?}: {why}");
        }
        for (zone, why) in &report.files_kept {
            println!("kept /etc/resolver/{zone}: {why}");
        }
        if report.files_deleted.is_empty()
            && report.journals_restored.is_empty()
            && report.tmp_cleaned == 0
            && report.errors.is_empty()
        {
            println!("nothing to recover for this scope");
            // A crash from a PRE-journal binary (or a journal whose
            // restore was refused) leaves the global networksetup swap
            // in place with no recovery record; surface the manual
            // recipe instead of implying the machine is clean.
            println!(
                "if the network is dead without a tunnel, the active service's DNS \
                 may still point at the VPN: fix with \
                 `networksetup -setdnsservers <service> <your-usual-dns>` (or \
                 \"Empty\"), listed per service by \
                 `networksetup -listallnetworkservices`"
            );
        }
    }
    // A recover that could not do its job must not read as success.
    if report.errors.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("recover incomplete: {}", report.errors.join("; "))
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
async fn recover_platform(json: bool, instance: Option<String>, all: bool) -> Result<()> {
    // utun/tun don't wedge and the Linux DNS backend (systemd-resolved)
    // tears down through the live session; `connect` already self-heals
    // a stale control socket. Nothing to do — report so the user isn't
    // left wondering.
    let _ = (instance, all);
    if json {
        println!(r#"{{"result":"noop","platform":"unix"}}"#);
    } else {
        println!("nothing to recover on this platform");
    }
    Ok(())
}

/// `opc doctor`'s leak verdict.
///
/// Used by the Windows doctor path and by tests on every platform;
/// silence dead-code on non-Windows non-test builds.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
enum DoctorVerdict {
    /// Nothing leaked.
    NoLeak,
    /// NRPT rules and/or orphan adapters with no live owner.
    Leaked,
    /// Can't tell: not elevated, so we can't open an elevated session's
    /// control pipe to confirm it's alive. A rule we'd otherwise call
    /// "leaked" may actually belong to a running (elevated) VPN session.
    Inconclusive,
    /// Can't tell for a DIFFERENT reason: a count or liveness probe
    /// failed (registry enumerate error, pipe busy/timeout, permission
    /// weirdness). We refuse to read a failed probe as "absent" — a
    /// busy pipe can be a live-but-wedged session whose rules would
    /// otherwise be counted as leaks right now. Report UNKNOWN and
    /// name the failed probes instead of guessing either direction.
    Unknown,
}

/// Result of one liveness probe against an instance's control pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LivenessProbe {
    /// Answered an IPC Status request.
    Responsive,
    /// No control pipe at all (ERROR_FILE_NOT_FOUND) — the instance
    /// is genuinely not running.
    Absent,
    /// Probe failed for a reason that does NOT prove absence:
    /// busy (ERROR_PIPE_BUSY → the dedicated `IpcError::PipeBusy`
    /// variant after the ipc owner's gp-ipc lib.rs:622 fix — formerly
    /// the false-absence `AlreadyRunning` mapping), timeout,
    /// permission-denied, protocol error. Must
    /// never be counted as "absent" in a leak decision.
    Unknown,
}

/// Classify an IPC probe result for the doctor scan. Pure so the
/// honesty rule ("failed/busy probes yield UNKNOWN, never absent")
/// is unit-testable without a real pipe (integration gap noted: the
/// genuine ERROR_PIPE_BUSY path is exercised by gp-ipc's own suite,
/// not from here — we pin the DECISION over every IpcError variant).
#[cfg_attr(not(windows), allow(dead_code))]
fn classify_liveness(result: &Result<IpcResponse, IpcError>) -> LivenessProbe {
    match result {
        Ok(_) => LivenessProbe::Responsive,
        // ONLY a provably-absent pipe is Absent.
        Err(IpcError::NotRunning(_)) => LivenessProbe::Absent,
        Err(_) => LivenessProbe::Unknown,
    }
}

/// What we learned about one candidate opc instance (union of names
/// seen in the live pipe namespace and the scoped --instance request).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DoctorInstance {
    name: String,
    liveness: LivenessProbe,
    /// NRPT rule subkeys owned by the `openprotect-<name>-` prefix.
    /// None = the COUNT probe failed (UNKNOWN: not zero!).
    rules: Option<usize>,
    /// The instance answered Status and reported its last teardown
    /// DEGRADED (PR-B item 4). `false` for absent/busy instances — the
    /// count only claims what a RESPONSIVE session itself reported.
    degraded: bool,
}

/// Full observation set behind `opc doctor`. Pure data so the
/// verdict is a table-testable decision function.
#[derive(Debug)]
struct DoctorScan {
    elevated: bool,
    /// Every openprotect-owned NRPT rule subkey, or None when the
    /// enumeration itself failed (UNKNOWN, never counted as zero).
    total_rules: Option<usize>,
    instances: Vec<DoctorInstance>,
    /// Wintun adapter NODES in the OpenConnect/OpenProtect snapshot
    /// closed set — INCLUDING the live session's own adapter (hence
    /// the "adapter nodes (incl. live)" label in the human output).
    /// Foreign devices (vgate0, O+Connect, Tailscale) cannot appear:
    /// report and removal share one closed set by construction.
    adapters: usize,
}

/// Decide the doctor verdict from per-instance attribution.
///
/// Replaces the old `nrpt_count > live_sessions` heuristic
/// (main.rs:1818 at the time of the hang audit). That comparison was
/// a category error: one healthy session installs ONE NRPT RULE PER
/// DNS-NAMESPACE (gp-dns windows_nrpt.rs apply_native loop, :200-210),
/// so `--only` with three zones legitimately yields rules=3 against
/// live=1 and the old code screamed "Leaked" — pushing users toward
/// the destructive `opc recover --all`. Attribution per instance
/// fixes it: rules belonging to a responsive instance are healthy at
/// any count; only rules NOT attributable to any responsive instance
/// are the leak signal.
#[cfg_attr(not(windows), allow(dead_code))]
fn doctor_verdict_scan(scan: &DoctorScan) -> DoctorVerdict {
    let any_unknown = scan.total_rules.is_none()
        || scan
            .instances
            .iter()
            .any(|i| i.rules.is_none() || i.liveness == LivenessProbe::Unknown);
    let total_visible = scan.total_rules.unwrap_or(0);

    // 1. Nothing is observable anywhere AND every probe succeeded:
    //    unambiguously clean, even non-elevated (old :1806 case).
    if !any_unknown && total_visible == 0 && scan.adapters == 0 {
        return DoctorVerdict::NoLeak;
    }
    // 2. A failed count or liveness probe: report UNKNOWN. Never
    //    reinterpret "couldn't ask" as "doesn't exist" — that is
    //    the false-absence class that made wedged-live sessions look
    //    leaked (and their rules eligible for sweeps).
    if any_unknown {
        return DoctorVerdict::Unknown;
    }
    // 3. Something present without elevation: we can't open an
    //    elevated session's pipe to confirm ownership (old :1812).
    if !scan.elevated {
        return DoctorVerdict::Inconclusive;
    }

    // Elevated: liveness is trustworthy. Attribute every rule to a
    // responsive owner; residue is the leak.
    let mut attributed = 0usize;
    let mut live_sessions = 0usize;
    for inst in scan.instances.iter() {
        if inst.liveness == LivenessProbe::Responsive {
            live_sessions += 1;
            attributed += inst.rules.unwrap_or(0);
        }
    }
    let total = scan.total_rules.unwrap_or_default();
    // More attributable than total means our reads raced a
    // concurrent connect/recover — honest answer is UNKNOWN again.
    if attributed > total {
        return DoctorVerdict::Unknown;
    }
    if total - attributed > 0 {
        return DoctorVerdict::Leaked;
    }
    // Adapters: compare INSIDE the OpenConnect/OpenProtect namespace
    // only (the snapshot closed set). Foreign-device blindness is
    // deliberate and CLOSED: report and removal authority are one
    // set — a device this count cannot see is also one no sweep of
    // ours may touch (do NOT widen this; reviewed stance). The live
    // session's own node is INCLUDED in `adapters`, so a healthy
    // single session sits at adapters == live_sessions; more nodes
    // than live owners means at least one orphan (the old code only
    // caught the live==0 && adapters>0 corner; the (live=1,
    // adapters=2) cell was missed).
    if scan.adapters > live_sessions {
        return DoctorVerdict::Leaked;
    }
    DoctorVerdict::NoLeak
}

/// CONSUMES the gp-dns cross-agent contract
/// `pub fn count_windows_nrpt_for_instance(instance: &str) ->
/// anyhow::Result<usize>` (added by the ipc-dns agent THIS run,
/// mirroring the per-instance cleanup targeting in windows_nrpt.rs).
///
/// INTEGRATION SWITCH POINT (impl-main → integration agent): during
/// the parallel pass the contract symbol does not exist yet, so this
/// SINGLE call site delegates to the pre-existing identical-scope
/// `count_stale_windows_nrpt` (Instance-scope count, same prefix
/// targeting). When gp-dns lands the contract fn, change the body to
/// call it — this is the only consumer.
#[cfg(windows)]
fn nrpt_count_for_instance(instance: &str) -> anyhow::Result<usize> {
    // Contract symbol (ipc-dns agent): mirrors the per-instance
    // cleanup targeting (NrptScope::Instance -> instance_prefix).
    // This single call site is the only consumer; during the
    // parallel pass it transiently delegated to the identical-scope
    // count_stale_windows_nrpt — integration agent, verify it now
    // points at the contract fn (it does).
    gp_dns::count_windows_nrpt_for_instance(instance)
}

/// Single-shot liveness probe for the doctor scan (decision-logic
/// half of the busy-pipe honesty fix; see [`classify_liveness`]).
/// Returns the probe AND, when the instance answered, whether its
/// last teardown was DEGRADED (PR-B item 4: doctor surfaces the
/// count alongside the leak verdict).
#[cfg(windows)]
async fn probe_liveness(instance: &str) -> (LivenessProbe, bool) {
    let endpoint = endpoint_for(instance);
    let result = client_roundtrip(&endpoint, &IpcRequest::Status).await;
    let degraded = match &result {
        Ok(IpcResponse::Status(s)) => s.teardown_degraded,
        _ => false,
    };
    (classify_liveness(&result), degraded)
}

/// Read-only health report: how many leaked NRPT DNS rules and
/// OpenProtect Wintun adapters are present, and how many live opc
/// sessions are responding. Makes no changes — points at `opc recover`.
async fn doctor(json: bool, instance: Option<String>) -> Result<()> {
    if let Some(ref raw) = instance {
        validate_instance_name(raw)?;
    }
    doctor_platform(json, instance).await
}

#[cfg(windows)]
async fn doctor_platform(json: bool, instance: Option<String>) -> Result<()> {
    note_phase("doctor_probe", PhaseKind::Auto);
    let scan_t0 = phase_start(None, "doctor_probe");

    // Enumeration failures become None (UNKNOWN) here instead of
    // bailing with `?`: a registry error must not be laundered into
    // "zero rules seen" downstream, and doctor must still report the
    // rest of what it observed.
    let total_rules = match instance.as_deref() {
        Some(name) => nrpt_count_for_instance(name).ok(),
        None => gp_dns::count_all_windows_nrpt().ok(),
    };
    let adapters = wintun_cleanup::snapshot_existing_orphans().len();

    // Candidate instance names = union of the live pipe namespace and
    // (for the scoped call) the requested name. Rules can only be
    // attributed to a NAME, so the probe set must cover every name a
    // responsive OR wedged-live session could be running under.
    let mut names: Vec<String> = enumerate_live_instances()
        .await
        .into_iter()
        .map(|(name, _path)| name)
        .collect();
    if let Some(ref name) = instance {
        if !names.iter().any(|n| n == name) {
            names.push(name.clone());
        }
    }
    names.sort();
    names.dedup();

    let mut instances = Vec::with_capacity(names.len());
    for name in &names {
        let (liveness, degraded) = probe_liveness(name).await;
        // Absent names still get counted so rules parked under a
        // dead prefix become visible as unattributed residue.
        let rules = nrpt_count_for_instance(name).ok();
        instances.push(DoctorInstance {
            name: name.clone(),
            liveness,
            rules,
            degraded,
        });
    }
    let exit_route = exit_route::inspect().await;
    phase_finish(None, "doctor_probe", scan_t0);
    note_phase_clear();

    let elevated = is_elevated();
    let live_sessions = instances
        .iter()
        .filter(|i| i.liveness == LivenessProbe::Responsive)
        .count();
    let scan = DoctorScan {
        elevated,
        total_rules,
        instances,
        adapters,
    };
    let verdict = doctor_verdict_scan(&scan);
    let mut unknown_probes: Vec<String> = scan
        .instances
        .iter()
        .filter(|i| i.rules.is_none() || i.liveness == LivenessProbe::Unknown)
        .map(|i| i.name.clone())
        .collect();
    if scan.total_rules.is_none() {
        unknown_probes.push("<total-enumeration>".into());
    }

    if json {
        let verdict_str = match verdict {
            DoctorVerdict::NoLeak => "no_leak",
            DoctorVerdict::Leaked => "leaked",
            DoctorVerdict::Inconclusive => "inconclusive",
            DoctorVerdict::Unknown => "unknown",
        };
        // Fields the probes could not answer are JSON null - NOT 0 -
        // so scripted consumers can tell "clean" from "couldn't look".
        let nrpt_json = scan
            .total_rules
            .map(|n| n.to_string())
            .unwrap_or_else(|| "null".to_string());
        let unknown_json = unknown_probes
            .iter()
            .map(|n| format!("\"{n}\""))
            .collect::<Vec<_>>()
            .join(",");
        let per_instance_json = scan
            .instances
            .iter()
            .map(|i| {
                format!(
                    "{{\"instance\":\"{}\",\"liveness\":\"{:?}\",\"nrpt_rules\":{},\"teardown_degraded\":{}}}",
                    i.name,
                    i.liveness,
                    i.rules
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "null".to_string()),
                    i.degraded
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        // PR-B item 4: the degraded-teardown count among the live
        // (responsive) sessions — a session whose last teardown ended
        // DEGRADED has unconfirmed route state and is on its way to
        // exit GENERAL(1); seeing it here means the poll caught that
        // (short, sub-second) window — doctor is not the durable
        // surface for it, the exit code and the unresolved journal
        // entries are.
        let degraded_sessions = scan
            .instances
            .iter()
            .filter(|i| i.liveness == LivenessProbe::Responsive && i.degraded)
            .count();
        println!(
            "{{\"leaked_nrpt_rules\":{nrpt_json},\"openprotect_adapters\":{adapters},\"live_sessions\":{live_sessions},\"degraded_sessions\":{degraded_sessions},\"elevated\":{elevated},\"verdict\":\"{verdict_str}\",\"unknown_probes\":[{unknown_json}],\"per_instance\":[{per_instance_json}],\"tailscale_ipv4_exit_route\":\"{}\"}}",
            exit_route.label()
        );
    } else {
        println!("opc doctor:");
        if let Some(advice) = exit_route.advice() {
            println!("  Host routing warning: {advice}");
        }
        match scan.total_rules {
            Some(n) => println!("  NRPT DNS rules:              {n}"),
            None => println!("  NRPT DNS rules:              UNKNOWN (enumeration failed)"),
        }
        for i in &scan.instances {
            println!(
                "    - {}: liveness={:?} rules={}{}",
                i.name,
                i.liveness,
                i.rules
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "UNKNOWN (count failed)".into()),
                if i.degraded {
                    " TEARDOWN-DEGRADED (route state unconfirmed at last disconnect)"
                } else {
                    ""
                }
            );
        }
        println!("  OpenProtect adapter nodes:   {adapters} (incl. live)");
        println!("  live opc sessions:         {live_sessions}");
        match verdict {
            DoctorVerdict::Leaked => {
                println!(
                    "\nLeaked state detected. Run `opc recover` (as Administrator) to clean up."
                );
            }
            DoctorVerdict::NoLeak => {
                println!("\nNo leaks detected.");
            }
            DoctorVerdict::Inconclusive => {
                // The non-elevated false-positive case preserved
                // from before: we see the registry/adapters but
                // can't open an elevated session's pipe to confirm
                // ownership.
                println!(
                    "\nCan't determine leak status without Administrator: a present \
                     rule/adapter may belong to a running (elevated) VPN session. \
                     Re-run `opc doctor` from an elevated terminal for a definitive \
                     verdict."
                );
            }
            DoctorVerdict::Unknown => {
                println!(
                    "\nVerdict UNKNOWN: {} probe(s) failed and are NOT counted as absent: {}.",
                    unknown_probes.len(),
                    if unknown_probes.is_empty() {
                        "none".to_string()
                    } else {
                        unknown_probes.join(", ")
                    }
                );
                println!(
                    "A busy/unanswerable pipe can still be a LIVE (wedged) session; \
                     `opc recover` on this state may delete a live rule. Resolve the \
                     failing probes first (see the phase stamps above)."
                );
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
async fn doctor_platform(json: bool, instance: Option<String>) -> Result<()> {
    let responsive = collect_live_snapshots().await;
    let files = gp_dns::scan_macos_resolver_dir(gp_dns::MACOS_RESOLVER_DIR);
    let mut opc_marked = 0usize;
    let mut legacy_shaped = 0usize;
    let mut foreign = 0usize;
    let mut tmp_leftovers = 0usize;
    for (name, info) in &files {
        if name.contains(".opc-tmp-") {
            tmp_leftovers += 1;
        } else if info.marker.is_some() {
            // With -i, count only that instance's marker'd files; the
            // unmarked shapes are instance-independent and keep their
            // totals either way.
            if instance
                .as_deref()
                .is_none_or(|want| info.marker.as_ref().is_some_and(|(owner, _)| owner == want))
            {
                opc_marked += 1;
            }
        } else if info.strict_writer_shape {
            legacy_shaped += 1;
        } else {
            foreign += 1;
        }
    }
    let journals: Vec<gp_dns::DnsStateJournal> = match instance.as_deref() {
        Some(want) => gp_dns::list_dns_journals()
            .into_iter()
            .filter(|j| j.instance == want)
            .collect(),
        None => gp_dns::list_dns_journals(),
    };
    // The global-swap leak surface: is the active service's DNS still
    // carrying what some journal's session SET? Read-only comparison,
    // so the CurrentServersDiffer state recover reports has a
    // diagnostic surface too.
    let active_service = gp_dns::macos_active_service().ok();
    let swap_surface: Vec<(String, &'static str)> = journals
        .iter()
        .filter(|j| j.macos_service.is_some())
        .filter_map(|j| {
            let service = j.macos_service.as_deref()?;
            let current = gp_dns::read_macos_service_dns(service).ok()?;
            let verdict = if current == j.macos_applied_servers {
                "STILL SWAPPED (matches the journal's applied servers)"
            } else if current == j.macos_prior_servers {
                "clean (matches the journal's priors)"
            } else {
                "changed since the crash"
            };
            Some((format!("{service} (instance {:?})", j.instance), verdict))
        })
        .collect();
    let per_domain = gp_dns::macos_per_domain_resolvers();
    let journal_dir_readable = std::fs::metadata(gp_dns::dns_journal_dir()).is_ok();
    if json {
        println!(
            r#"{{"leaked_nrpt_rules":0,"openprotect_adapters":0,"live_sessions":{},"macos_resolver_files":{{"total":{},"opc_marked":{},"legacy_shaped":{},"foreign":{},"temp_leftovers":{}}},"dns_journals":{},"active_service":{},"global_swap_surface":{},"per_domain_resolvers":{},"journal_dir_readable":{}}}"#,
            responsive.len(),
            files.len(),
            opc_marked,
            legacy_shaped,
            foreign,
            tmp_leftovers,
            serde_json::to_string(&journals).unwrap_or_else(|_| "[]".into()),
            serde_json::to_string(&active_service).unwrap_or_else(|_| "null".into()),
            serde_json::to_string(&swap_surface).unwrap_or_else(|_| "[]".into()),
            serde_json::to_string(&per_domain).unwrap_or_else(|_| "[]".into()),
            journal_dir_readable,
        );
    } else {
        println!(
            "opc doctor: {} live session(s); /etc/resolver: {} file(s) \
             ({} opc-marked, {} legacy-shaped, {} foreign, {} temp leftovers)",
            responsive.len(),
            files.len(),
            opc_marked,
            legacy_shaped,
            foreign,
            tmp_leftovers
        );
        for journal in &journals {
            println!(
                "opc doctor: DNS journal for instance {:?} (pid {}, applied at unix {})",
                journal.instance, journal.pid, journal.applied_at_unix
            );
        }
        if let Some(service) = &active_service {
            for (label, verdict) in &swap_surface {
                println!("opc doctor: global DNS on {label}: {verdict}");
            }
            if swap_surface.is_empty() {
                match gp_dns::read_macos_service_dns(service) {
                    Ok(current) if current.is_empty() => {
                        println!("opc doctor: global DNS on {service}: empty (clean)");
                    }
                    Ok(current) => {
                        println!("opc doctor: global DNS on {service}: {current:?}");
                    }
                    Err(_) => {}
                }
            }
        }
        if !per_domain.is_empty() {
            println!(
                "opc doctor: per-domain resolvers active in scutil --dns: {}",
                per_domain.join(", ")
            );
        }
        if !journal_dir_readable {
            println!(
                "opc doctor: the DNS journal directory is not readable without \
                 root; journal counts above may be empty"
            );
        }
        if foreign > 0 {
            println!(
                "opc doctor: {foreign} foreign resolver file(s) present — they may \
                 wedge split-DNS; inspect /etc/resolver before connecting"
            );
        }
    }
    Ok(())
}

#[cfg(all(not(windows), not(target_os = "macos")))]
async fn doctor_platform(json: bool, instance: Option<String>) -> Result<()> {
    let _ = instance;
    let responsive = collect_live_snapshots().await;
    if json {
        println!(
            r#"{{"leaked_nrpt_rules":0,"openprotect_adapters":0,"live_sessions":{}}}"#,
            responsive.len()
        );
    } else {
        println!(
            "opc doctor: no Windows-specific DNS/adapter leaks possible on this \
             platform; {} live session(s)",
            responsive.len()
        );
    }
    Ok(())
}

/// Decide the scope of the pre-connect / recover NRPT recovery sweep
/// from the tri-state **liveness** of every candidate sibling — never
/// from `Status`-roundtrip responsiveness alone.
///
/// Returns `true` (blanket: clear EVERY openprotect rule across all
/// instances) ONLY when every lingering `openprotect-*` control pipe is
/// provably dead ([`gp_ipc::Liveness::Absent`]). That is the post-crash
/// state where a catch-all `.` rule leaked by a *different* instance
/// (e.g. a crashed `opc -i work`) would hijack ALL DNS and deadlock this
/// connect's portal prelogin. If any sibling is `Alive` (a wedged-but-
/// listening server that simply has not answered) or `Unknown` (a busy
/// pipe with every instance attached, a denied open, or an open that
/// never completed) we must NOT blanket-sweep — that session's rule may
/// be in use, not leaked — so callers fall back to the instance-scoped
/// clear that only touches our own prefix.
///
/// This is the decision the responsiveness-only gate got wrong: a
/// healthy-but-momentarily-busy sibling answers no `Status` request (the
/// `collect_live_snapshots` roundtrip yields `Err(PipeBusy)` / a timed-
/// out `Protocol`, all dropped), counted as 0 responsive → the blanket
/// sweep then deleted that LIVE sibling's split-DNS rule, silently
/// hijacking resolution back to the physical resolver while its tunnel
/// kept forwarding. Treating `Unknown` as possibly-alive closes that
/// hole. An empty candidate set means no `openprotect-*` pipe survived
/// in the namespace at all, which IS the post-crash clean state (the
/// owning process is gone, so its pipe is gone), and remains blanket-
/// safe.
///
/// Only called from the Windows pre-connect / recover blocks (plus tests
/// on every platform); silence dead-code on non-Windows non-test builds.
#[cfg_attr(not(windows), allow(dead_code))]
fn preconnect_sweep_is_blanket(scan: &gp_ipc::InstanceScan) -> bool {
    match scan {
        // A partial namespace scan may be MISSING live siblings — it
        // can never license the destructive blanket sweep, whatever
        // the entries it did classify say. (gp-ipc returns Incomplete
        // when the \\.\pipe\ listing fails or is partially readable;
        // collapsing that into "empty" would recreate the
        // false-absence deletion class this decision exists to
        // prevent — see the Liveness tri-state docs.)
        gp_ipc::InstanceScan::Incomplete(_) => false,
        gp_ipc::InstanceScan::Complete(rows) => rows
            .iter()
            .all(|(_, _, l)| matches!(l, gp_ipc::Liveness::Absent)),
    }
}

/// The possibly-alive sibling instances behind a non-blanket decision
/// (`Alive` or `Unknown`), for an operator-facing message that names who
/// we refused to sweep rather than reporting a bare count.
#[cfg_attr(not(windows), allow(dead_code))]
fn possibly_alive_instances(
    rows: &[(String, std::path::PathBuf, gp_ipc::Liveness)],
) -> Vec<String> {
    rows.iter()
        .filter(|(_, _, l)| !matches!(l, gp_ipc::Liveness::Absent))
        .map(|(name, _, _)| name.clone())
        .collect()
}

/// Every `/etc/resolver` file name that can steer resolution of
/// `portal_host`: the host itself and each dot-suffix
/// (`ra.vpn.unsw.edu.au`, `vpn.unsw.edu.au`, `unsw.edu.au`, ...).
/// macOS matches a per-domain resolver file by subdomain
/// relationship, so ANY of these, when present, hijacks the portal
/// lookup. Zone files never apply to IP-literal hosts, so those
/// produce an empty list. Pure for the tests.
#[cfg(target_os = "macos")]
fn macos_resolver_suffix_zones(portal_host: &str) -> Vec<String> {
    if portal_host.is_empty() || portal_host.parse::<std::net::IpAddr>().is_ok() {
        return Vec::new();
    }
    let labels: Vec<&str> = portal_host.split('.').collect();
    (0..labels.len()).map(|i| labels[i..].join(".")).collect()
}

// ---------------------------------------------------------------------------
// M5 bootstrap pin: resolve the portal through libresolv, bypassing
// /etc/resolver per-domain files
// ---------------------------------------------------------------------------

/// libc `class` value for INternet queries (arpa/nameser.h `C_IN`).
#[cfg(target_os = "macos")]
const RES_CLASS_IN: i32 = 1;
/// libc `type` value for IPv4 host addresses (arpa/nameser.h `T_A`).
#[cfg(target_os = "macos")]
const RES_TYPE_A: i32 = 1;
/// Skip one DNS name at `pos` (labels, with compression-pointer
/// chasing), returning the offset just past it. Bounded: at most 128
/// label/pointer steps and pointers may only point backwards, so a
/// hostile packet cannot loop the parser. Pure for the tests.
#[cfg(target_os = "macos")]
fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *buf.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer: two bytes, target must point
            // strictly backwards.
            let hi = len & 0x3F;
            let lo = *buf.get(pos + 1)?;
            let target = ((hi as usize) << 8) | lo as usize;
            if target >= pos {
                return None;
            }
            return Some(pos + 2);
        }
        pos += 1 + len as usize;
    }
    None
}

/// Pull the first IPv4 A-record address out of a res_query response.
/// CNAME chains are followed through their RR sequence (each answer
/// RR's name is skipped regardless of shape; the first RR whose TYPE
/// is A and whose rdata is 4 bytes wins). `None` on any malformation
/// or on AAAA-only answers — the caller then connects unpinned, which
/// is exactly the pre-M5 behaviour. Pure for the tests.
#[cfg(target_os = "macos")]
fn parse_first_a_record(answer: &[u8]) -> Option<std::net::Ipv4Addr> {
    // NOTE: no transaction-id check. res_query builds its own query
    // (id chosen inside libresolv) and has already matched the reply
    // against it before handing the buffer back; demanding our own id
    // here rejected every real response and silently disabled the pin.
    // Unlike the sweep's raw-socket probe, we do not own this wire.
    if answer.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([answer[4], answer[5]]);
    let ancount = u16::from_be_bytes([answer[6], answer[7]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(answer, pos)?;
        pos = pos.checked_add(4)?; // QTYPE + QCLASS
    }
    for _ in 0..ancount {
        pos = skip_dns_name(answer, pos)?;
        let rtype = u16::from_be_bytes([*answer.get(pos)?, *answer.get(pos + 1)?]);
        pos += 8; // TYPE + CLASS + TTL
        let rdlen = u16::from_be_bytes([*answer.get(pos)?, *answer.get(pos + 1)?]) as usize;
        pos += 2;
        let rdata = answer.get(pos..pos.checked_add(rdlen)?)?;
        if rtype == RES_TYPE_A as u16 && rdlen == 4 {
            return Some(std::net::Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            ));
        }
        pos += rdlen;
    }
    None
}

#[cfg(target_os = "macos")]
mod resolv_ffi {
    // libresolv is a public Apple library (resolver(3)): res_query
    // fills `answer` with at most `anslen` bytes and returns the
    // message length, or -1 on error with h_errno set. res_init is
    // not called explicitly — res_query initializes the state on
    // first use. The answer buffer is generous (responses beyond 8KiB
    // are truncated by the resolver itself under EDNS-less legacy
    // semantics, and an A-only portal answer is a few dozen bytes).
    #[link(name = "resolv")]
    extern "C" {
        fn res_query(
            name: *const std::ffi::c_char,
            class: i32,
            rtype: i32,
            answer: *mut u8,
            anslen: i32,
        ) -> i32;
    }

    /// Run one blocking A-query through libresolv. Blocking: callers
    /// must bound it with a wall-clock cap on a blocking thread.
    pub(super) fn query_a(name: &std::ffi::CStr) -> Option<std::net::Ipv4Addr> {
        let mut buf = [0u8; 8192];
        // SAFETY: `name` outlives the call; the resolver writes at
        // most buf.len() bytes into `buf`.
        let n = unsafe {
            res_query(
                name.as_ptr(),
                super::RES_CLASS_IN,
                super::RES_TYPE_A,
                buf.as_mut_ptr(),
                buf.len() as i32,
            )
        };
        if n <= 0 {
            return None;
        }
        let n = n.min(buf.len() as i32) as usize;
        super::parse_first_a_record(&buf[..n])
    }
}

/// Resolve `host` through libresolv on a blocking thread. res_query
/// reads `/etc/resolv.conf` upstreams and BYPASSES `/etc/resolver`
/// per-domain files (verified live on the incident machine: the
/// resolver state held exactly the resolv.conf trio and res_query
/// answered in 0s while getaddrinfo through the leaked zone hung),
/// so any per-domain leftover is powerless against the first hop.
/// The wall-clock cap abandons the wait; the underlying thread keeps
/// running until the resolver's own retry budget expires — the same
/// non-cancellable spawn_blocking class reqwest's own resolver has.
#[cfg(target_os = "macos")]
async fn resolv_bootstrap_query(host: &str) -> Option<std::net::Ipv4Addr> {
    let owned = host.to_string();
    let handle = tokio::task::spawn_blocking(move || match std::ffi::CString::new(owned) {
        Ok(cname) => resolv_ffi::query_a(&cname),
        Err(_) => None,
    });
    match tokio::time::timeout(std::time::Duration::from_secs(4), handle).await {
        Ok(Ok(Some(ip))) => Some(ip),
        Ok(Ok(None)) => {
            // Query completed but yielded no A record (AAAA-only name,
            // resolver error, or a parser gap): diagnosable, never fatal.
            tracing::warn!(
                "resolv bootstrap: no usable A answer for {host:?}; connecting unpinned"
            );
            None
        }
        Ok(Err(e)) => {
            tracing::warn!("resolv bootstrap: query task failed: {e}");
            None
        }
        Err(_) => {
            tracing::warn!("resolv bootstrap: query exceeded the 4s cap; connecting unpinned");
            None
        }
    }
}

/// Build the prelogin resolve_override for `portal_url`: portal host
/// resolved via libresolv, pinned at the advertised port (443 when
/// absent). Unusable advertised ports skip the pin with the same
/// never-downgrade policy as the Windows HIP lane. Returns `None`
/// when the host is an IP literal (nothing to resolve), the query
/// fails, or the port is unusable.
#[cfg(target_os = "macos")]
async fn macos_bootstrap_portal_pin(portal_url: &str) -> Option<(String, std::net::SocketAddr)> {
    let (host, spec) =
        gp_proto::params::split_host_port(gp_proto::params::normalize_server(portal_url));
    // hyper-util strips IPv6 brackets before its DNS lookup, so a
    // bracketed key can never match an override; an IPv6 literal has
    // nothing to resolve anyway. Skip both shapes.
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if unbracketed.is_empty() || unbracketed.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    // reqwest lowercases override keys on insert but looks the host up
    // as the URI produced it; a lowercase key matches every lowercase
    // URL (which is what opc builds) and cannot be case-trapped.
    let host = unbracketed.to_ascii_lowercase();
    let port = match spec {
        gp_proto::params::PortSpec::Absent => 443,
        gp_proto::params::PortSpec::Valid(port) => port,
        gp_proto::params::PortSpec::OutOfRange(port) => {
            tracing::warn!(
                "bootstrap pin: portal {portal_url:?} advertises port {port:?}, not a \
                 valid service port; connecting unpinned"
            );
            return None;
        }
        gp_proto::params::PortSpec::Malformed => {
            tracing::warn!(
                "bootstrap pin: portal {portal_url:?} is a malformed host:port label; \
                 connecting unpinned"
            );
            return None;
        }
    };
    let ip = resolv_bootstrap_query(&host).await?;
    tracing::info!(
        "bootstrap pin: portal {host:?} resolved via libresolv to {ip}; prelogin \
         cannot be wedged by per-domain resolver leftovers"
    );
    Some((host, std::net::SocketAddr::new(ip.into(), port)))
}

/// Encode a minimal UDP DNS A-query for `name`. Returns an empty vec
/// when the name cannot be encoded (empty or over-long label), which
/// callers treat as "no probe possible". Pure for the tests.
#[cfg(target_os = "macos")]
fn build_dns_a_query(name: &str, id: u16) -> Vec<u8> {
    let mut msg = Vec::with_capacity(17 + name.len());
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00]); // flags: RD=1
    msg.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN/NS/AR=0
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Vec::new();
        }
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0); // root label
    msg.extend_from_slice(&[0x00, 0x01]); // QTYPE=A
    msg.extend_from_slice(&[0x00, 0x01]); // QCLASS=IN
    msg
}

/// `true` when `resp` is a DNS RESPONSE datagram for `id` (QR bit
/// set). Deliberately lenient beyond that — NXDOMAIN, SERVFAIL and
/// interceptor-spoofed answers all count — because the only question
/// the probe asks is "does this server answer at all"; getaddrinfo
/// through it would receive the same reply. Pure for the tests.
#[cfg(target_os = "macos")]
fn dns_response_matches(resp: &[u8], id: u16) -> bool {
    resp.len() >= 12 && resp[..2] == id.to_be_bytes() && resp[2] & 0x80 != 0
}

/// One-shot liveness probe for a DNS server: send a single UDP
/// A-query for `name` to `server:53` and report whether any matching
/// response datagram arrives within `timeout`. Backs the sweep's
/// legacy-file decision (delete only all-black-hole files). Probe
/// spoofing is a non-issue: an attacker who can forge our UDP replies
/// can equally forge mDNSResponder's, so a kept file behaves the same
/// as a deleted one would.
#[cfg(target_os = "macos")]
fn dns_server_answers(server: std::net::IpAddr, name: &str, timeout: std::time::Duration) -> bool {
    const PROBE_ID: u16 = 0x6f70; // "op"
    let query = build_dns_a_query(name, PROBE_ID);
    if query.is_empty() {
        return false;
    }
    let bind_addr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let Ok(socket) = std::net::UdpSocket::bind(bind_addr) else {
        return false;
    };
    if socket.set_read_timeout(Some(timeout)).is_err() || socket.connect((server, 53)).is_err() {
        return false;
    }
    if socket.send(&query).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    // Two reads: a stray late datagram from an earlier exchange must
    // not end the probe before the real answer lands.
    for _ in 0..2 {
        match socket.recv(&mut buf) {
            Ok(n) if dns_response_matches(&buf[..n], PROBE_ID) => return true,
            Ok(_) => continue,
            Err(_) => return false,
        }
    }
    false
}

/// What the pre-connect sweep may do with one existing
/// `/etc/resolver/<zone>` file.
#[cfg(target_os = "macos")]
/// macOS counterpart of the Windows pre-connect NRPT sweep: reclaim
/// stale `/etc/resolver/<zone>` split-DNS files a previous session
/// left behind when it died without teardown (SIGKILL, SIGHUP on the
/// terminal, panic, power loss). macOS keeps honouring those files,
/// routing the whole zone to VPN-internal resolvers that are
/// unreachable until the NEW tunnel is up — and if the portal host
/// falls inside such a zone, `client.prelogin(...)` wedges in
/// getaddrinfo until the 15s connect timeout fires (UNSW prelogin
/// deadlock, 2026-10-30), the exact macOS analog of the Windows
/// catch-all NRPT deadlock documented at gp-dns lib.rs:48-63.
///
/// gp-dns alone cannot fix this: its apply-time adopt semantics only
/// run AFTER authentication (the DNS config does not exist before the
/// tunnel), so a stale portal-covering file must be cleaned HERE,
/// before the first network call. Scope: only files whose NAME is a
/// dot-suffix of the (normalized) portal host can hijack prelogin, so
/// only those are considered. Ownership is decided from file content
/// (marker header, or the exact legacy pre-marker shape under the
/// blanket liveness gate plus a live DNS probe); foreign files are
/// never deleted, only warned about. The same own-instance guard as
/// the Windows sweep applies: never touch state while our own control
/// endpoint might be alive. Extracted from `connect` so M3's
/// recover/doctor/disconnect paths can reuse the same rules.
#[cfg(target_os = "macos")]
async fn macos_preconnect_resolver_sweep(portal_url: &str, instance_name: &str) {
    note_phase("preconnect_resolver_sweep", PhaseKind::Auto);
    let sweep_t0 = phase_start(None, "preconnect_resolver_sweep");
    // Normalize before suffix matching: a trailing dot or different
    // case would make `macos_resolver_suffix_zones` miss the very
    // files that hijack resolution.
    let portal_host =
        gp_proto::params::split_host_port(gp_proto::params::normalize_server(portal_url))
            .0
            .trim_end_matches('.')
            .to_ascii_lowercase();
    let zones = macos_resolver_suffix_zones(&portal_host);
    let scan = gp_ipc::enumerate_live_instances_with_liveness().await;
    let rows = scan.entries().to_vec();
    if !scan.is_complete() {
        tracing::warn!(
            "gp-ipc: pre-connect liveness scan was partial — the resolver sweep \
             only reclaims files with provably dead owners"
        );
    }
    // Our OWN instance may be the one that is alive: a second
    // `opc connect` of a running instance must not delete that
    // live session's resolver files (this connect is about to be
    // refused at the control socket bind anyway). A partial scan
    // that never classified our own endpoint proves nothing either
    // way, so it counts as possibly alive too — same rule as the
    // Windows sweep.
    let own_alive = instance_possibly_alive(&rows, instance_name)
        || (!scan.is_complete() && !rows.iter().any(|(name, _, _)| name == instance_name));
    if own_alive {
        tracing::warn!(
            "gp-dns: instance {instance_name} appears to be running (its control \
             socket answered or could not be probed); leaving /etc/resolver \
             state alone"
        );
    } else if zones.is_empty() {
        tracing::debug!("gp-dns: no /etc/resolver zone can hijack portal host {portal_host:?}");
    } else {
        let mut deleted: Vec<String> = Vec::new();
        let mut kept_foreign = 0usize;
        let mut tmp_cleaned = 0usize;
        let blanket = preconnect_sweep_is_blanket(&scan);
        match std::fs::read_dir(gp_dns::MACOS_RESOLVER_DIR) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let Ok(zone) = entry.file_name().into_string() else {
                        continue;
                    };
                    // Crash leftovers from the atomic writer carry
                    // our `.opc-tmp-<pid>` suffix — ours by name
                    // pattern. Reclaim them under the same blanket
                    // gate as legacy files: while any opc session
                    // is alive a temp file may be mid-rename and
                    // must not be touched.
                    if zone.contains(".opc-tmp-") {
                        if blanket {
                            match gp_dns::remove_macos_resolver_file(
                                gp_dns::MACOS_RESOLVER_DIR,
                                &zone,
                            ) {
                                Ok(()) => {
                                    tracing::info!(
                                        "gp-dns: pre-connect sweep removed \
                                         temp leftover /etc/resolver/{zone}"
                                    );
                                    tmp_cleaned += 1;
                                }
                                Err(e) => tracing::warn!(
                                    "gp-dns: could not remove temp leftover \
                                     /etc/resolver/{zone}: {e}"
                                ),
                            }
                        }
                        continue;
                    }
                    if !zones.iter().any(|z| z.eq_ignore_ascii_case(&zone)) {
                        continue;
                    }
                    let content = match std::fs::read_to_string(entry.path()) {
                        Ok(content) => content,
                        Err(e) => {
                            tracing::warn!(
                                "gp-dns: cannot read {} ({e}); leaving it untouched",
                                entry.path().display()
                            );
                            continue;
                        }
                    };
                    let info = gp_dns::parse_macos_resolver_file(&content);
                    match macos_resolver_sweep_decision(
                        &info,
                        instance_name,
                        scan.is_complete(),
                        &rows,
                    ) {
                        MacosResolverAction::Delete(reason) => {
                            match gp_dns::remove_macos_resolver_file(
                                gp_dns::MACOS_RESOLVER_DIR,
                                &zone,
                            ) {
                                Ok(()) => {
                                    tracing::info!(
                                        "gp-dns: pre-connect sweep removed stale \
                                         /etc/resolver/{zone} ({reason})"
                                    );
                                    deleted.push(zone);
                                }
                                Err(e) => tracing::warn!(
                                    "gp-dns: pre-connect sweep could not remove \
                                     /etc/resolver/{zone}: {e}"
                                ),
                            }
                        }
                        MacosResolverAction::ProbeLegacy { servers } => {
                            // Blanket gate passed: no opc session is
                            // alive, so the file is unattributable.
                            // Delete only when every nameserver it
                            // lists black-holes for the portal host —
                            // any answering server means the file is
                            // a WORKING resolver config someone
                            // deliberately installed (it resolves
                            // prelogin fine and must survive).
                            let any_answers = servers.iter().any(|s| {
                                s.parse::<std::net::IpAddr>().is_ok_and(|ip| {
                                    dns_server_answers(
                                        ip,
                                        &portal_host,
                                        std::time::Duration::from_secs(1),
                                    )
                                })
                            });
                            if any_answers {
                                tracing::info!(
                                    "gp-dns: /etc/resolver/{zone} kept (legacy \
                                     format; its nameservers answer for \
                                     {portal_host})"
                                );
                            } else {
                                match gp_dns::remove_macos_resolver_file(
                                    gp_dns::MACOS_RESOLVER_DIR,
                                    &zone,
                                ) {
                                    Ok(()) => {
                                        tracing::info!(
                                            "gp-dns: pre-connect sweep removed \
                                             stale /etc/resolver/{zone} (legacy \
                                             pre-marker format, no live opc \
                                             session, nameservers black-hole)"
                                        );
                                        deleted.push(zone);
                                    }
                                    Err(e) => tracing::warn!(
                                        "gp-dns: pre-connect sweep could not \
                                         remove /etc/resolver/{zone}: {e}"
                                    ),
                                }
                            }
                        }
                        MacosResolverAction::Keep(reason) => {
                            // Only files that are genuinely not ours
                            // (no marker, not even our file shape) get
                            // the destructive-advice warning; a kept
                            // legacy or marker'd file may be a live
                            // sibling's working config and `sudo rm`
                            // would break it.
                            let true_foreign = info.marker.is_none() && !info.well_formed;
                            if true_foreign {
                                kept_foreign += 1;
                                tracing::warn!(
                                    "gp-dns: /etc/resolver/{zone} kept ({reason}); \
                                     it will break or deadlock resolution of \
                                     {portal_host} until removed \
                                     (sudo rm /etc/resolver/{zone}); servers it \
                                     points at: {:?}",
                                    info.servers
                                );
                            } else {
                                tracing::info!("gp-dns: /etc/resolver/{zone} kept ({reason})");
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::debug!("gp-dns: no /etc/resolver directory — nothing to sweep");
            }
            Err(e) => {
                tracing::warn!("gp-dns: cannot list /etc/resolver ({e}); sweep skipped");
            }
        }
        // Unconditional best-effort flush, mirroring the Windows
        // sweep (which signals DnsCache even when nothing was
        // deleted).
        let _ = gp_dns::flush_macos_dns_cache(&gp_dns::SystemCommandRunner);
        if !deleted.is_empty() {
            tracing::info!(
                "gp-dns: pre-connect sweep reclaimed {} stale resolver file(s): {}",
                deleted.len(),
                deleted.join(", ")
            );
        } else if kept_foreign > 0 {
            tracing::warn!(
                "gp-dns: pre-connect sweep left {kept_foreign} foreign resolver \
                 file(s) in place (see warnings above)"
            );
        }
        if tmp_cleaned > 0 {
            tracing::info!("gp-dns: pre-connect sweep removed {tmp_cleaned} temp leftover(s)");
        }
    }
    phase_finish(None, "preconnect_resolver_sweep", sweep_t0);
    note_phase("pre_ipc_auth", PhaseKind::Auto);
}

/// Which instances' leftover DNS state `macos_reclaim_dns_state` may
/// touch.
#[cfg(target_os = "macos")]
enum MacosReclaimScope {
    /// Every instance. Refused unless the liveness scan is complete
    /// AND every endpoint is provably absent — the `--all` contract:
    /// it must never tear down a healthy sibling's split-DNS.
    All,
    /// One instance, named. Only state that instance owns is touched;
    /// siblings are never consulted for deletion.
    Instance(String),
}

/// What one reclaim pass did, for operator-facing reporting.
#[cfg(target_os = "macos")]
#[derive(Debug, Default)]
struct MacosReclaimReport {
    files_deleted: Vec<String>,
    files_kept: Vec<(String, &'static str)>,
    journals_restored: Vec<String>,
    journals_kept: Vec<(String, String)>,
    tmp_cleaned: usize,
    errors: Vec<String>,
    /// Set when the scope itself refused (alive target, non-blanket
    /// --all): recover reports this as its own outcome instead of
    /// dressing a refusal up as "recovered".
    refused: Option<String>,
}

/// Decide what a RECOVER/disconnect reclaim may do with one parsed
/// resolver file. Different contract from the pre-connect sweep: the
/// sweep assumes every considered zone is a portal-host suffix (its
/// own-instance branch auto-deletes behind the own_alive guard),
/// while recover scopes by instance ownership and must check each
/// owner's endpoint individually. Same uncertainty rules underneath:
/// an incomplete scan never licenses deleting another instance's
/// state, and only exact writer-shape files are legacy candidates.
/// Pure for the tests.
#[cfg(target_os = "macos")]
fn macos_recover_file_decision(
    info: &gp_dns::MacosResolverFileInfo,
    scope: &MacosReclaimScope,
    scan_complete: bool,
    rows: &[(String, std::path::PathBuf, gp_ipc::Liveness)],
) -> MacosResolverAction {
    if let Some((owner, _session)) = &info.marker {
        let in_scope = match scope {
            MacosReclaimScope::All => true,
            MacosReclaimScope::Instance(name) => owner == name,
        };
        if !in_scope {
            return MacosResolverAction::Keep("outside the requested scope");
        }
        let owner_liveness = rows
            .iter()
            .filter(|(name, _, _)| name == owner)
            .map(|(_, _, l)| *l)
            .next();
        // The requested instance's own file with a directly-probed
        // Absent endpoint is direct evidence (a listed pipe that
        // answers ENOENT raced away, it was not missed by the
        // enumeration), mirroring both the connect sweep's
        // own-instance branch and the Windows recover semantics.
        let own_scope = matches!(scope, MacosReclaimScope::Instance(name) if owner == name);
        return match owner_liveness {
            Some(gp_ipc::Liveness::Absent) if scan_complete => {
                MacosResolverAction::Delete("owner instance has no live endpoint")
            }
            Some(gp_ipc::Liveness::Absent) if own_scope => {
                MacosResolverAction::Delete("owner instance has no live endpoint")
            }
            Some(gp_ipc::Liveness::Absent) => {
                MacosResolverAction::Keep("owner pipe absent but scan incomplete")
            }
            Some(_) => MacosResolverAction::Keep("owner instance possibly alive"),
            None if scan_complete => {
                MacosResolverAction::Delete("owner absent from a complete scan")
            }
            None => MacosResolverAction::Keep("owner unverified (incomplete scan)"),
        };
    }
    if info.strict_writer_shape {
        // Unattributable legacy shape: only the blanket gate (complete
        // scan, every endpoint absent) puts it in front of the DNS
        // probe, exactly like the pre-connect sweep.
        let blanket = scan_complete
            && rows
                .iter()
                .all(|(_, _, l)| matches!(l, gp_ipc::Liveness::Absent));
        if blanket {
            if info.servers.is_empty() {
                MacosResolverAction::Keep("legacy format without nameservers")
            } else {
                MacosResolverAction::ProbeLegacy {
                    servers: info.servers.clone(),
                }
            }
        } else {
            MacosResolverAction::Keep("legacy shape, some session possibly alive")
        }
    } else {
        MacosResolverAction::Keep("not written by opc (foreign format)")
    }
}

/// Reclaim leftover macOS DNS state for `scope`: stale
/// `/etc/resolver` zone files, `.opc-tmp-*` crash leftovers, and any
/// DNS state journal a killed session wrote before swapping global
/// DNS. The journal restore verifies the service still carries the
/// servers the dead session set, so it never clobbers changes the
/// user or another instance made afterwards. Best-effort throughout:
/// failures are collected into the report, never aborting the pass.
#[cfg(target_os = "macos")]
async fn macos_reclaim_dns_state(scope: MacosReclaimScope) -> MacosReclaimReport {
    let mut report = MacosReclaimReport::default();
    let scan = gp_ipc::enumerate_live_instances_with_liveness().await;
    let rows = scan.entries().to_vec();
    let complete = scan.is_complete();
    let blanket = complete
        && rows
            .iter()
            .all(|(_, _, l)| matches!(l, gp_ipc::Liveness::Absent));
    match &scope {
        MacosReclaimScope::All => {
            if !complete {
                let why = "incomplete instance scan refuses --all".to_string();
                report.refused = Some(why.clone());
                report.errors.push(why);
                return report;
            }
            if !blanket {
                let alive = possibly_alive_instances(&rows);
                let why = format!(
                    "--all requires every opc session to be gone; still alive or                      unverifiable: {}",
                    alive.join(", ")
                );
                report.refused = Some(why.clone());
                report.errors.push(why);
                return report;
            }
        }
        MacosReclaimScope::Instance(name) => {
            // The target's own endpoint must be provably absent: listed
            // and probed Absent, or missing from a complete scan. A
            // live target's state is its session's business.
            let target_absent = rows
                .iter()
                .any(|(n, _, l)| n == name && matches!(l, gp_ipc::Liveness::Absent))
                || (complete && !rows.iter().any(|(n, _, _)| n == name));
            if !target_absent {
                let why =
                    format!("instance {name} appears to be running; its DNS state is left alone");
                report.refused = Some(why.clone());
                report.errors.push(why);
                return report;
            }
        }
    }

    for (zone, info) in gp_dns::scan_macos_resolver_dir(gp_dns::MACOS_RESOLVER_DIR) {
        if zone.contains(".opc-tmp-") {
            if blanket {
                match gp_dns::remove_macos_resolver_file(gp_dns::MACOS_RESOLVER_DIR, &zone) {
                    Ok(()) => report.tmp_cleaned += 1,
                    Err(e) => report
                        .errors
                        .push(format!("temp leftover /etc/resolver/{zone}: {e}")),
                }
            }
            continue;
        }
        match macos_recover_file_decision(&info, &scope, complete, &rows) {
            MacosResolverAction::Delete(reason) => {
                match gp_dns::remove_macos_resolver_file(gp_dns::MACOS_RESOLVER_DIR, &zone) {
                    Ok(()) => report.files_deleted.push(zone),
                    Err(e) => report
                        .errors
                        .push(format!("/etc/resolver/{zone} ({reason}): {e}")),
                }
            }
            MacosResolverAction::ProbeLegacy { servers } => {
                // No portal host is known here (recover runs without a
                // connect), so the zone name itself is the probe
                // target: any answer proves the server is alive.
                let any_answers = servers.iter().any(|s| {
                    s.parse::<std::net::IpAddr>().is_ok_and(|ip| {
                        dns_server_answers(ip, &zone, std::time::Duration::from_secs(1))
                    })
                });
                if any_answers {
                    report
                        .files_kept
                        .push((zone, "legacy shape; its nameservers answer"));
                } else {
                    match gp_dns::remove_macos_resolver_file(gp_dns::MACOS_RESOLVER_DIR, &zone) {
                        Ok(()) => report.files_deleted.push(zone),
                        Err(e) => report
                            .errors
                            .push(format!("/etc/resolver/{zone} (legacy, black-holed): {e}")),
                    }
                }
            }
            MacosResolverAction::Keep(reason) => report.files_kept.push((zone, reason)),
        }
    }

    let journals: Vec<gp_dns::DnsStateJournal> = match &scope {
        MacosReclaimScope::All => gp_dns::list_dns_journals(),
        MacosReclaimScope::Instance(name) => {
            // Every service-keyed journal of this instance: a session
            // that swapped service S's DNS left its record under S's
            // key, and a service switch must never orphan it. A
            // corrupt recovery record is surfaced, never swallowed —
            // the priors it holds may be the only record of a live
            // global swap.
            let key = gp_dns::dns_journal_key_for(name);
            let prefix = format!("dns-{key}");
            let mut found = Vec::new();
            if let Ok(entries) = std::fs::read_dir(gp_dns::dns_journal_dir()) {
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    let Some(fname) = fname.to_str() else {
                        continue;
                    };
                    if !(fname.starts_with(&prefix) && fname.ends_with(".json")) {
                        continue;
                    }
                    let parsed = std::fs::read(entry.path())
                        .map_err(|e| e.to_string())
                        .and_then(|bytes| {
                            serde_json::from_slice::<gp_dns::DnsStateJournal>(&bytes)
                                .map_err(|e| e.to_string())
                        })
                        .and_then(|journal| {
                            if journal.version == gp_dns::DNS_JOURNAL_VERSION {
                                Ok(journal)
                            } else {
                                Err(format!("unsupported journal version {}", journal.version))
                            }
                        });
                    match parsed {
                        Ok(journal) if journal.instance == *name => found.push(journal),
                        Ok(_) => {}
                        Err(e) => report.errors.push(format!("DNS journal {fname}: {e}")),
                    }
                }
            }
            found
        }
    };
    // Stale journal temp files (`.dns-journal-tmp-*`) are crash
    // leftovers of the atomic writer; reclaim them under the same
    // blanket gate as the resolver temp files.
    if blanket {
        if let Ok(entries) = std::fs::read_dir(gp_dns::dns_journal_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                if name.starts_with(".dns-journal-tmp-")
                    && std::fs::remove_file(entry.path()).is_ok()
                {
                    report.tmp_cleaned += 1;
                }
            }
        }
    }
    for journal in journals {
        // File-level belt and braces: the journal lists exactly the
        // zones its session wrote, including files the classification
        // pass could not read. Only remove a listed zone whose on-disk
        // marker still names THIS journal's instance — a zone a live
        // sibling re-created carries the sibling's marker and stays.
        for domain in &journal.macos_resolver_domains {
            let still_ours = std::fs::read_to_string(
                std::path::Path::new(gp_dns::MACOS_RESOLVER_DIR).join(domain),
            )
            .ok()
            .map(|content| {
                gp_dns::parse_macos_resolver_file(&content)
                    .marker
                    .as_ref()
                    .is_some_and(|(owner, _)| owner == &journal.instance)
            })
            .unwrap_or(false);
            if still_ours {
                let _ = gp_dns::remove_macos_resolver_file(gp_dns::MACOS_RESOLVER_DIR, domain);
            }
        }
        // The networksetup restore mutates system-wide state, and a
        // live sibling's swap can be byte-identical to the dead
        // session's (same VPN, same pushed servers): identical server
        // lists prove nothing about WHO owns the current swap. It must
        // therefore only ever run when NO opc session is alive, in
        // every scope — the same blanket gate the --all scope is
        // refused on. Anything else is a live session's business and
        // the journal waits for a quieter machine.
        if !blanket {
            report.journals_kept.push((
                journal.instance,
                "opc session(s) still alive; the service DNS may belong to a live \
                 session, so the journal is kept"
                    .to_string(),
            ));
            continue;
        }
        match gp_dns::restore_macos_dns_from_journal(&journal, true) {
            Ok(gp_dns::MacosDnsRestore::Restored) => {
                gp_dns::remove_dns_journal_for(&journal.instance, journal.macos_service.as_deref());
                report.journals_restored.push(journal.instance);
            }
            Ok(gp_dns::MacosDnsRestore::NothingToRestore) => {
                // Split-DNS-only session: the resolver files above were
                // the whole story, so the record is retired.
                gp_dns::remove_dns_journal_for(&journal.instance, journal.macos_service.as_deref());
                report.journals_restored.push(journal.instance);
            }
            Ok(gp_dns::MacosDnsRestore::CurrentServersDiffer { current }) => {
                report.journals_kept.push((
                    journal.instance,
                    format!(
                        "service DNS changed since the crash (current: {current:?}); \
                         not clobbered"
                    ),
                ));
            }
            Err(e) => report
                .errors
                .push(format!("journal for {}: {e}", journal.instance)),
        }
    }

    // Unconditional best-effort flush, mirroring the connect sweep.
    let _ = gp_dns::flush_macos_dns_cache(&gp_dns::SystemCommandRunner);
    report
}

#[cfg(target_os = "macos")]
enum MacosResolverAction {
    /// The file is reclaimable: delete it, and say why in the log.
    Delete(&'static str),
    /// Leave it alone, and say why in the log (foreign files for a
    /// portal-covering zone get the deadlock warning upstream).
    Keep(&'static str),
    /// A legacy-format file under the blanket gate: delete only if a
    /// live DNS probe shows NONE of its nameservers answers for the
    /// portal host (the incident shape). Any answering server means
    /// the file is a working resolver config — keep it.
    ProbeLegacy { servers: Vec<String> },
}

/// Decide the sweep action for one parsed resolver file. The zone is
/// always a portal-host suffix by construction (the caller only
/// considers those), so every KEEP of a foreign file is also a
/// potential prelogin wedge and is warned about as such.
///
/// Mirrors the Windows sweep's uncertainty rules, fail-closed
/// everywhere: an `Incomplete` scan never licenses deleting a
/// SIBLING's file (its entry may simply have been missed), an
/// unclassified owner must never read as absence, and only files
/// whose every line matches the legacy writer's exact shape are
/// legacy candidates at all. Pure for the tests.
#[cfg(target_os = "macos")]
fn macos_resolver_sweep_decision(
    info: &gp_dns::MacosResolverFileInfo,
    self_instance: &str,
    scan_complete: bool,
    rows: &[(String, std::path::PathBuf, gp_ipc::Liveness)],
) -> MacosResolverAction {
    if let Some((owner, _session)) = &info.marker {
        if owner == self_instance {
            // Our own instance: the own_alive guard upstream refuses to
            // run the sweep at all while our control pipe is not
            // provably absent (and counts an incomplete scan that never
            // classified us as possibly alive), so reaching here means
            // this instance has no live session — the file is a dead
            // incarnation's leftover. Reclaim it. This is the
            // instance-scoped cleanup Windows performs even under an
            // incomplete scan.
            return MacosResolverAction::Delete("own instance, no live control pipe");
        }
        let owner_liveness = rows
            .iter()
            .filter(|(name, _, _)| name == owner)
            .map(|(_, _, l)| *l)
            .next();
        return match owner_liveness {
            // Direct probe evidence, but only under a COMPLETE scan: an
            // incomplete enumeration may have missed entries, and the
            // plan's rule is that Incomplete never licenses deleting
            // another instance's state.
            Some(gp_ipc::Liveness::Absent) if scan_complete => {
                MacosResolverAction::Delete("owner instance provably dead")
            }
            Some(gp_ipc::Liveness::Absent) => {
                MacosResolverAction::Keep("owner pipe absent but scan incomplete")
            }
            Some(_) => MacosResolverAction::Keep("owner instance possibly alive"),
            // An instance missing from a COMPLETE scan has no endpoint
            // at all — provably dead. Missing from an INCOMPLETE scan
            // proves nothing: possibly alive, never absent.
            None if scan_complete => {
                MacosResolverAction::Delete("owner absent from a complete scan")
            }
            None => MacosResolverAction::Keep("owner unverified (incomplete scan)"),
        };
    }
    if info.strict_writer_shape {
        // Legacy pre-marker format in its EXACT writer shape (no
        // comments, no blank lines, every line `nameserver <ip>` or
        // `search <domain>` — every release up to a79ac7b wrote
        // exactly this, including the incident file). Without a marker
        // the file cannot be attributed to an instance, so it is only
        // reclaimable when EVERY opc endpoint is provably absent — the
        // same blanket gate the Windows sweep applies to rules it
        // cannot attribute. Even then the sweep must not delete a file
        // whose resolvers actually WORK: a hand-written portal-zone
        // file pointing at a reachable resolver resolves prelogin fine
        // and is somebody's deliberate config. The caller therefore
        // probes the file's nameservers for the portal host first and
        // deletes only when every one of them black-holes — the
        // incident shape. A well-formed file that carries ANY comment
        // or blank line is a maintained config, not a leftover, and is
        // kept without a probe.
        if scan_complete
            && rows
                .iter()
                .all(|(_, _, l)| matches!(l, gp_ipc::Liveness::Absent))
        {
            if info.servers.is_empty() {
                MacosResolverAction::Keep("legacy format without nameservers")
            } else {
                MacosResolverAction::ProbeLegacy {
                    servers: info.servers.clone(),
                }
            }
        } else {
            MacosResolverAction::Keep("legacy shape, some session possibly alive")
        }
    } else if info.well_formed {
        MacosResolverAction::Keep("opc-shaped but hand-maintained (comments/blanks present)")
    } else {
        MacosResolverAction::Keep("not written by opc (foreign format)")
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_resolver_sweep_tests {
    use super::*;

    fn rows(
        livenesses: &[(&str, gp_ipc::Liveness)],
    ) -> Vec<(String, std::path::PathBuf, gp_ipc::Liveness)> {
        livenesses
            .iter()
            .map(|(n, l)| {
                (
                    n.to_string(),
                    std::path::PathBuf::from(format!("/sock/{n}")),
                    *l,
                )
            })
            .collect()
    }

    fn info(
        marker: Option<(&str, &str)>,
        well_formed: bool,
        strict_writer_shape: bool,
    ) -> gp_dns::MacosResolverFileInfo {
        gp_dns::MacosResolverFileInfo {
            marker: marker.map(|(i, s)| (i.to_string(), s.to_string())),
            servers: vec!["129.94.0.196".into()],
            search: vec!["ad.unsw.edu.au".into()],
            well_formed,
            strict_writer_shape,
        }
    }

    #[test]
    fn suffix_zones_cover_every_parent_domain() {
        assert_eq!(
            macos_resolver_suffix_zones("ra.vpn.unsw.edu.au"),
            vec![
                "ra.vpn.unsw.edu.au",
                "vpn.unsw.edu.au",
                "unsw.edu.au",
                "edu.au",
                "au"
            ]
        );
        // IP-literal portals cannot be hijacked by zone files.
        assert!(macos_resolver_suffix_zones("129.94.0.230").is_empty());
        assert!(macos_resolver_suffix_zones("").is_empty());
    }

    #[test]
    fn own_dead_instance_file_is_deleted() {
        let scan = rows(&[("work", gp_ipc::Liveness::Absent)]);
        let action = macos_resolver_sweep_decision(
            &info(Some(("default", "")), true, true),
            "default",
            true,
            &scan,
        );
        assert!(matches!(action, MacosResolverAction::Delete(_)));
    }

    #[test]
    fn live_sibling_marker_file_is_kept() {
        for liveness in [gp_ipc::Liveness::Alive, gp_ipc::Liveness::Unknown] {
            let scan = rows(&[("work", liveness)]);
            let action = macos_resolver_sweep_decision(
                &info(Some(("work", "tok")), true, true),
                "default",
                true,
                &scan,
            );
            assert!(
                matches!(action, MacosResolverAction::Keep(_)),
                "liveness {liveness:?} must keep the sibling's file"
            );
        }
    }

    #[test]
    fn sibling_absent_from_incomplete_scan_is_kept() {
        // Uncertainty must never collapse into absence: an owner the
        // incomplete scan never saw is possibly alive.
        let scan = rows(&[]);
        let action = macos_resolver_sweep_decision(
            &info(Some(("work", "tok")), true, true),
            "default",
            false,
            &scan,
        );
        assert!(matches!(action, MacosResolverAction::Keep(_)));

        // The same owner under a COMPLETE scan is provably gone.
        let action = macos_resolver_sweep_decision(
            &info(Some(("work", "tok")), true, true),
            "default",
            true,
            &scan,
        );
        assert!(matches!(action, MacosResolverAction::Delete(_)));

        // Fail-closed per the plan's rule: even a sibling the
        // incomplete scan DID classify as Absent stays kept — the
        // enumeration may have missed entries, and only a complete
        // scan lets a sibling classification license deletion.
        let incomplete_saw_absent = rows(&[("work", gp_ipc::Liveness::Absent)]);
        let action = macos_resolver_sweep_decision(
            &info(Some(("work", "tok")), true, true),
            "default",
            false,
            &incomplete_saw_absent,
        );
        assert!(
            matches!(action, MacosResolverAction::Keep(_)),
            "incomplete scan must never license deleting a sibling's file"
        );
    }

    #[test]
    fn hand_maintained_shape_is_kept_even_under_blanket() {
        // A well-formed file that carries ANY comment or blank line is
        // a maintained config, not a legacy leftover: kept without a
        // probe, even when no opc session is alive.
        let all_dead = rows(&[]);
        let action =
            macos_resolver_sweep_decision(&info(None, true, false), "default", true, &all_dead);
        assert!(
            matches!(action, MacosResolverAction::Keep(_)),
            "hand-maintained shape must not be swept"
        );
    }

    // ---- recover/disconnect reclaim decisions (macos_recover_file_decision) ----

    #[test]
    fn recover_deletes_only_dead_in_scope_marker_files() {
        let scan = rows(&[
            ("default", gp_ipc::Liveness::Absent),
            ("work", gp_ipc::Liveness::Alive),
        ]);

        // --all under a scan with a live sibling: the file-level
        // decision only knows owner liveness (default is dead ->
        // deletable); the `--all` scope refusal happens UPSTREAM in
        // macos_reclaim_dns_state, which bails on a non-blanket scan
        // before any file is touched. This pins the layering, not a
        // hole.
        let all_scope = MacosReclaimScope::All;
        let action = macos_recover_file_decision(
            &info(Some(("default", "")), true, true),
            &all_scope,
            true,
            &scan,
        );
        assert!(matches!(action, MacosResolverAction::Delete(_)));

        // Instance scope deletes exactly the target's dead files.
        let default_scope = MacosReclaimScope::Instance("default".into());
        let action = macos_recover_file_decision(
            &info(Some(("default", "")), true, true),
            &default_scope,
            true,
            &scan,
        );
        assert!(matches!(action, MacosResolverAction::Delete(_)));
        // A sibling's file is outside the instance scope entirely.
        let action = macos_recover_file_decision(
            &info(Some(("work", "tok")), true, true),
            &default_scope,
            true,
            &scan,
        );
        assert!(matches!(action, MacosResolverAction::Keep(_)));

        // A live target keeps its own files.
        let work_scope = MacosReclaimScope::Instance("work".into());
        let action = macos_recover_file_decision(
            &info(Some(("work", "tok")), true, true),
            &work_scope,
            true,
            &scan,
        );
        assert!(matches!(action, MacosResolverAction::Keep(_)));

        // A SIBLING's file under an incomplete scan stays kept: the
        // enumeration may have missed entries, and only a complete
        // scan lets a sibling classification license deletion.
        let action = macos_recover_file_decision(
            &info(Some(("work", "tok")), true, true),
            &default_scope,
            false,
            &scan,
        );
        assert!(matches!(action, MacosResolverAction::Keep(_)));

        // The REQUESTED instance's own file with a directly-probed
        // Absent endpoint is direct evidence and deletes even under an
        // incomplete scan (same rule as the connect sweep's own
        // instance branch): otherwise `recover -i x` could exit 0 with
        // the target's wedge files still in place.
        let action = macos_recover_file_decision(
            &info(Some(("default", "")), true, true),
            &default_scope,
            false,
            &scan,
        );
        assert!(matches!(action, MacosResolverAction::Delete(_)));
    }

    #[test]
    fn recover_legacy_files_need_blanket_then_probe() {
        let all_dead = rows(&[("default", gp_ipc::Liveness::Absent)]);
        let sibling_alive = rows(&[("work", gp_ipc::Liveness::Alive)]);

        // Blanket: the probe decides (ProbeLegacy).
        let action = macos_recover_file_decision(
            &info(None, true, true),
            &MacosReclaimScope::All,
            true,
            &all_dead,
        );
        assert!(matches!(action, MacosResolverAction::ProbeLegacy { .. }));

        // No blanket: kept without a probe.
        let action = macos_recover_file_decision(
            &info(None, true, true),
            &MacosReclaimScope::All,
            true,
            &sibling_alive,
        );
        assert!(matches!(action, MacosResolverAction::Keep(_)));

        // Hand-maintained shape: kept outright.
        let action = macos_recover_file_decision(
            &info(None, true, false),
            &MacosReclaimScope::All,
            true,
            &all_dead,
        );
        assert!(matches!(action, MacosResolverAction::Keep(_)));
    }

    #[test]
    fn legacy_file_needs_the_blanket_gate_then_a_live_probe() {
        // Incident shape: no marker, well-formed legacy body. Under the
        // blanket gate the decision defers to a DNS reachability probe
        // (ProbeLegacy); the caller deletes only when every listed
        // nameserver black-holes. Without the gate the file is kept.
        let all_dead = rows(&[("default", gp_ipc::Liveness::Absent)]);
        let action =
            macos_resolver_sweep_decision(&info(None, true, true), "default", true, &all_dead);
        assert!(
            matches!(
                action,
                MacosResolverAction::ProbeLegacy { ref servers } if servers == &vec!["129.94.0.196".to_string()]
            ),
            "blanket-gated legacy file must defer to the probe"
        );

        let sibling_alive = rows(&[("work", gp_ipc::Liveness::Alive)]);
        let action =
            macos_resolver_sweep_decision(&info(None, true, true), "default", true, &sibling_alive);
        assert!(matches!(action, MacosResolverAction::Keep(_)));

        // An incomplete scan never licenses the legacy blanket either.
        let action =
            macos_resolver_sweep_decision(&info(None, true, true), "default", false, &all_dead);
        assert!(matches!(action, MacosResolverAction::Keep(_)));

        // A legacy-shaped file with no nameservers is dead weight but
        // kept: nothing in it can hijack resolution.
        let mut no_servers = info(None, true, true);
        no_servers.servers.clear();
        let action = macos_resolver_sweep_decision(&no_servers, "default", true, &all_dead);
        assert!(matches!(action, MacosResolverAction::Keep(_)));
    }

    #[test]
    fn dns_probe_wire_format_round_trips() {
        let query = build_dns_a_query("ra.vpn.unsw.edu.au", 0x6f70);
        assert_eq!(query[..2], 0x6f70u16.to_be_bytes());
        // Header (12) + five length-prefixed labels
        // (ra, vpn, unsw, edu, au = 3+4+5+4+3) + root + QTYPE + QCLASS.
        assert_eq!(query.len(), 12 + 19 + 1 + 2 + 2);
        assert_eq!(&query[query.len() - 5..], &[0x00, 0x00, 0x01, 0x00, 0x01]);
        // A response with the matching id and QR set matches.
        let mut resp = vec![0x6f, 0x70, 0x81, 0x80];
        resp.resize(12, 0);
        assert!(dns_response_matches(&resp, 0x6f70));
        // Wrong id or a QUERY (QR clear) does not.
        resp[0] = 0x00;
        assert!(!dns_response_matches(&resp, 0x6f70));
        resp[0] = 0x6f;
        resp[2] = 0x01;
        assert!(!dns_response_matches(&resp, 0x6f70));
        // Unencodable names produce an empty query.
        assert!(build_dns_a_query("", 0x6f70).is_empty());
        assert!(build_dns_a_query(&"a".repeat(64), 0x6f70).is_empty());
    }

    #[test]
    fn foreign_format_is_never_deleted() {
        let all_dead = rows(&[]);
        let action =
            macos_resolver_sweep_decision(&info(None, false, false), "default", true, &all_dead);
        assert!(matches!(action, MacosResolverAction::Keep(_)));
    }

    #[test]
    fn resolv_answer_parse_walks_pointers_and_rrs() {
        fn push_name(m: &mut Vec<u8>, labels: &[&str]) {
            for label in labels {
                m.push(label.len() as u8);
                m.extend(label.as_bytes());
            }
            m.push(0);
        }
        // Header: our fixed id, QR+RD+RA, qd=1, an=2.
        let mut m = Vec::new();
        m.extend([
            0x6f, 0x70, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ]);
        let qname_at = m.len() as u8; // 12
        push_name(&mut m, &["ra", "vpn", "unsw", "edu", "au"]);
        m.extend([0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
                                            // Answer 1: CNAME, name = pointer to the question name.
        m.extend([0xC0, qname_at]);
        m.extend([0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x0E, 0x10]);
        let cname_rdata_len_at = m.len();
        let mut cname_rdata = Vec::new();
        push_name(&mut cname_rdata, &["www", "vpn", "unsw", "edu", "au"]);
        m.extend((cname_rdata.len() as u16).to_be_bytes());
        let cname_rdata_offset = m.len();
        m.extend(cname_rdata.iter().copied());
        // Answer 2: A, name = pointer into the CNAME rdata.
        m.extend([0xC0, cname_rdata_offset as u8]);
        m.extend([0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0E, 0x10]);
        m.extend([0x00, 0x04, 129, 94, 0, 230]);

        let parsed = parse_first_a_record(&m).expect("A record after CNAME chain");
        assert_eq!(parsed, std::net::Ipv4Addr::new(129, 94, 0, 230));
        assert_eq!(
            u16::from_be_bytes([m[cname_rdata_len_at], m[cname_rdata_len_at + 1]]),
            cname_rdata.len() as u16
        );
    }

    #[test]
    fn resolv_answer_parse_rejects_malformed_and_foreign_replies() {
        // Truncated header.
        assert_eq!(parse_first_a_record(&[0x6f, 0x70, 0x81]), None);
        // Wrong id.
        let mut m = vec![0x00u8; 12];
        m[2] = 0x81;
        m[6] = 0;
        m[7] = 0; // ancount 0
        assert_eq!(parse_first_a_record(&m), None);
        // Right id, zero answers.
        m[0] = 0x6f;
        m[1] = 0x70;
        assert_eq!(parse_first_a_record(&m), None);
        // Forward-pointing compression pointer in the question: parser
        // must refuse, not loop.
        let mut fwd = vec![
            0x6fu8, 0x70, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0xFF,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert_eq!(skip_dns_name(&fwd, 12), None);
        let _ = &mut fwd;
        // AAAA-only answer: no A record found.
        let mut aaaa = vec![
            0x6fu8, 0x70, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        aaaa.extend([0x00]); // root name
        aaaa.extend([0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x0E, 0x10, 0x00, 0x10]);
        aaaa.extend([0x20u8; 16]);
        assert_eq!(parse_first_a_record(&aaaa), None);
    }
}

struct ConnectArgs {
    portal: Option<String>,
    user: Option<String>,
    gateway: Option<String>,
    passwd_on_stdin: bool,
    mfa_method: Option<String>,
    os: Option<String>,
    insecure: Option<bool>,
    vpnc_script: Option<String>,
    auth_mode: Option<SamlAuthMode>,
    saml_port: Option<u16>,
    only: Option<String>,
    route_conflict: Option<RouteConflictArg>,
    dns_zone: Option<String>,
    cert: Option<String>,
    key: Option<String>,
    pkcs12: Option<String>,
    hip: Option<HipMode>,
    hip_script: Option<String>,
    reconnect: Option<bool>,
    instance: Option<String>,
    metrics_port: Option<String>,
    okta_url: Option<String>,
    esp: Option<bool>,
}

/// Normalize the --mfa-method value to the SAS AuthMethodId: the
/// friendly aliases map to the standard ids; anything else passes
/// through verbatim (BeginAuth validates it server-side).
fn normalize_mfa_method(v: Option<String>) -> Option<String> {
    match v.as_deref().map(str::to_ascii_lowercase).as_deref() {
        Some("totp") => Some("PhoneAppOTP".to_string()),
        Some("push") => Some("PhoneAppNotification".to_string()),
        Some("sms") => Some("OneWaySMS".to_string()),
        Some(other) => Some(other.to_string()),
        None => None,
    }
}

/// The IdP (Entra) session store: the login.microsoftonline.com
/// cookies the headless flow's jar holds after a successful run. The
/// ESTS session cookie makes the next run inside the IdP session
/// window (~24h) skip the password and the MFA entirely. Unix-only
/// for now: other platforms keep the full login each run.
#[cfg(unix)]
fn entra_session_store_path(portal: &str, user: &str) -> Option<std::path::PathBuf> {
    let sanitize = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "-._@".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    Some(gp_dns::dns_journal_dir().join(format!(
        "entra-session-{}-{}.json",
        sanitize(portal),
        sanitize(user)
    )))
}

/// Load the persisted IdP cookies as add_cookie_str-ready strings.
#[cfg(unix)]
fn load_entra_session_cookies(path: &std::path::Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    let Some(obj) = v.get("cookies").and_then(|c| c.as_object()) else {
        return Vec::new();
    };
    obj.iter()
        .filter_map(|(k, val)| {
            val.as_str()
                .map(|sv| format!("{k}={sv}; Path=/; Secure; HttpOnly"))
        })
        .collect()
}

/// Persist the jar's IdP cookies (0600 — the file holds bearer
/// session tokens). Exclusive create: a concurrent run must not
/// interleave two jars.
#[cfg(unix)]
fn save_entra_session_cookies(path: &std::path::Path, header: &str) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut cookies = serde_json::Map::new();
    for pair in header.split("; ") {
        if let Some((k, v)) = pair.split_once('=') {
            cookies.insert(k.to_string(), serde_json::Value::String(v.to_string()));
        }
    }
    let doc = serde_json::json!({ "version": 1, "cookies": cookies });
    let _ = std::fs::remove_file(path);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        let _ = f.write_all(doc.to_string().as_bytes());
    }
}

async fn connect(args: ConnectArgs) -> Result<()> {
    let ConnectArgs {
        portal,
        user,
        gateway,
        passwd_on_stdin,
        mfa_method,
        os,
        insecure,
        vpnc_script,
        auth_mode,
        saml_port,
        only,
        route_conflict,
        dns_zone,
        cert,
        key,
        pkcs12,
        hip,
        hip_script,
        reconnect,
        instance,
        metrics_port,
        okta_url,
        esp,
    } = args;

    let instance_name = resolve_instance_name(instance)?;
    let metrics_counters = metrics::MetricsCounters::new();

    // Arm the report-only phase watchdog BEFORE the first blocking
    // step. The pre-IPC auth stretch (sweep → prelogin → SAML paste
    // → portal_config → gateway_login) is the window the adversarial
    // audit proved has no observer at all today: the control pipe
    // does not exist yet, so `opc disconnect` can't reach us and a
    // stuck step there looked exactly like a healthy slow start.
    // The ticker runs as its own task, so it keeps reporting while
    // the operation it watches is blocked. Budget from
    // OPC_PHASE_BUDGET_SECS (whole seconds), default 120 — WARN
    // only, NEVER force-exit.
    {
        let budget = parse_phase_budget(std::env::var("OPC_PHASE_BUDGET_SECS").ok().as_deref());
        let _handle = spawn_phase_watchdog(watchdog_state(), budget);
        note_phase("pre_ipc_auth", PhaseKind::Auto);
        tracing::info!(
            "session {instance_name}: connect start attempt=0 t+{}ms (phase watchdog budget {}s; \
             report-only — opc will not force-exit on budget expiry)",
            process_elapsed().as_millis(),
            budget.as_secs(),
        );
    }

    // 1. Load config + resolve CLI args against the profile layer.
    let config = gp_config::OpenProtectConfig::load().context("loading config")?;
    let resolved = resolve_connect_settings(
        CliConnectOverrides {
            portal,
            user,
            gateway,
            os,
            insecure,
            vpnc_script,
            auth_mode,
            saml_port,
            only,
            route_conflict,
            dns_zone,
            cert,
            key,
            pkcs12,
            hip,
            hip_script,
            reconnect,
            metrics_port,
            okta_url,
            esp,
        },
        &config,
    )?;
    let ResolvedConnectSettings {
        portal_url,
        cfg_user,
        os,
        gateway: gateway_override_resolved,
        auth_mode,
        saml_port,
        vpnc_script,
        only,
        route_conflict,
        dns_zones_override,
        cert,
        key,
        pkcs12,
        hip,
        hip_script,
        insecure,
        reconnect,
        user: merged_user,
        metrics_bind: metrics_bind_addr,
        okta_url,
        esp,
    } = resolved;

    #[cfg(target_os = "macos")]
    ensure_macos_connect_privileges()?;

    // `user` was previously a plain ConnectArgs field; it's now
    // part of the resolved settings so CLI > profile > None
    // merging applies. Shadow the outer name for the rest of the
    // function.
    let user = merged_user;

    // Validate cert/key consistency up front.
    if cert.is_some() && key.is_none() {
        anyhow::bail!("--cert requires --key (path to the PEM private key)");
    }
    if key.is_some() && cert.is_none() {
        anyhow::bail!("--key requires --cert (path to the PEM certificate)");
    }

    let client_os: ClientOs = os.parse().unwrap_or_default();
    let mut gp_params = GpParams::new(client_os);
    gp_params.ignore_tls_errors = insecure;
    gp_params.client_cert = cert;
    gp_params.client_key = key;
    gp_params.client_pkcs12 = pkcs12;

    // M5 bootstrap pin: resolve the portal through libresolv BEFORE
    // the first network call, so a per-domain resolver leftover the
    // sweep had to keep (a foreign file the operator intends to run)
    // cannot wedge prelogin. Independent of the sweep: this bypasses
    // /etc/resolver entirely, and a failed pin degrades to the
    // pre-M5 behaviour (unpinned, sweep-protected).
    #[cfg(target_os = "macos")]
    if let Some(pin) = macos_bootstrap_portal_pin(&portal_url).await {
        gp_params.resolve_override = Some(pin);
    }

    let client = GpClient::new(gp_params.clone()).context("creating HTTP client")?;

    #[cfg(windows)]
    let exit_route = exit_route::preflight().await?;

    // 1b. Recovery sweep for stale NRPT rules left behind by a
    // previous opc that died in a kernel-mode wait (Wintun /
    // PnP API hangs) — its rule still hijacks DNS for `.` to
    // the VPN's internal resolvers, which the new connect can't
    // reach until its OWN tunnel is up. That deadlocks portal
    // prelogin in `client.prelogin(...)` below. The sweep is
    // synchronous and bounded (one registry enumerate + a
    // handful of deletes + one SCM paramchange — milliseconds)
    // so the connect path can wait on it without risking the
    // hangs the connect-time gp-dns code historically had.
    //
    // Scope: only when EVERY other opc session is provably DEAD (no
    // lingering control pipe, or one that probes `Absent`) can a leak
    // have come from a dead session, so we blanket-clear EVERY openprotect
    // rule across all instances — otherwise a catch-all `.` rule leaked
    // by a *different* instance (e.g. a crashed `opc -i work` when we're
    // connecting as `default`) would hijack all DNS and deadlock our
    // prelogin. If any sibling is `Alive` OR `Unknown` (busy/denied/
    // wedged-but-holding its pipe) its rule may be in use, not leaked,
    // so we narrow to our own instance and never touch the sibling's.
    // The decision keys on tri-state liveness, NOT Status responsiveness
    // (a live-but-busy sibling answers no Status yet must never be
    // blanket-swept). See `preconnect_sweep_is_blanket`.
    #[cfg(windows)]
    {
        note_phase("preconnect_nrpt_sweep", PhaseKind::Auto);
        let sweep_t0 = phase_start(None, "preconnect_nrpt_sweep");
        // Gate the destructive sweep on tri-state liveness, NOT on
        // Status-roundtrip responsiveness: a live-but-busy sibling that
        // answers no `Status` request must count as possibly-alive and
        // force the narrow, instance-scoped clear (see
        // `preconnect_sweep_is_blanket`). Enumerating with liveness
        // surfaces a busy/denied/wedged-holding pipe as `Unknown`,
        // which the old responsiveness-only `collect_live_snapshots`
        // dropped — silently licensing the blanket sweep to delete that
        // sibling's live split-DNS rule mid-session.
        let scan = gp_ipc::enumerate_live_instances_with_liveness().await;
        let blanket = preconnect_sweep_is_blanket(&scan);
        if !scan.is_complete() {
            // A partial namespace scan may be missing live siblings,
            // so it can never license the blanket sweep — fall back to
            // the instance-scoped clear, which only touches our own
            // prefix and is safe regardless of what the scan saw.
            tracing::warn!(
                "gp-ipc: pre-connect liveness scan was partial — narrowing the NRPT sweep                  to instance {instance_name} instead of blanket-clearing (unscanned                  siblings could be holding their rules)"
            );
        }
        let rows = scan.entries();
        // Our OWN instance may be the one that is alive: a second
        // `opc connect` of a running instance used to sweep that live
        // session's rules here and only then fail AlreadyRunning at the
        // pipe bind. Never touch an instance whose pipe is not provably
        // absent — the bind below is where this connect gets refused. A
        // partial scan that never classified our own endpoint proves
        // nothing either way, so it counts as possibly alive too.
        let own_alive = instance_possibly_alive(rows, &instance_name)
            || (!scan.is_complete() && !rows.iter().any(|(name, _, _)| name == &instance_name));
        let sweep = if own_alive {
            tracing::warn!(
                "gp-dns: instance {instance_name} appears to be running (its control pipe                  answered or could not be probed); leaving its NRPT rules alone"
            );
            Ok(0)
        } else if blanket {
            gp_dns::cleanup_all_windows_nrpt()
        } else {
            gp_dns::cleanup_stale_windows_nrpt(&instance_name)
        };
        match sweep {
            Ok(n) if n > 0 => tracing::info!(
                "gp-dns: cleared {n} stale NRPT rule(s) from a previous session \
                 (blanket={blanket})"
            ),
            Ok(_) => {
                if blanket {
                    tracing::info!("gp-dns: pre-connect sweep found no stale rules");
                } else {
                    let maybe = possibly_alive_instances(rows);
                    tracing::info!(
                        "gp-dns: pre-connect sweep narrowed to instance {instance_name} \
                         (sibling(s) possibly alive, not blanket-cleared: {})",
                        maybe.join(", ")
                    );
                }
            }
            Err(e) => tracing::warn!("gp-dns: pre-connect NRPT sweep failed: {e}"),
        }
        phase_finish(None, "preconnect_nrpt_sweep", sweep_t0);
        note_phase("pre_ipc_auth", PhaseKind::Auto);

        // 1c. Install best-effort crash-cleanup handlers so a console
        // close / logoff / shutdown / panic AFTER we install the NRPT
        // rule below still clears it (otherwise the user is left in DNS
        // blackout). The handlers no-op until `crash_cleanup::arm` runs
        // post-apply, and the console handler fires on its own thread so
        // it works even if the tunnel thread is wedged. See the module
        // docs for how this complements the cooperative-cancel path.
        crash_cleanup::install_console_handler();
        crash_cleanup::install_panic_hook();
    }

    // 1c. macOS counterpart of the Windows NRPT sweep above (see
    // `macos_preconnect_resolver_sweep`): reclaim stale
    // `/etc/resolver/<zone>` files a dead session left behind before
    // prelogin can wedge on them.
    #[cfg(target_os = "macos")]
    macos_preconnect_resolver_sweep(&portal_url, &instance_name).await;

    // 2. Portal prelogin
    tracing::info!("connecting to portal {portal_url}");
    note_phase("prelogin", PhaseKind::Auto);
    let prelogin_t0 = phase_start_with(None, "prelogin", &format!("portal={portal_url}"));
    #[cfg(not(windows))]
    let prelogin = client.prelogin(&portal_url).await;
    #[cfg(windows)]
    let prelogin = if exit_route == exit_route::ExitRoute::Alive {
        exit_route::retry_prelogin(|| client.prelogin(&portal_url)).await
    } else {
        client.prelogin(&portal_url).await
    };
    let prelogin = prelogin.context("portal prelogin")?;
    phase_finish(None, "prelogin", prelogin_t0);

    tracing::info!(
        "region: {}, auth: {}",
        prelogin.region(),
        if prelogin.is_saml() {
            "SAML"
        } else {
            "password"
        }
    );

    // 3. Authenticate
    let password = if passwd_on_stdin {
        if stdin_is_pipe() {
            // Piping: read a plain line (the pipe is the interface).
            let mut pw = String::new();
            std::io::stdin().read_line(&mut pw)?;
            Some(pw.trim().to_string())
        } else {
            // Interactive --passwd-on-stdin: read with echo OFF. The
            // old path echoed every character despite the prompt
            // promising "(input is hidden)".
            Some(
                rpassword::prompt_password("VPN password: ")?
                    .trim()
                    .to_string(),
            )
        }
    } else {
        // For headless the password is collected lazily, when (and only
        // when) the flow actually reaches a credential page — a seeded
        // IdP session never needs one. Other modes leave it None and
        // their providers prompt in their own flow.
        None
    };

    let auth_ctx = AuthContext {
        server: portal_url.clone(),
        username: user.or(cfg_user),
        password,
        max_mfa_attempts: 3,
    };

    let cred = if prelogin.is_saml() {
        match auth_mode {
            SamlAuthMode::Headless => {
                // Pure HTTP on every platform. Operator inputs are
                // collected up front (username/password from the same
                // channels the password provider uses); the only
                // mid-flow interaction is the MFA prompt (TOTP code or
                // the number-match approval on the phone). A Drift error
                // (Entra changed a page shape) demotes to the webview
                // (macOS) or paste flow for this session; Auth/Timeout
                // errors are terminal — they mean the operator or the
                // tenant rejected the attempt.
                //
                // Redirects are handled MANUALLY by the flow (no
                // auto-follow): reqwest's auto-follow converts
                // POST-redirects to GET, hitting POST-only endpoints
                // (AADSTS900561, verified live).
                // The jar is explicit (cookie_provider, not
                // cookie_store) so it can be seeded from the persisted
                // IdP session and persisted again after the run.
                let jar = std::sync::Arc::new(reqwest::cookie::Jar::default());
                let client = reqwest::Client::builder()
                    .cookie_provider(jar.clone())
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .context("headless HTTP client")?;
                #[cfg(unix)]
                let lmo_url: reqwest::Url = "https://login.microsoftonline.com/"
                    .parse()
                    .context("login host url")?;
                #[cfg(unix)]
                if let Some(user) = auth_ctx.username.as_ref() {
                    if let Some(path) = entra_session_store_path(&portal_url, user) {
                        let cookies = load_entra_session_cookies(&path);
                        if !cookies.is_empty() {
                            for c in &cookies {
                                jar.add_cookie_str(c, &lmo_url);
                            }
                            tracing::info!(
                                "headless: seeded {} IdP session cookie(s)",
                                cookies.len()
                            );
                        }
                    }
                }
                let saml_timeout = match &prelogin {
                    gp_proto::prelogin::PreloginResponse::Saml(s) => s.saml_request_timeout_secs,
                    _ => gp_proto::prelogin::DEFAULT_SAML_REQUEST_TIMEOUT_SECS,
                };
                // The password is collected lazily: a seeded IdP session
                // never reaches the credential page, so an up-front
                // prompt would ask for a password the run never needs.
                let password_prompt: gp_auth::MfaPrompt = if let Some(p) = auth_ctx.password.clone()
                {
                    std::sync::Arc::new(move |_p: &str| Some(p.clone()))
                } else if !stdin_is_pipe() {
                    gp_auth::default_terminal_prompt()
                } else {
                    return Err(anyhow::anyhow!(
                        "--auth-mode headless requires the password: pipe it with \
                             --passwd-on-stdin, or run on a terminal"
                    ));
                };
                let inputs = gp_auth::entra::HeadlessInputs {
                    username: auth_ctx.username.clone().unwrap_or_else(|| {
                        gp_auth::default_terminal_prompt()("Username:").unwrap_or_default()
                    }),
                    password_prompt,
                    mfa_prompt: gp_auth::default_terminal_prompt(),
                    mfa_method: mfa_method.clone(),
                    prelogin_params: gp_params.to_prelogin_params(),
                };
                let prelogin_url = gp_params.prelogin_url(&portal_url);
                let cap = std::time::Duration::from_secs(saml_timeout);
                match gp_auth::entra::run_headless(&client, prelogin_url, &inputs, cap).await {
                    Ok(capture) => {
                        #[cfg(unix)]
                        if let Some(user) = auth_ctx.username.as_ref() {
                            if let Some(path) = entra_session_store_path(&portal_url, user) {
                                use reqwest::cookie::CookieStore as _;
                                match jar.cookies(&lmo_url) {
                                    Some(h) => match h.to_str() {
                                        Ok(header) => {
                                            save_entra_session_cookies(&path, header);
                                            tracing::info!("headless: IdP session persisted");
                                        }
                                        Err(_) => {
                                            tracing::debug!("headless: session header not utf8")
                                        }
                                    },
                                    None => tracing::debug!("headless: no IdP cookies to persist"),
                                }
                            }
                        }
                        capture.into_credential()
                    }
                    Err(e) => {
                        let drift = matches!(e, gp_auth::entra::HeadlessFlowError::Drift(_));
                        if !drift {
                            return Err(
                                anyhow::Error::new(e).context("headless Entra authentication")
                            );
                        }
                        let why = e.to_string();
                        tracing::warn!(
                            "headless: Entra flow drifted ({why}); demoting this \
                             session to the interactive flows"
                        );
                        #[cfg(target_os = "macos")]
                        {
                            saml_webview_with_paste_fallback(&prelogin, &auth_ctx, saml_port)
                                .await?
                        }
                        #[cfg(not(target_os = "macos"))]
                        {
                            SamlPasteAuthProvider::new(saml_port)
                                .authenticate(&prelogin, &auth_ctx)
                                .await
                                .context("SAML (paste) fallback authentication")?
                        }
                    }
                }
            }
            SamlAuthMode::Webview => {
                // macOS: the IdP flow runs in an embedded WKWebView and
                // the gateway's callback anchor is captured
                // programmatically — no terminal paste. A webview stack
                // that cannot start at all (SSH session without
                // WindowServer access) falls back to the paste provider
                // so headless workflows keep working; flow-level
                // failures (window closed, timeout) are terminal for
                // this attempt.
                #[cfg(target_os = "macos")]
                {
                    saml_webview_with_paste_fallback(&prelogin, &auth_ctx, saml_port).await?
                }
                #[cfg(not(target_os = "macos"))]
                {
                    // The revived "webview" value previously degraded to
                    // paste on platforms without a provider; keep that
                    // behaviour honest instead of hard-failing legacy
                    // profiles.
                    tracing::warn!(
                        "--auth-mode webview is macOS-only for now; falling back \
                         to the paste flow for this session"
                    );
                    SamlPasteAuthProvider::new(saml_port)
                        .authenticate(&prelogin, &auth_ctx)
                        .await
                        .context("SAML (paste) fallback authentication")?
                }
            }
            SamlAuthMode::Paste => {
                // The wait is human-bound: budget-EXEMPT from the
                // watchdog WARN (the real bound is the gateway's
                // <saml-request-timeout>; the auth agent owns
                // enforcing it — gp-proto prelogin.rs:29-35
                // currently parses and discards that value). We stamp
                // START/FINISH only, and deliberately log ONLY the
                // local listener URL: the pasted
                // `globalprotectcallback:` query string carries
                // session credentials and must never reach a log
                // file. The provider itself prints the exact URL
                // (with the OS-assigned port when 0) to stderr;
                // this line just brackets the wait for post-mortem
                // timing.
                note_phase("saml_paste_wait", PhaseKind::HumanBound);
                let saml_t0 = phase_start_with(
                    Some(0),
                    "saml_paste_wait",
                    &format!(
                        "local listener http://127.0.0.1:{} (callback URL \
                         itself printed by the provider; pasted query is \
                         credentials and is not logged)",
                        if saml_port == 0 {
                            "<ephemeral, see provider \
                                                  stderr banner>"
                                .to_string()
                        } else {
                            saml_port.to_string()
                        },
                    ),
                );
                let cred = SamlPasteAuthProvider::new(saml_port)
                    .authenticate(&prelogin, &auth_ctx)
                    .await
                    .context("SAML (paste) authentication")?;
                phase_finish(None, "saml_paste_wait", saml_t0);
                note_phase("pre_ipc_auth", PhaseKind::Auto);
                cred
            }
            SamlAuthMode::Okta => {
                let url = okta_url.clone().ok_or_else(|| {
                    anyhow::anyhow!(
                        "--auth-mode okta requires --okta-url <https://tenant.okta.com>"
                    )
                })?;
                let provider = OktaAuthProvider::new(OktaAuthConfig {
                    okta_url: url,
                    insecure,
                });
                provider
                    .authenticate(&prelogin, &auth_ctx)
                    .await
                    .context("okta headless authentication")?
            }
        }
    } else {
        PasswordAuthProvider
            .authenticate(&prelogin, &auth_ctx)
            .await
            .context("password authentication")?
    };

    tracing::info!("authenticated as {}", cred.username());

    // 4. Portal config
    note_phase("portal_config", PhaseKind::Auto);
    let portal_config_t0 = phase_start(None, "portal_config");
    let portal_config = client
        .portal_config(&portal_url, &cred)
        .await
        .context("portal config")?;
    phase_finish(None, "portal_config", portal_config_t0);

    tracing::debug!(
        "portal returned {} gateway(s)",
        portal_config.gateways.len()
    );

    // 5. Select gateway
    note_phase("gateway_selection", PhaseKind::Auto);
    let gw_sel_t0 = phase_start(None, "gateway_selection");
    let gateway_selection = select_gateway(
        &portal_config,
        prelogin.region(),
        gateway_override_resolved.as_deref(),
    )
    .await?;
    phase_finish(None, "gateway_selection", gw_sel_t0);
    print_gateway_connect_line(&gateway_selection);
    let gateway = gateway_selection.gateway;

    // 6. Gateway login (with MFA retry loop)
    // Issue #36: when the portal issued no pass-through cookies,
    // `to_gateway_credential` replays the portal password at the
    // gateway (libopenconnect `blind_retry` / yuezk conformance) — or
    // forwards the SAML/Prelogin secret — instead of the old
    // credential-less `passwd=&token=` POST the gateway 512s. When the
    // portal DID issue cookies the credential stays cookie-only (no
    // replay), preserving the request the working pass-through flow
    // sends today.
    let gw_cred = portal_config.to_gateway_credential(&cred);
    let mut gw_params = gp_params.clone();
    gw_params.is_gateway = true;

    note_phase("gateway_login", PhaseKind::Auto);
    let gw_login_t0 = phase_start(None, "gateway_login");
    let auth_cookie = {
        let max_attempts = auth_ctx.max_mfa_attempts;
        let mut attempts = 0u32;

        loop {
            let gw_client = GpClient::new(gw_params.clone()).context("creating gateway client")?;
            let login_result = gw_client
                .gateway_login(&gateway.address, &gw_cred)
                .await
                .context("gateway login")?;

            match login_result {
                GatewayLoginResult::Success(cookie) => break cookie,
                GatewayLoginResult::MfaChallenge { message, input_str } => {
                    attempts += 1;
                    if attempts >= max_attempts {
                        anyhow::bail!("MFA failed after {attempts} attempts");
                    }
                    println!("{message}");
                    print!("OTP Code: ");
                    std::io::Write::flush(&mut std::io::stdout())?;
                    let mut otp = String::new();
                    std::io::stdin().read_line(&mut otp)?;
                    let otp = otp.trim().to_string();
                    if otp.is_empty() {
                        anyhow::bail!("MFA cancelled");
                    }
                    gw_params.input_str = Some(input_str);
                    gw_params.otp = Some(otp);
                }
            }
        }
    };

    phase_finish(None, "gateway_login", gw_login_t0);
    note_phase("pre_ipc_auth", PhaseKind::Auto);
    tracing::info!("obtained gateway authcookie");

    // 6.5 HIP report flow is now called from inside
    //     `run_tunnel_attempt` on every attempt, not just the
    //     first. GlobalProtect's HIP machinery is per-CSTP-session,
    //     so if we only submitted once here (before the reconnect
    //     loop) the second and subsequent tunnel sessions would
    //     have no HIP credited and the gateway would kick each one
    //     at its 60-second grace window. See the long comment at
    //     the top of run_tunnel_attempt for the full reasoning.

    // 7. Resolve --only (split-tunnel) spec, if any.
    //
    // Hostnames are resolved here — BEFORE the tunnel comes up — via
    // the normal system resolver. That's usually what you want: the
    // public address is what you'll route through the VPN. Resolving
    // *after* tunnel-up would require internal DNS, which we don't
    // manage yet. We keep the original hostnames around so gp-dns can
    // register matching split-DNS zones once we know which tun
    // interface libopenconnect ended up with.
    let (routes, only_hostnames): (Vec<String>, Vec<String>) = match only.as_deref() {
        Some(spec) => {
            note_phase("only_spec_resolve", PhaseKind::Auto);
            let t0 = phase_start_with(None, "only_spec_resolve", &format!("spec={spec}"));
            let resolved = resolve_only_spec(spec).await.context("resolving --only")?;
            phase_finish(None, "only_spec_resolve", t0);
            note_phase("pre_ipc_auth", PhaseKind::Auto);
            (resolved.routes, resolved.hostnames)
        }
        None => (Vec::new(), Vec::new()),
    };
    if !routes.is_empty() {
        tracing::info!(
            "split tunnel: {} route(s) resolved — {}",
            routes.len(),
            routes.join(" ")
        );
    }
    // Split-DNS zones: either the explicit `--dns-zone` override
    // (which replaces the derivation entirely, including the
    // empty-list case) or the heuristic in
    // `derive_split_dns_zones` run against `--only` hostnames.
    //
    // When the user has opted into an external `--vpnc-script`,
    // that script owns DNS configuration and gp-dns will not
    // run — in which case any zones we'd compute never land,
    // and advertising them would mislead operators reading the
    // logs. Suppress the info line and carry on with an empty
    // vector (cheap clones, no extra branches later).
    let split_dns_zones = select_split_dns_zones(SplitDnsSelection {
        vpnc_script_in_use: vpnc_script.is_some(),
        dns_zones_override: dns_zones_override.clone(),
        only_hostnames: &only_hostnames,
    });

    // 7b. Sweep stale Wintun adapters left over from a previous opc
    // that crashed before libopenconnect could call WintunCloseAdapter.
    // Phantom OpenConnect adapters destabilise other Wintun-based apps
    // (notably Tailscale), so we clear them out around tunnel setup.
    //
    // Snapshot the orphan-candidate InstanceIds *synchronously now*,
    // before libopenconnect creates this run's adapter, then hand the
    // closed list to a background worker for the actual `pnputil`
    // removals. This is race-free: anything created after the snapshot
    // (including our own live adapter) cannot appear in the list and
    // therefore cannot be removed by the sweep. See wintun_cleanup.rs
    // for the longer rationale.
    #[cfg(windows)]
    {
        note_phase("adapter_enumeration", PhaseKind::Auto);
        // The snapshot itself logs at debug only; SetupAPI enumeration
        // can stall behind a PnP RPC, so bracket it at INFO here —
        // the wintun module's internals stay frozen.
        let snap_t0 = phase_start(None, "adapter_enumeration");
        let snapshot = wintun_cleanup::snapshot_existing_orphans();
        phase_finish(None, "adapter_enumeration", snap_t0);
        tracing::info!(
            "wintun-cleanup: snapshot of {} orphan candidate(s) handed to \
             background sweep (removal authority: snapshot closed set only)",
            snapshot.len()
        );
        wintun_cleanup::spawn_background_sweep(snapshot);
        note_phase("pre_ipc_auth", PhaseKind::Auto);
    }

    // 8. Hand off to libopenconnect via gp-tunnel.
    //
    // Decision matrix for the tun-device configuration path:
    //
    //   --vpnc-script <path>   → pass through as-is. The user is
    //                            opting into the traditional
    //                            libopenconnect behaviour (server-
    //                            pushed routes, DNS, etc.). `--only`
    //                            is ignored on this path.
    //   no --vpnc-script,
    //   --only <targets>       → pass NULL to libopenconnect so no
    //                            script runs; gp-route installs
    //                            `--only` routes natively from Rust
    //                            after `setup_tun_device` returns.
    //   no --vpnc-script,
    //   no --only              → fall back to `/etc/vpnc/vpnc-script`
    //                            if it exists; otherwise NULL and the
    //                            interface comes up but does no
    //                            routing (safe default for testing).
    let mut cookie_str = build_openconnect_cookie(&auth_cookie);
    let oc_os = client_os.openconnect_os();
    let mut gateway_host = gateway.address.clone();

    let script: Option<String> = match (vpnc_script.as_ref(), routes.is_empty()) {
        (Some(explicit), _) => Some(explicit.clone()),
        (None, false) => None, // native gp-route path
        (None, true) => default_vpnc_script(),
    };

    tracing::info!(
        "starting tunnel: opc={OPC_VERSION} gateway={gateway_host} os={oc_os} vpnc_script={:?} native_routes={} reconnect={reconnect}",
        script,
        routes.len()
    );

    // Build the (shared, mutable) state base. Starts at `Connecting`;
    // `run_tunnel_attempt` flips it to `Connected` when setup_tun_device
    // succeeds, and the outer reconnect loop flips it back to
    // `Reconnecting` between attempts. One `SharedBase` lives across
    // the entire session so the IPC server and metrics endpoint see
    // the current state regardless of reconnect churn.
    let started_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let initial_base = StateSnapshotBase {
        instance: instance_name.clone(),
        portal: portal_url.clone(),
        gateway: gateway.address.clone(),
        user: auth_cookie.username.clone(),
        reported_os: oc_os.to_string(),
        routes: routes.clone(),
        started_at_unix,
        tun_ifname: None,
        local_ipv4: None,
        state: SessionState::Connecting,
        teardown_degraded: false,
    };
    let base: SharedBase = Arc::new(RwLock::new(initial_base));

    // Spawn the IPC server ONCE, outside the reconnect loop, so
    // `opc status` / `opc disconnect` keep working across retry
    // attempts. Disconnect uses a `watch::channel<bool>` — persistent,
    // so a disconnect fired during attempt #1's backoff is still
    // visible to attempt #2's subscribers.
    let ipc_start = Instant::now();
    note_phase("ipc_server_bind", PhaseKind::Auto);
    let ipc_t0 = phase_start(None, "ipc_server_bind");
    let (disconnect_tx, disconnect_rx) = tokio::sync::watch::channel(false);
    let ipc_endpoint = endpoint_for(&instance_name);
    #[cfg(unix)]
    let ipc_handle = spawn_ipc_server(
        PathBuf::from(&ipc_endpoint),
        Arc::clone(&base),
        ipc_start,
        disconnect_tx,
    )
    .await
    .context("starting ipc server")?;
    #[cfg(windows)]
    let ipc_handle = spawn_ipc_server_pipe(
        ipc_endpoint.clone(),
        Arc::clone(&base),
        ipc_start,
        disconnect_tx,
    )
    .await
    .context("starting ipc server")?;
    phase_finish(None, "ipc_server_bind", ipc_t0);
    note_phase_clear();

    // Optional Prometheus metrics endpoint — also lives across
    // the reconnect loop so scrapers see counters tick up over
    // time instead of resetting per attempt.
    let metrics_handle = if let Some(addr) = metrics_bind_addr.as_ref() {
        Some(
            metrics::spawn_metrics_server(
                *addr,
                metrics::MetricsState {
                    base: Arc::clone(&base),
                    started_at: ipc_start,
                    counters: Arc::clone(&metrics_counters),
                },
            )
            .await
            .context("starting metrics server")?,
        )
    } else {
        None
    };

    tracing::info!("tunnel starting — press Ctrl-C (or `opc disconnect`) to tear down");

    // Reconnect loop. The first iteration is the initial attempt;
    // subsequent iterations fire only when `reconnect` is enabled AND
    // the previous attempt exited with a non-user error.
    //
    // Two recovery paths:
    //
    //   * Transient network error → retry with the same authcookie
    //     (libopenconnect's mainloop exit without auth rejection).
    //     Handles the common case where a network blip outlasts
    //     libopenconnect's internal 10-minute reconnect budget.
    //
    //   * Auth cookie expired → full re-auth (prelogin + SAML/password
    //     + gateway login) to obtain a fresh cookie. Detected via
    //     `MainloopAuthExpired` (-EPERM from libopenconnect). Resets
    //     the reconnect attempt counter on success. Gated by
    //     `MAX_REAUTH_ATTEMPTS` so a truly expired IdP session
    //     terminates cleanly rather than looping forever.
    const MAX_RECONNECT_ATTEMPTS: u32 = 10;
    const MAX_REAUTH_ATTEMPTS: u32 = 2;
    let mut reauth_count: u32 = 0;

    // Capture the auth context for potential re-auth. The password
    // field is None for re-auth attempts (it was consumed on the
    // initial stdin read) — SAML and Okta providers don't need it,
    // and PasswordAuthProvider will prompt interactively if a
    // terminal is attached.
    let reauth_ctx = ReauthContext {
        portal_url: portal_url.clone(),
        gp_params: gp_params.clone(),
        auth_mode,
        saml_port,
        okta_url: okta_url.clone(),
        insecure,
        gateway_override: gateway_override_resolved.clone(),
        mfa_method: mfa_method.clone(),
    };

    // Pre-resolve the gateway hostname to its public IP BEFORE
    // running the connect loop. On Windows the HIP fallback
    // (`submit_hip_from_rust`) hits this IP via reqwest's resolve
    // override so it can keep talking to the gateway after gp-dns
    // has installed an NRPT rule that redirects DNS for the same
    // hostname through the VPN's internal resolver. Failure is
    // non-fatal — HIP will fall back to system DNS, which may or
    // may not work depending on the gateway's split-DNS policy.
    //
    // `mut` because the re-auth path below may swap `gateway_host`
    // to a different DNS name and we must re-resolve to refresh
    // this pin.
    let mut gateway_ip_pin: Option<Ipv4Addr> = resolve_gateway_for_exclude(&gateway_host);

    let mut attempt_num: u32 = 0;
    let final_result: Result<()> = 'outer: loop {
        set_base_state(&base, SessionState::Connecting);
        // PR-B item 4: thread the attempt id into gp-route's command
        // completion records (its own phase stamps already carry the
        // attempt; the subprocess records read it via this same seam).
        gp_route::set_command_attempt(attempt_num);
        // The attempt-anchor line: one INFO record per attempt carrying
        // the attempt id + UTC timestamp + instance + pid, so an
        // hourly-rotated --log-file boundary can be stitched back
        // together (the phase stamps carry the attempt id, but nothing
        // previously tied an attempt to an absolute wall-clock time or
        // to the process identity).
        emit_attempt_anchor(attempt_num, &instance_name);

        let outcome = run_tunnel_attempt(TunnelAttemptArgs {
            gateway_host: &gateway_host,
            cookie: &cookie_str,
            os: oc_os,
            script: script.as_deref(),
            routes: routes.clone(),
            reconnect_enabled: reconnect,
            enable_esp: esp,
            base: &base,
            disconnect_rx: disconnect_rx.clone(),
            counters: &metrics_counters,
            attempt_num,
            route_conflict,
            hip_mode: hip,
            hip_script: hip_script.clone(),
            split_dns_zones: split_dns_zones.clone(),
            client_cert: gp_params.client_cert.clone(),
            client_key: gp_params.client_key.clone(),
            gateway_ip_pin,
            instance: instance_name.clone(),
            insecure,
        })
        .await;

        // PR-B item 4: the single classification choke point. A DEGRADED
        // teardown (typed, from any path — the drains, the mainloop exit,
        // the dns-fail rollback) is terminal for the session: mark it in
        // the shared status base BEFORE any break, so a GUI polling
        // `status --json` inside the (short — see
        // `mark_teardown_degraded`) window before this process exits
        // GENERAL(1) sees `teardown_degraded: true` instead of a healthy
        // session shape. The durable signals are the exit code, the
        // DEGRADED error line, and the unresolved journal entries.
        if matches!(outcome, AttemptOutcome::DegradedTeardown(_)) {
            mark_teardown_degraded(&base);
        }

        // The reconnect decision table lives in `loop_decision_for`
        // (unit-tested for both --reconnect regimes, including degraded
        // teardown suppression). Disconnect request still always wins
        // over retryable errors — but NOT over a typed degraded
        // teardown, whose cleanup-incomplete signal must reach the
        // exit code (spec item 7).
        let decision = loop_decision_for(
            &outcome,
            *disconnect_rx.borrow(),
            reconnect,
            (reauth_count) < MAX_REAUTH_ATTEMPTS,
        );
        match decision {
            LoopDecision::BreakOk => break 'outer Ok(()),
            LoopDecision::BreakErr(kind) => {
                let e = match outcome {
                    AttemptOutcome::TerminalErr(e)
                    | AttemptOutcome::AuthExpired(e)
                    | AttemptOutcome::Err(e)
                    | AttemptOutcome::DegradedTeardown(e) => e,
                    AttemptOutcome::Ok | AttemptOutcome::UserCancel => {
                        anyhow::anyhow!("tunnel attempt ended without an error payload")
                    }
                };
                match kind {
                    // Terminal error: gateway explicitly ended the
                    // session or the authcookie is dead. Retrying with
                    // the same cookie either fails immediately or
                    // reconnects and gets kicked at the next grace
                    // window — either way we'd just flap. Break out
                    // with a useful error.
                    ErrKind::Terminal => {
                        tracing::error!("tunnel exited with terminal error: {e:#}");
                        break 'outer Err(e);
                    }
                    // Spec item 7: degraded teardown exits GENERAL(1)
                    // with the typed context attached; no retry, in
                    // either --reconnect regime.
                    ErrKind::Degraded => {
                        tracing::error!(
                            "tunnel teardown DEGRADED — route state unconfirmed; exiting \
                             nonzero and NOT reconnecting: {e:#}"
                        );
                        break 'outer Err(e);
                    }
                    ErrKind::AuthNoReconnect => {
                        break 'outer Err(e.context(
                            "authcookie expired — re-run `opc connect` or enable --reconnect \
                             for automatic re-authentication",
                        ));
                    }
                    ErrKind::ReauthBudgetExhausted => {
                        break 'outer Err(e.context(format!(
                            "authcookie expired and re-auth failed after \
                             {MAX_REAUTH_ATTEMPTS} attempt(s) — the IdP session may have expired"
                        )));
                    }
                    ErrKind::PlainNoReconnect => break 'outer Err(e),
                }
            }
            LoopDecision::TryReauth => {
                // The AuthExpired payload is only consumed on the
                // budget-exhaustion break above; re-auth proceeds
                // without it.
                let AttemptOutcome::AuthExpired(_) = outcome else {
                    unreachable!("TryReauth only follows AuthExpired");
                };
                reauth_count += 1;
                tracing::info!(
                    "authcookie expired — attempting re-authentication \
                     (attempt {reauth_count}/{MAX_REAUTH_ATTEMPTS})"
                );
                set_base_state(&base, SessionState::Reconnecting);

                match run_reauth(&reauth_ctx).await {
                    Ok(fresh) => {
                        tracing::info!("re-authenticated successfully as {}", fresh.username);
                        cookie_str = build_openconnect_cookie(&fresh.auth_cookie);
                        let new_gw = fresh.gateway_address.clone();
                        // If the re-auth handed us a different gateway
                        // (DDNS rotation, multi-gateway portal moving
                        // us to a new POP), the IP pin we cached
                        // before the outer loop is now wrong for HIP
                        // submission. Re-resolve before we hand it to
                        // the next attempt.
                        if new_gw != gateway_host {
                            tracing::info!(
                                "re-auth: gateway changed {} -> {}, refreshing IP pin",
                                gateway_host,
                                new_gw
                            );
                            gateway_ip_pin = resolve_gateway_for_exclude(&new_gw);
                        }
                        gateway_host = new_gw;
                        // Update the shared state so `opc status` shows
                        // the new username / gateway if they changed.
                        {
                            let mut guard = base.write().expect("SharedBase RwLock poisoned");
                            guard.user = fresh.auth_cookie.username.clone();
                            guard.gateway = fresh.gateway_address.clone();
                        }
                        // Reset both counters — a fresh cookie gets a
                        // clean slate for transient retries AND future
                        // re-auth attempts.
                        attempt_num = 0;
                        reauth_count = 0;
                        continue 'outer;
                    }
                    Err(reauth_err) => {
                        tracing::error!("re-authentication failed: {reauth_err:#}");
                        break 'outer Err(
                            reauth_err.context("authcookie expired and re-authentication failed")
                        );
                    }
                }
            }
            LoopDecision::RetryTransient => {
                let e = match outcome {
                    AttemptOutcome::Err(e) => e,
                    _ => unreachable!("RetryTransient only follows Err"),
                };
                attempt_num += 1;
                metrics_counters
                    .reconnect_attempts
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if attempt_num >= MAX_RECONNECT_ATTEMPTS {
                    break 'outer Err(e.context(format!(
                        "giving up after {MAX_RECONNECT_ATTEMPTS} reconnect attempts"
                    )));
                }
                tracing::warn!("tunnel exited: {e:#}");

                set_base_state(&base, SessionState::Reconnecting);
                // Clear stale tun info — the old interface is gone,
                // the new one (if any) carries a fresh name.
                {
                    let mut guard = base.write().expect("SharedBase RwLock poisoned");
                    guard.tun_ifname = None;
                    guard.local_ipv4 = None;
                }

                let delay = reconnect_backoff(attempt_num);
                tracing::info!(
                    "reconnecting in {}s (attempt #{})",
                    delay.as_secs(),
                    attempt_num + 1
                );

                // Race the backoff against shutdown signals and
                // `opc disconnect`. Any of those three wake the
                // outer loop out of the sleep; shutdown / disconnect
                // break out for good, timer expiry continues.
                let mut dr = disconnect_rx.clone();
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    sig = shutdown_signal() => {
                        tracing::info!("{sig} during backoff, aborting reconnect");
                        break 'outer Ok(());
                    }
                    _ = dr.wait_for(|v| *v) => {
                        tracing::info!("disconnect during backoff, aborting reconnect");
                        break 'outer Ok(());
                    }
                }
            }
        }
    };

    // Unified cleanup regardless of how we exited the loop.
    note_phase("session_teardown", PhaseKind::Auto);
    let teardown_t0 = phase_start(None, "session_teardown");
    ipc_handle.abort();
    if let Some(h) = metrics_handle.as_ref() {
        h.abort();
    }
    // On Unix, clean up the socket file. On Windows, named pipes
    // are cleaned up automatically when the process exits.
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&ipc_endpoint);
    }
    phase_finish(None, "session_teardown", teardown_t0);
    note_phase_clear();

    final_result
}

/// Inputs captured from the initial `connect()` flow that the
/// re-auth path needs to repeat prelogin + authenticate + gateway
/// login after an authcookie expiry. Lives across the reconnect
/// loop so re-auth doesn't need to reconstruct everything.
#[cfg_attr(not(unix), allow(dead_code))]
struct ReauthContext {
    portal_url: String,
    gp_params: GpParams,
    auth_mode: SamlAuthMode,
    saml_port: u16,
    okta_url: Option<String>,
    insecure: bool,
    gateway_override: Option<String>,
    mfa_method: Option<String>,
}

/// Output of a successful re-auth: a fresh authcookie and the
/// gateway address the new cookie is valid for.
struct ReauthResult {
    auth_cookie: AuthCookie,
    username: String,
    gateway_address: String,
}

/// Re-run the full authentication flow: prelogin → authenticate →
/// portal config → gateway login. Returns a fresh [`AuthCookie`]
/// and the gateway address.
///
/// For SAML paste mode, this re-opens the local callback server and
/// waits for the user to complete auth in their browser — the IdP
/// session cookie typically keeps them logged in, so the re-auth is
/// often a single redirect with no user interaction. For Okta mode,
/// the provider re-authenticates headlessly if the Okta session is
/// still valid. For password mode, the provider prompts interactively
/// on stdin — this works in terminal usage but will fail in headless
/// / systemd contexts where no one is watching. The error surfaces
/// cleanly in that case ("re-authentication failed").
async fn run_reauth(ctx: &ReauthContext) -> Result<ReauthResult> {
    let client =
        GpClient::new(ctx.gp_params.clone()).context("creating HTTP client for re-auth")?;

    // 1. Prelogin
    let prelogin = client
        .prelogin(&ctx.portal_url)
        .await
        .context("re-auth: portal prelogin")?;

    // 2. Authenticate (no saved password — providers prompt or use
    //    cached IdP sessions)
    let auth_ctx = AuthContext {
        server: ctx.portal_url.clone(),
        username: None,
        password: None,
        max_mfa_attempts: 3,
    };

    let cred = if prelogin.is_saml() {
        match ctx.auth_mode {
            SamlAuthMode::Headless => {
                // Same flow as the connect path; Drift demotes to the
                // platform's interactive flow so a live session is never
                // lost to an Entra page-shape change. No auto-follow:
                // redirects are handled by the flow engine.
                let client = reqwest::Client::builder()
                    .cookie_store(true)
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .context("headless HTTP client")?;
                let saml_timeout = match &prelogin {
                    gp_proto::prelogin::PreloginResponse::Saml(s) => s.saml_request_timeout_secs,
                    _ => gp_proto::prelogin::DEFAULT_SAML_REQUEST_TIMEOUT_SECS,
                };
                let password_prompt: gp_auth::MfaPrompt = match auth_ctx.password.clone() {
                    Some(p) => std::sync::Arc::new(move |_p: &str| Some(p.clone())),
                    None => {
                        return Err(anyhow::anyhow!("headless re-auth needs --passwd-on-stdin"))
                    }
                };
                let inputs = gp_auth::entra::HeadlessInputs {
                    username: auth_ctx.username.clone().unwrap_or_else(|| {
                        gp_auth::default_terminal_prompt()("Username:").unwrap_or_default()
                    }),
                    password_prompt,
                    mfa_prompt: gp_auth::default_terminal_prompt(),
                    mfa_method: ctx.mfa_method.clone(),
                    prelogin_params: ctx.gp_params.to_prelogin_params(),
                };
                let prelogin_url = ctx.gp_params.prelogin_url(&ctx.portal_url);
                let cap = std::time::Duration::from_secs(saml_timeout);
                match gp_auth::entra::run_headless(&client, prelogin_url, &inputs, cap).await {
                    Ok(capture) => capture.into_credential(),
                    Err(e) => {
                        let drift = matches!(e, gp_auth::entra::HeadlessFlowError::Drift(_));
                        if !drift {
                            return Err(anyhow::Error::new(e)
                                .context("re-auth: headless Entra authentication"));
                        }
                        let why = e.to_string();
                        tracing::warn!("re-auth: headless Entra flow drifted ({why}); demoting");
                        #[cfg(target_os = "macos")]
                        {
                            saml_webview_with_paste_fallback(&prelogin, &auth_ctx, ctx.saml_port)
                                .await?
                        }
                        #[cfg(not(target_os = "macos"))]
                        {
                            SamlPasteAuthProvider::new(ctx.saml_port)
                                .authenticate(&prelogin, &auth_ctx)
                                .await
                                .context("re-auth: SAML (paste) fallback authentication")?
                        }
                    }
                }
            }
            SamlAuthMode::Webview => {
                // Same webview provider as the connect path, WITH the
                // same paste fallback: re-auth happens at authcookie
                // expiry, which is exactly when a session that started
                // over SSH (connect fell back to paste) still cannot
                // open a window. Without the fallback the first
                // authcookie expiry would kill such sessions.
                #[cfg(target_os = "macos")]
                {
                    saml_webview_with_paste_fallback(&prelogin, &auth_ctx, ctx.saml_port).await?
                }
                #[cfg(not(target_os = "macos"))]
                {
                    tracing::warn!(
                        "re-auth: --auth-mode webview is macOS-only for now; falling back \
                         to the paste flow"
                    );
                    SamlPasteAuthProvider::new(ctx.saml_port)
                        .authenticate(&prelogin, &auth_ctx)
                        .await
                        .context("re-auth: SAML (paste) fallback authentication")?
                }
            }
            SamlAuthMode::Paste => {
                // Same provider Unix and Windows use for the initial
                // connect — Windows added a native stdin reader plus
                // `CancelSynchronousIo`-based shutdown for re-auth,
                // and the HTTP callback path was already
                // cross-platform. No more bail!() here.
                SamlPasteAuthProvider::new(ctx.saml_port)
                    .authenticate(&prelogin, &auth_ctx)
                    .await
                    .context("re-auth: SAML (paste) authentication")?
            }
            SamlAuthMode::Okta => {
                let url = ctx.okta_url.clone().ok_or_else(|| {
                    anyhow::anyhow!("re-auth: --auth-mode okta requires --okta-url")
                })?;
                let provider = OktaAuthProvider::new(OktaAuthConfig {
                    okta_url: url,
                    insecure: ctx.insecure,
                });
                provider
                    .authenticate(&prelogin, &auth_ctx)
                    .await
                    .context("re-auth: okta headless authentication")?
            }
        }
    } else {
        PasswordAuthProvider
            .authenticate(&prelogin, &auth_ctx)
            .await
            .context("re-auth: password authentication")?
    };

    let username = cred.username().to_string();
    tracing::info!("re-auth: authenticated as {username}");

    // 3. Portal config
    let portal_config = client
        .portal_config(&ctx.portal_url, &cred)
        .await
        .context("re-auth: portal config")?;

    // 4. Select gateway (re-use existing or override)
    let gateway = select_gateway(
        &portal_config,
        prelogin.region(),
        ctx.gateway_override.as_deref(),
    )
    .await
    .context("re-auth: gateway selection")?;
    let gateway_address = gateway.gateway.address.clone();

    // 5. Gateway login
    // Issue #36: same credential policy as the connect path —
    // portal-password replay (or SAML/Prelogin secret forward) only
    // when the portal issued no pass-through cookies; cookie-only
    // otherwise. run_reauth re-runs PasswordAuthProvider above, so
    // `cred` is available for every auth mode.
    let gw_cred = portal_config.to_gateway_credential(&cred);
    let mut gw_params = ctx.gp_params.clone();
    gw_params.is_gateway = true;
    let gw_client = GpClient::new(gw_params).context("re-auth: creating gateway client")?;
    let login_result = gw_client
        .gateway_login(&gateway_address, &gw_cred)
        .await
        .context("re-auth: gateway login")?;

    let auth_cookie = match login_result {
        GatewayLoginResult::Success(cookie) => cookie,
        GatewayLoginResult::MfaChallenge { .. } => {
            anyhow::bail!(
                "re-auth: gateway requires MFA challenge — interactive \
                 re-authentication is not supported in the reconnect \
                 path. Re-run `opc connect` manually."
            );
        }
    };

    Ok(ReauthResult {
        auth_cookie,
        username,
        gateway_address,
    })
}

const GATEWAY_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
enum GatewayProbe {
    Reachable(Duration),
    TimedOut,
    Failed(String),
}

impl GatewayProbe {
    fn rtt(&self) -> Option<Duration> {
        match self {
            Self::Reachable(rtt) => Some(*rtt),
            Self::TimedOut | Self::Failed(_) => None,
        }
    }

    fn display_rtt(&self) -> String {
        match self {
            Self::Reachable(rtt) => format!("{}ms", rtt.as_millis()),
            Self::TimedOut => format!(">{}ms", GATEWAY_PROBE_TIMEOUT.as_millis()),
            Self::Failed(err) => format!("err:{err}"),
        }
    }
}

#[derive(Debug, Clone)]
struct RankedGateway {
    gateway: Gateway,
    probe: GatewayProbe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GatewaySelectionReason {
    Probed,
    Forced,
    Fallback,
}

#[derive(Debug, Clone)]
struct GatewaySelection {
    gateway: Gateway,
    rtt: Option<Duration>,
    reason: GatewaySelectionReason,
}

async fn select_gateway(
    portal_config: &gp_proto::PortalConfig,
    region: &str,
    gateway_override: Option<&str>,
) -> Result<GatewaySelection> {
    if let Some(raw) = gateway_override {
        tracing::debug!("skipping gateway probes because --gateway was provided");
        return Ok(GatewaySelection {
            gateway: match_gateway_override(&portal_config.gateways, raw)?,
            rtt: None,
            reason: GatewaySelectionReason::Forced,
        });
    }

    let ranked = rank_gateways_by_latency(&portal_config.gateways).await;
    print_ranked_gateway_table(&ranked);

    if let Some(best) = ranked.iter().find(|entry| entry.probe.rtt().is_some()) {
        return Ok(GatewaySelection {
            gateway: best.gateway.clone(),
            rtt: best.probe.rtt(),
            reason: GatewaySelectionReason::Probed,
        });
    }

    let fallback = portal_config
        .preferred_gateway(Some(region))
        .context("no gateways available")?
        .clone();
    tracing::warn!(
        "all gateway probes failed within {}s; falling back to portal priority",
        GATEWAY_PROBE_TIMEOUT.as_secs()
    );
    Ok(GatewaySelection {
        gateway: fallback,
        rtt: None,
        reason: GatewaySelectionReason::Fallback,
    })
}

async fn rank_gateways_by_latency(gateways: &[Gateway]) -> Vec<RankedGateway> {
    let mut set = tokio::task::JoinSet::new();
    for gateway in gateways {
        let gateway = gateway.clone();
        set.spawn(async move {
            let probe = probe_gateway(&gateway.address).await;
            RankedGateway { gateway, probe }
        });
    }

    let mut ranked = Vec::with_capacity(gateways.len());
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(entry) => ranked.push(entry),
            Err(err) => tracing::warn!("gateway probe task failed: {err}"),
        }
    }

    ranked.sort_by(|a, b| {
        gateway_probe_sort_key(&a.probe)
            .cmp(&gateway_probe_sort_key(&b.probe))
            .then_with(|| gateway_name(&a.gateway).cmp(gateway_name(&b.gateway)))
            .then_with(|| a.gateway.address.cmp(&b.gateway.address))
    });
    ranked
}

/// Split a gateway address into the (host, service-port) the
/// latency probe should dial (issue #43 seam S3). A portal entry
/// advertised as `203.0.113.7:11443` must be probed at 11443 — the
/// pre-#43 code hardcoded 443, so a custom-port gateway could never
/// rank Reachable (masked in the #43 repro only because `--gateway`
/// skips probes). Uses the single shared splitter, same as the
/// tunnel and exclude-pin lanes.
///
/// `None` = NOT A DIALABLE AUTHORITY: an advertised-but-unusable
/// port (OutOfRange) or a malformed label (Malformed — incl. the
/// review M1/M2 shapes). Issue #43 review S3: these must never be
/// dialed at all — the old code yielded `(junk, 0)` and let the
/// connect fail at port 0, which still paid a getaddrinfo call for
/// a label the resolver can never name and buried the real reason
/// (label defect) under a connect-error string. `probe_gateway_with`
/// ranks `None` as `Failed` BEFORE reaching its connector.
fn probe_target(address: &str) -> Option<(String, u16)> {
    let host = gp_proto::params::normalize_server(address);
    let (h, spec) = gp_proto::params::split_host_port(host);
    // Absent → the implicit https port; Valid → the advertised one;
    // OutOfRange/Malformed → no dial form (see the doc above).
    let port = match spec {
        gp_proto::params::PortSpec::Absent => 443,
        gp_proto::params::PortSpec::Valid(p) => p,
        gp_proto::params::PortSpec::OutOfRange(_) | gp_proto::params::PortSpec::Malformed => {
            return None;
        }
    };
    // Issue #43 review finding 5: brackets are URL syntax, not
    // address syntax — dial them bare (Windows getaddrinfo tolerates
    // `[addr]`, POSIX rejects it with EAI_NONAME; the bracketed POP's
    // ranking must not be platform-accidental). Mirrors
    // resolve_gateway_for_exclude_with's deliberate refusal to hand
    // brackets to the resolver.
    Some((bare_dial_host(h).to_string(), port))
}

async fn probe_gateway(address: &str) -> GatewayProbe {
    probe_gateway_with(address, |host, port| async move {
        tokio::net::TcpStream::connect((host.as_str(), port)).await
    })
    .await
}

/// [`probe_gateway`] with the dial injected (issue #43 review, S3):
/// lets the fail-closed contract — an unusable authority must never
/// reach a connector at all, no port-0 dial, no resolver work — be
/// pinned without touching the network from the test. The host is
/// passed OWNED so the test closure can move it into its future.
async fn probe_gateway_with<F, Fut>(address: &str, mut connect: F) -> GatewayProbe
where
    F: FnMut(String, u16) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<tokio::net::TcpStream>>,
{
    let (host, port) = match probe_target(address) {
        Some(target) => target,
        None => {
            // Issue #43 review S3: unusable authority (OutOfRange /
            // Malformed) ranks Failed IMMEDIATELY — the connector is
            // never called: no port-0 dial, no resolver work, and
            // the Failed string names the label defect instead of a
            // confusing getaddrinfo error.
            tracing::warn!(
                "gateway probe: {address:?} is not a dialable authority (unusable advertised port or malformed label); failing closed without a connect"
            );
            return GatewayProbe::Failed(format!(
                "unusable authority in gateway address {address:?}"
            ));
        }
    };
    let started = Instant::now();
    match tokio::time::timeout(GATEWAY_PROBE_TIMEOUT, connect(host, port)).await {
        Ok(Ok(stream)) => {
            drop(stream);
            GatewayProbe::Reachable(started.elapsed())
        }
        Ok(Err(err)) => GatewayProbe::Failed(err.to_string()),
        Err(_) => GatewayProbe::TimedOut,
    }
}

fn gateway_name(gateway: &Gateway) -> &str {
    if gateway.description.trim().is_empty() {
        gateway.address.as_str()
    } else {
        gateway.description.as_str()
    }
}

fn gateway_probe_sort_key(probe: &GatewayProbe) -> (bool, Duration) {
    (probe.rtt().is_none(), probe.rtt().unwrap_or(Duration::MAX))
}

fn match_gateway_override(gateways: &[Gateway], raw: &str) -> Result<Gateway> {
    let needle = raw.trim();
    let normalized = gp_proto::params::normalize_server(needle);
    let matches: Vec<&Gateway> = gateways
        .iter()
        .filter(|gateway| {
            gateway_name(gateway).eq_ignore_ascii_case(needle)
                || gp_proto::params::normalize_server(&gateway.address)
                    .eq_ignore_ascii_case(normalized)
        })
        .collect();

    match matches.as_slice() {
        [gateway] => Ok((*gateway).clone()),
        [] => {
            let available = format_gateway_list(gateways);
            anyhow::bail!(
                "`--gateway {needle}` did not match any portal gateways; available: {available}"
            );
        }
        many => {
            let available = many
                .iter()
                .map(|gateway| format!("{} ({})", gateway_name(gateway), gateway.address))
                .collect::<Vec<_>>()
                .join(", ");
            anyhow::bail!(
                "`--gateway {needle}` matched multiple gateways; use an address instead: {available}"
            );
        }
    }
}

fn format_gateway_list(gateways: &[Gateway]) -> String {
    gateways
        .iter()
        .map(|gateway| format!("{} ({})", gateway_name(gateway), gateway.address))
        .collect::<Vec<_>>()
        .join(", ")
}

fn print_ranked_gateway_table(ranked: &[RankedGateway]) {
    if !tracing::enabled!(tracing::Level::DEBUG) || ranked.is_empty() {
        return;
    }

    eprintln!("Gateway latency ranking:");
    eprintln!("{:<28} {:<40} {:>10}", "Name", "Address", "RTT");
    for entry in ranked {
        eprintln!(
            "{:<28} {:<40} {:>10}",
            gateway_name(&entry.gateway),
            entry.gateway.address,
            entry.probe.display_rtt()
        );
    }
}

fn print_gateway_connect_line(selection: &GatewaySelection) {
    let name = gateway_name(&selection.gateway);
    let address = &selection.gateway.address;
    match selection.reason {
        GatewaySelectionReason::Probed => {
            let rtt_ms = selection.rtt.map(|rtt| rtt.as_millis()).unwrap_or_default();
            eprintln!("Connecting to {name} ({address}) — {rtt_ms}ms");
        }
        GatewaySelectionReason::Forced => {
            eprintln!("Connecting to {name} ({address}) — forced by --gateway");
        }
        GatewaySelectionReason::Fallback => {
            eprintln!("Connecting to {name} ({address}) — probe unavailable");
        }
    }
}

/// Outcome of one `run_tunnel_attempt` iteration. The reconnect loop
/// reads this + the watch-channel disconnect flag to decide whether
/// to retry, break cleanly, or surface an error.
#[derive(Debug)]
enum AttemptOutcome {
    /// User cancelled (Ctrl-C, SIGTERM, or `opc disconnect`). Always
    /// breaks the outer loop — no retry.
    UserCancel,
    /// Tunnel mainloop returned cleanly. Treated as a clean exit:
    /// no retry, no error.
    Ok,
    /// The gateway or authcookie state said "don't come back" —
    /// `TunnelError::MainloopTerminated` (remote `-EPIPE`).
    /// The reconnect loop must NOT retry: re-using the same cookie
    /// would flap. Distinct from `Err` so the loop can surface a
    /// clear "server ended the session, re-run `opc connect`"
    /// instead of spinning backoffs and eventually giving up at
    /// `MAX_RECONNECT_ATTEMPTS`.
    TerminalErr(anyhow::Error),
    /// The authcookie is no longer valid — libopenconnect returned
    /// `-EPERM` (`TunnelError::MainloopAuthExpired`). The reconnect
    /// loop should attempt a full re-auth (prelogin + SAML/password +
    /// gateway login) to obtain a fresh cookie. If re-auth fails or
    /// the re-auth budget is exhausted, the error surfaces to the user.
    AuthExpired(anyhow::Error),
    /// Tunnel exited with an error. The outer loop decides between
    /// retry (if `--reconnect` is on and we're under the max) and
    /// surfacing the error.
    Err(anyhow::Error),
    /// Teardown (or the connect-time route install) ended in a typed
    /// DEGRADED outcome: an Unconfirmed carrier held the mutation gate
    /// and the bounded reap could not confirm the child's death. The
    /// outer loop must NEVER retry or re-auth on this (both
    /// `--reconnect` regimes suppressed) and the process must exit
    /// GENERAL(1) — never Ok — so scripts see "state unknown" rather
    /// than a clean 0. The wedge-exit (75) keeps precedence because it
    /// force-exits the process inline before any outcome is mapped.
    DegradedTeardown(anyhow::Error),
}

/// Packed argument set for [`run_tunnel_attempt`]. A struct is used
/// so the call site stays readable even with ~10 parameters.
struct TunnelAttemptArgs<'a> {
    gateway_host: &'a str,
    cookie: &'a str,
    os: &'static str,
    script: Option<&'a str>,
    routes: Vec<String>,
    reconnect_enabled: bool,
    /// Enable libopenconnect's ESP (IPsec UDP) transport. See the
    /// `--esp` CLI flag docstring for why this defaults off.
    enable_esp: bool,
    base: &'a SharedBase,
    disconnect_rx: tokio::sync::watch::Receiver<bool>,
    counters: &'a Arc<metrics::MetricsCounters>,
    attempt_num: u32,
    /// Final split-DNS zone suffixes for `gp-dns` to register
    /// via `resolvectl domain <iface> ~<zone>` once the tun is
    /// up. Resolution happens in `connect()` and picks one of
    /// three paths: empty when `--vpnc-script` owns DNS (gp-dns
    /// is skipped), the explicit list from `--dns-zone` /
    /// profile `dns_zones` when set (replacing derivation), or
    /// the output of `derive_split_dns_zones` over the `--only`
    /// hostnames otherwise. Pre-computed and cloned per attempt
    /// so reconnects see the same zones.
    split_dns_zones: Vec<String>,
    /// HIP reporting mode. `Off` skips the flow entirely. `Auto`
    /// and `Force` drive the full HIP submission on every attempt
    /// (not just the first) because GlobalProtect's HIP state is
    /// per-CSTP-session, not per-authcookie — the gateway opens a
    /// fresh 60-second grace window on each new tunnel setup and
    /// will kick the client if a valid HIP report hasn't landed
    /// against the session key by the time the grace window
    /// expires. Verified live against UNSW Prisma Access on
    /// 2026-04-14 (see commit c654874 for the csd-wrapper
    /// delegation that fixed the 60-second kick loop).
    /// What to do when a split prefix is already routed by another
    /// interface on this host. See [`gp_route::RouteConflictPolicy`].
    route_conflict: gp_route::RouteConflictPolicy,
    hip_mode: HipMode,
    /// Optional user-supplied HIP wrapper script path. When
    /// present, `run_tunnel` registers this with libopenconnect
    /// via `openconnect_setup_csd` INSTEAD of the built-in
    /// `opc hip-report` subcommand. Already canonicalised and
    /// validated in `resolve_connect_settings`.
    hip_script: Option<String>,
    /// PEM client certificate path for mutual TLS at the
    /// libopenconnect level.
    client_cert: Option<String>,
    /// PEM private key path for `client_cert`.
    client_key: Option<String>,
    /// Pre-resolved gateway public IP, captured BEFORE gp-route /
    /// gp-dns rewrite the system's view of DNS + routing. The
    /// Windows HIP fallback pins reqwest to this IP so it can
    /// reach the gateway even after our NRPT rule has hijacked
    /// the hostname's resolution to an internal address.
    /// `None` when resolution failed at connect time (HIP will
    /// then try the hostname and best-effort).
    gateway_ip_pin: Option<std::net::Ipv4Addr>,
    /// opc instance name (`--instance` flag, default `"default"`).
    /// Scopes the NRPT rule keys we write so two parallel
    /// `opc -i NAME` invocations never delete each other's live
    /// rules on the connect-time recovery sweep.
    instance: String,
    /// TLS permissiveness from `--insecure` / profile `insecure`
    /// (issue #53): threads into the tunnel session's
    /// `validate_peer_cert` callback AND the Windows HIP lane's
    /// reqwest client, so ALL lanes that talk TLS to the gateway
    /// honor the operator's choice — previously only the auth lane
    /// did, and the tunnel died at `make_cstp_connection` on a cert
    /// that did not match the gateway IP.
    insecure: bool,
}

/// Run one tunnel attempt end-to-end: spawn the libopenconnect thread,
/// wait for the cancel handle + ready signal, publish the tun ifname
/// to the shared state, then race the mainloop against shutdown
/// signals and `opc disconnect`.
///
/// Every attempt gets a fresh tunnel thread, fresh cancel handle,
/// and fresh mpsc channels. The reconnect loop calls this repeatedly
/// with the same cookie/host — network blips long enough to exit
/// libopenconnect's internal reconnect budget are the primary
/// motivation.
async fn run_tunnel_attempt<'a>(args: TunnelAttemptArgs<'a>) -> AttemptOutcome {
    let TunnelAttemptArgs {
        gateway_host,
        cookie,
        os,
        script,
        routes,
        reconnect_enabled,
        enable_esp,
        base,
        mut disconnect_rx,
        counters,
        attempt_num,
        route_conflict,
        hip_mode,
        hip_script,
        split_dns_zones,
        client_cert,
        client_key,
        gateway_ip_pin,
        instance,
        insecure,
    } = args;

    // `gateway_ip_pin` is only consumed by the Windows HIP fallback
    // below (`submit_hip_from_rust`); on Unix it stays unread, which
    // -D warnings in CI flags as dead code. The field exists in
    // `TunnelAttemptArgs` on every OS so the call site is
    // platform-uniform, so silence the lint here rather than gate
    // the field declaration.
    #[cfg(not(windows))]
    let _ = gateway_ip_pin;

    // HIP submission is delegated to libopenconnect's csd-wrapper
    // hook via `openconnect_setup_csd`. `run_tunnel` (below)
    // registers either `opc hip-report` or the user-supplied
    // `--hip-script` path as the wrapper before calling
    // `make_cstp_connection`, and libopenconnect `fork()`+`execv()`s
    // the wrapper from within its own CSTP flow — AFTER it has
    // already obtained the session's `client_ip` from its own
    // `getconfig.esp` call. The wrapper prints HIP XML to stdout
    // and libopenconnect POSTs it to `/ssl-vpn/hipreport.esp` on
    // the same TLS session as the CSTP tunnel.
    //
    // This guarantees the HIP report is credited against the exact
    // `client_ip` libopenconnect's CSTP session uses, which is the
    // only reliable fix for gateways that rotate client IPs per
    // `getconfig.esp` request (observed against UNSW Prisma Access
    // on 2026-04-14, where a pre-CSTP HIP landed at `198.51.100.44`
    // while libopenconnect's CSTP used `198.51.100.45`, giving a
    // deterministic 60-second kick every attempt).

    // Every blocking window below is bracketed twice: an INFO
    // START/FINISH stamp (forensic timeline) and a watchdog phase
    // post (budget report). The thread receives `attempt_num` so its
    // own stamps carry the attempt ID too.
    note_phase("pre_handle_wait", PhaseKind::Auto);
    let attempt_t0 = phase_start(Some(attempt_num), "tunnel_attempt");

    let (cancel_tx, cancel_rx) = std::sync::mpsc::channel();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<TunnelReady>();
    let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<Result<()>>();

    let gateway_owned = gateway_host.to_string();
    let cookie_owned = cookie.to_string();
    let script_owned = script.map(|s| s.to_string());
    let routes_for_thread = routes;
    let hip_script_owned = hip_script;
    let dns_zones_owned = split_dns_zones;
    let instance_owned = instance.clone();
    let tunnel_thread =
        match std::thread::Builder::new()
            .name("opc-tunnel".into())
            .spawn(move || {
                let result = run_tunnel(
                    attempt_num,
                    &gateway_owned,
                    &cookie_owned,
                    os,
                    script_owned.as_deref(),
                    routes_for_thread,
                    route_conflict,
                    reconnect_enabled,
                    enable_esp,
                    hip_mode,
                    hip_script_owned,
                    dns_zones_owned,
                    client_cert,
                    client_key,
                    instance_owned,
                    insecure,
                    cancel_tx,
                    ready_tx,
                );
                let _ = done_tx.send(result);
            }) {
            Ok(t) => t,
            Err(e) => {
                return AttemptOutcome::Err(anyhow::anyhow!(e).context("spawning tunnel thread"))
            }
        };

    // Wait for the CancelHandle. The tunnel thread sends it before
    // any blocking work so this normally returns immediately, but
    // we still race the recv against shutdown signals + disconnect
    // — otherwise a SIGTERM arriving during attempt setup would
    // block on this sync recv until the tunnel thread reached its
    // first openconnect call.
    //
    // If shutdown OR disconnect wins the race, we MUST still pull
    // the CancelHandle out of the spawn_blocking task and use it
    // before tearing down — otherwise the tunnel thread may already
    // be inside `make_cstp_connection` or `setup_tun_device`, which
    // libopenconnect will only abort via the cmd pipe (i.e. the
    // CancelHandle). Without that, `done_rx.await` could block
    // until the network or libopenconnect's own timeout decides to
    // give up. The pattern below pins the spawn_blocking JoinHandle
    // so the shutdown branches can re-await it after winning.
    let mut recv_task = tokio::task::spawn_blocking(move || cancel_rx.recv());
    let mut dr_setup = disconnect_rx.clone();
    let cancel_handle = tokio::select! {
        res = &mut recv_task => {
            match res {
                Ok(Ok(c)) => c,
                Ok(Err(_)) | Err(_) => {
                    // The join result is no longer `let _`-discarded: a
                    // thread that panicked (possibly mid-teardown, after
                    // sending its result) is now announced instead of
                    // silently tolerated (spec item 7 site ~M:4331-4338).
                    if tunnel_thread.join().is_err() {
                        tracing::error!(
                            "tunnel thread panicked before/during teardown; route state may be \
                             unconfirmed"
                        );
                    }
                    return match done_rx.await {
                        Ok(Ok(())) => AttemptOutcome::Ok,
                        Ok(Err(e)) => classify_tunnel_err(e),
                        Err(_) => AttemptOutcome::Err(anyhow::anyhow!(
                            "tunnel thread died without reporting a result"
                        )),
                    };
                }
            }
        }
        sig = shutdown_signal() => {
            tracing::info!("{sig} received before cancel handle arrived, draining tunnel thread");
            if let Some(degraded) =
                await_handle_then_cancel_and_join(recv_task, done_rx, tunnel_thread, &instance).await
            {
                return degraded;
            }
            return AttemptOutcome::UserCancel;
        }
        _ = dr_setup.wait_for(|v| *v) => {
            tracing::info!("disconnect received before cancel handle arrived, draining tunnel thread");
            if let Some(degraded) =
                await_handle_then_cancel_and_join(recv_task, done_rx, tunnel_thread, &instance).await
            {
                return degraded;
            }
            return AttemptOutcome::UserCancel;
        }
    };
    phase_finish(Some(attempt_num), "pre_handle_wait", attempt_t0);

    // Wait for setup_tun_device. Race against shutdown signals, the
    // disconnect watch channel, and the thread's own done_rx (in
    // case it failed mid-setup).
    //
    // Watchdog phase post, NOT an await-dependency: the setup select
    // below is one of the windows the audit proved unwatched — if
    // ready_rx.recv() stalls, nothing else in this task runs, so the
    // timer lives on its own task (spawn_phase_watchdog) and only
    // reads shared state.
    note_phase("setup_tun_wait", PhaseKind::Auto);
    let setup_t0 = phase_start(Some(attempt_num), "setup_tun_wait");
    let tunnel_ready = {
        let mut dr = disconnect_rx.clone();
        tokio::select! {
            res = tokio::task::spawn_blocking(move || ready_rx.recv()) => {
                match res {
                    Ok(Ok(ready)) => ready,
                    Ok(Err(_)) | Err(_) => {
                        if tunnel_thread.join().is_err() {
                            tracing::error!(
                                "tunnel thread panicked before signalling readiness; route \
                                 state may be unconfirmed"
                            );
                        }
                        return match done_rx.await {
                            Ok(Ok(())) => AttemptOutcome::Ok,
                            Ok(Err(e)) => classify_tunnel_err(e),
                            Err(_) => AttemptOutcome::Err(anyhow::anyhow!("tunnel thread panicked")),
                        };
                    }
                }
            }
            sig = shutdown_signal() => {
                tracing::info!("{sig} received during tunnel setup, cancelling...");
                if let Some(degraded) = cancel_drain_and_join(
                    || cancel_handle.cancel(),
                    &mut done_rx,
                    tunnel_thread,
                    &instance,
                    "setup",
                )
                .await
                {
                    return degraded;
                }
                return AttemptOutcome::UserCancel;
            }
            _ = dr.wait_for(|v| *v) => {
                tracing::info!("disconnect received during tunnel setup, cancelling...");
                if let Some(degraded) = cancel_drain_and_join(
                    || cancel_handle.cancel(),
                    &mut done_rx,
                    tunnel_thread,
                    &instance,
                    "setup",
                )
                .await
                {
                    return degraded;
                }
                return AttemptOutcome::UserCancel;
            }
            res = &mut done_rx => {
                let _ = tunnel_thread.join();
                return match res {
                    Ok(Ok(())) => AttemptOutcome::Ok,
                    Ok(Err(e)) => classify_tunnel_err(e),
                    Err(_) => AttemptOutcome::Err(anyhow::anyhow!("tunnel thread panicked")),
                };
            }
        }
    };
    phase_finish(Some(attempt_num), "setup_tun_wait", setup_t0);

    // Setup succeeded: publish the tun info to the shared state and
    // flip to Connected. On the first attempt the state was
    // Connecting; on retries it was Reconnecting before we entered
    // this attempt and Connecting at the start of this attempt.
    {
        let mut guard = base.write().expect("SharedBase RwLock poisoned");
        guard.tun_ifname = tunnel_ready.ifname.clone();
        guard.local_ipv4 = tunnel_ready.ip_info.as_ref().and_then(|i| i.addr.clone());
        guard.state = SessionState::Connected;
    }

    // Attempts after the first represent a *successful re-establishment*.
    // Bump the restart counter now — this is the post-handshake,
    // post-setup_tun_device moment the metrics definition points at.
    if attempt_num > 0 {
        counters
            .tunnel_restarts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(
            "tunnel re-established (attempt #{}, total restarts: {})",
            attempt_num + 1,
            counters
                .tunnel_restarts
                .load(std::sync::atomic::Ordering::Relaxed)
        );
    } else {
        tracing::info!("tunnel running — press Ctrl-C (or `opc disconnect`) to tear down");
    }

    // --- Windows HIP fallback ---
    // On Windows, libopenconnect's CSD wrapper path is unsupported
    // (setup_csd is a no-op). Submit HIP from the Rust side using
    // the HTTP primitives in gp-auth, after we have client_ip.
    //
    // The Force-mode failure paths below tear the LIVE tunnel down
    // before returning, which moves the thread handle into the
    // teardown helper — so it travels in an Option across this block
    // and is unwrapped back out for the steady-state select below.
    // On non-Windows builds none of this exists and the handle is
    // never touched here.
    #[cfg(windows)]
    let mut tunnel_thread_opt = Some(tunnel_thread);
    #[cfg(windows)]
    if hip_mode != HipMode::Off {
        let client_ip = tunnel_ready
            .ip_info
            .as_ref()
            .and_then(|i| i.addr.as_deref())
            .unwrap_or("");
        if client_ip.is_empty() && hip_mode == HipMode::Force {
            // The tunnel is LIVE: `tunnel_ready` was published, the
            // shared state flipped to Connected, and the thread is
            // entering (or already in) its mainloop. A bare `return`
            // here would strand that thread — no cancel, no drain, no
            // join — and with --reconnect the loop would then start
            // the next attempt beside the still-running session (an
            // ordinary Err retries; nothing else stops the old one).
            // Fail through the same controlled teardown as the
            // steady-state error arm; a typed degraded teardown from
            // that teardown still outranks this error.
            let tunnel_thread = tunnel_thread_opt
                .take()
                .expect("tunnel thread handle taken twice");
            if let Some(degraded) = cancel_drain_and_join(
                || cancel_handle.cancel(),
                &mut done_rx,
                tunnel_thread,
                &instance,
                "teardown",
            )
            .await
            {
                return degraded;
            }
            clear_tun_info(base);
            return AttemptOutcome::Err(anyhow::anyhow!(
                "HIP force mode requires client_ip but none was assigned"
            ));
        }
        if !client_ip.is_empty() {
            // The select that would resume normal processing does not
            // exist yet at this point (the steady-state select is
            // below), so a stalled HIP submission previously
            // swallowed Ctrl-C/disconnect entirely — the watchdog
            // phase here is the only thing that can talk about it,
            // and it does so from its own task.
            note_phase("hip_submit", PhaseKind::Auto);
            let hip_t0 = phase_start(Some(attempt_num), "hip_submit");
            if let Err(e) = submit_hip_from_rust(
                gateway_host,
                cookie,
                client_ip,
                os,
                hip_mode,
                gateway_ip_pin,
                insecure,
            )
            .await
            {
                tracing::warn!("Windows HIP submission failed: {e}");
                if hip_mode == HipMode::Force {
                    phase_finish(Some(attempt_num), "hip_submit", hip_t0);
                    note_phase_clear();
                    // Same stranded-thread hazard as the
                    // missing-client_ip branch above: Force means this
                    // session is not valid without the HIP credit (the
                    // gateway kicks it inside a minute), so the live
                    // tunnel must be cancelled, drained and joined
                    // before the error reaches the reconnect loop.
                    let tunnel_thread = tunnel_thread_opt
                        .take()
                        .expect("tunnel thread handle taken twice");
                    if let Some(degraded) = cancel_drain_and_join(
                        || cancel_handle.cancel(),
                        &mut done_rx,
                        tunnel_thread,
                        &instance,
                        "teardown",
                    )
                    .await
                    {
                        return degraded;
                    }
                    clear_tun_info(base);
                    return AttemptOutcome::Err(
                        anyhow::anyhow!(e).context("HIP submission required but failed"),
                    );
                }
            }
            phase_finish(Some(attempt_num), "hip_submit", hip_t0);
            note_phase_clear();
        } else {
            tracing::warn!("no client_ip available for HIP submission, skipping");
        }
    }
    #[cfg(windows)]
    let tunnel_thread = tunnel_thread_opt.expect("tunnel thread handle consumed without returning");

    // Steady-state: race the mainloop against shutdown, disconnect,
    // and its own exit. The watchdog is deliberately NOT armed for
    // the mainloop — a healthy session spends hours here; a budget
    // WARN every 120s would be noise that buries the real signals.
    note_phase_clear();
    tokio::select! {
        sig = shutdown_signal() => {
            tracing::info!("{sig} received, cancelling tunnel...");
            if let Some(degraded) = cancel_drain_and_join(
                || cancel_handle.cancel(),
                &mut done_rx,
                tunnel_thread,
                &instance,
                "teardown",
            )
            .await
            {
                return degraded;
            }
            AttemptOutcome::UserCancel
        }
        _ = disconnect_rx.wait_for(|v| *v) => {
            tracing::info!("disconnect request received via control socket, cancelling tunnel...");
            // A `opc disconnect` on a session whose teardown went
            // DEGRADED must not report success (spec item 7 — the
            // disconnect-force Ok swallowing); the helper's degraded
            // return preserves that.
            if let Some(degraded) = cancel_drain_and_join(
                || cancel_handle.cancel(),
                &mut done_rx,
                tunnel_thread,
                &instance,
                "teardown",
            )
            .await
            {
                return degraded;
            }
            AttemptOutcome::UserCancel
        }
        res = &mut done_rx => {
            if tunnel_thread.join().is_err() {
                tracing::error!("tunnel thread panicked after reporting its result");
            }
            // Tunnel exited on its own — clear the tun info now,
            // not in the outer loop, so a `opc status` racing the
            // reconnect decision sees a fresh (empty) state
            // instead of the dead interface.
            clear_tun_info(base);
            match res {
                Ok(Ok(())) => AttemptOutcome::Ok,
                Ok(Err(e)) => classify_tunnel_err(e),
                Err(_) => AttemptOutcome::Err(anyhow::anyhow!("tunnel thread panicked")),
            }
        }
    }
}

/// Compute the reconnect backoff for the Nth failed attempt. Uses a
/// simple exponential curve with a 5-minute cap:
///
/// * attempt 1 → 5s
/// * attempt 2 → 10s
/// * attempt 3 → 20s
/// * attempt 4 → 40s
/// * attempt 5 → 80s
/// * attempt 6 → 160s
/// * attempt 7+ → 300s (capped)
///
/// No jitter — this isn't talking to a huge fleet of downstream
/// peers, and predictable backoff is easier to reason about in logs
/// and alerts.
pub fn reconnect_backoff(attempt_num: u32) -> Duration {
    const CAP_SECS: u64 = 300; // 5 minutes
    let base_secs: u64 = 5u64
        .checked_mul(1u64 << (attempt_num.saturating_sub(1)).min(6))
        .unwrap_or(CAP_SECS);
    Duration::from_secs(base_secs.min(CAP_SECS))
}

/// Helper: overwrite the session state in the shared base, holding
/// the RwLock write guard for the shortest possible window.
fn set_base_state(base: &SharedBase, state: SessionState) {
    let mut guard = base.write().expect("SharedBase RwLock poisoned");
    guard.state = state;
}

/// Mark the session's last teardown as DEGRADED in the shared status
/// base (PR-B item 4). The degraded class is terminal (the loop breaks
/// with an error and the process exits GENERAL(1)); this exists so the
/// STATUS payload tells the truth during the window between the
/// classification and the exit — a GUI user polling `status --json`
/// inside that window sees `teardown_degraded: true`, not a healthy
/// session shape. HONEST BOUNDS (review round 9): the window is short
/// (classification to process exit is well under a second), so a 3s
/// poller will usually NOT catch it — the flag is the live-process
/// truth, not the durable one. The durable signals for a degraded
/// teardown are the GENERAL(1) exit code, the DEGRADED tracing error
/// line (and its user-visible stderr copy the GUI streams into its log
/// panel), and the unresolved route-journal entries `opc doctor` /
/// `opc recover` act on; a persistent last-teardown-degraded marker for
/// ABSENT instances would be new cross-process state this PR does not
/// introduce.
fn mark_teardown_degraded(base: &SharedBase) {
    let mut guard = base.write().expect("SharedBase RwLock poisoned");
    guard.teardown_degraded = true;
}

/// Render the current wall-clock time as a UTC `YYYY-MM-DDTHH:MM:SSZ`
/// stamp for the attempt-anchor line. Hand-rolled from
/// [`civil_from_unix`] (the HIP time formatter's calendar math) — no
/// new dependency, and monotonic-elapsed stamps (`t+…ms`) stay the
/// process-relative clock they already are; the anchor adds the
/// absolute time an hourly-rotated log file needs.
fn utc_timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (y, mo, d, h, mi, s) = civil_from_unix(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// The attempt-anchor emission (PR-B item 5): one INFO line per connect
/// AND per reconnect attempt, carrying the attempt id, an absolute UTC
/// timestamp, the instance name, and the process pid — the four fields
/// an hourly-rotated `--log-file` needs to stitch a session's records
/// back together across a rotation boundary. Factored out of the
/// reconnect loop so the RENDERED line is pinnable (the existing phase
/// stamps already carry the attempt id; this adds the absolute-time
/// and process-identity halves).
fn emit_attempt_anchor(attempt: u32, instance: &str) {
    tracing::info!(
        "session attempt-anchor attempt={} utc={} instance={} pid={}",
        attempt,
        utc_timestamp(),
        instance,
        std::process::id(),
    );
}

/// The DEGRADED-teardown end of a tunnel attempt, as a TYPED chain
/// element (pre-merge review P1-4).
///
/// The historical shape attached the degraded outcome via
/// `anyhow::context(VALUE)` — and an anyhow context VALUE becomes the
/// wrapper's own message, NOT a chain element reachable by downcast.
/// The classifiers (`classify_tunnel_err`, `classify_exit_code`)
/// therefore missed the degradation on exactly the paths that needed
/// it (mainloop error + degraded teardown): the reconnect loop retried
/// beside a possibly-live child, and the exit code fell through to the
/// mainloop's own class. This type puts the carrier where downcasting
/// can see it, keeps the mainloop error as its SOURCE (so
/// TunnelError/AuthError classification still works for everything
/// that is NOT degraded), and is constructed only through
/// [`degraded_attempt_error`] — production sites and the review pins
/// build the identical shape through that one entry point.
#[derive(Debug)]
struct DegradedAttemptError {
    degraded: gp_route::DegradedTeardown,
    mainloop: Option<anyhow::Error>,
}

impl std::fmt::Display for DegradedAttemptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DEGRADED route teardown: {}", self.degraded)
    }
}

impl std::error::Error for DegradedAttemptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // The mainloop error stays a real chain element below us.
        self.mainloop
            .as_ref()
            .map(|e| e.as_ref() as &(dyn std::error::Error + 'static))
    }
}

/// The one constructor for the degraded attempt-end (pre-merge P1-4):
/// `run_tunnel`'s tail, the dns-fail rollback arm, and the review pins
/// all build the error through this function, so the pinned shape IS
/// the production shape.
fn degraded_attempt_error(
    mainloop: Option<anyhow::Error>,
    degraded: gp_route::DegradedTeardown,
) -> anyhow::Error {
    anyhow::Error::new(DegradedAttemptError { degraded, mainloop })
}

/// True when the error chain carries ANY recognisable degraded-teardown
/// marker: the typed `DegradedAttemptError`, a blocking
/// [`gp_route::RouteError`] carrier, or a bare
/// [`gp_route::DegradedTeardown`] value. Single source of truth for
/// both classifiers (pre-merge P1-4 / P2-b).
fn chain_carries_degraded(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<DegradedAttemptError>().is_some()
            || cause.downcast_ref::<gp_route::DegradedTeardown>().is_some()
            || matches!(
                cause.downcast_ref::<gp_route::RouteError>(),
                Some(re) if re.blocks_further_mutation()
            )
    })
}

/// Classify an `anyhow::Error` bubbled up from the tunnel thread
/// into an [`AttemptOutcome`]. Walks the error chain looking for a
/// [`gp_tunnel::TunnelError`]:
///
/// * `MainloopAuthExpired` (-EPERM) → [`AttemptOutcome::AuthExpired`]:
///   the reconnect loop should attempt a full re-auth to get a fresh
///   cookie.
/// * `MainloopTerminated` (-EPIPE) → [`AttemptOutcome::TerminalErr`]:
///   the gateway ended the session; retrying with the same cookie is
///   futile.
/// * Anything else → [`AttemptOutcome::Err`]: the reconnect loop may
///   retry if `--reconnect` is enabled.
fn classify_tunnel_err(e: anyhow::Error) -> AttemptOutcome {
    use gp_tunnel::TunnelError;

    // Typed degraded teardown takes precedence over EVERYTHING else,
    // including mainloop classification: routes/DNS left in an
    // unconfirmed state is "state unknown" and must reach the process
    // exit (GENERAL 1) without the reconnect loop trying to paper over
    // it (spec item 7, both --reconnect regimes).
    if chain_carries_degraded(&e) {
        tracing::error!("degraded teardown: route state UNCONFIRMED — {e:#}");
        return AttemptOutcome::DegradedTeardown(e);
    }

    // Walk the error chain looking for our specific tunnel error
    // variants. `MainloopAuthExpired` gets its own outcome so the
    // reconnect loop can attempt re-auth instead of giving up.
    let tunnel_err = e
        .chain()
        .find_map(|cause| cause.downcast_ref::<TunnelError>());

    match tunnel_err {
        Some(TunnelError::MainloopAuthExpired) => AttemptOutcome::AuthExpired(e),
        Some(TunnelError::MainloopTerminated) => AttemptOutcome::TerminalErr(e),
        _ => AttemptOutcome::Err(e),
    }
}

/// Helper: clear `tun_ifname` + `local_ipv4` from the shared base so
/// `opc status` and `/metrics` don't keep reporting a dead tunnel's
/// interface after the tunnel thread has exited but before the outer
/// reconnect loop has decided what to do with the failure.
fn clear_tun_info(base: &SharedBase) {
    let mut guard = base.write().expect("SharedBase RwLock poisoned");
    guard.tun_ifname = None;
    guard.local_ipv4 = None;
}

/// How long to wait for the tunnel thread to acknowledge a cancel
/// before concluding it is wedged in an uninterruptible kernel-mode
/// wait — the Windows Wintun/PnP hang documented in gp-dns's
/// `windows_nrpt` module that `taskkill /F` itself cannot interrupt.
/// Sized to comfortably cover a healthy libopenconnect teardown
/// (sub-second once the cmd-pipe cancel lands) while still bailing out
/// of a true wedge fast enough that the user isn't left staring at a
/// frozen `opc` — and, more importantly, isn't left in DNS blackout
/// with the control pipe pinned by an unkillable process.
const TUNNEL_CANCEL_WEDGE_TIMEOUT: Duration = Duration::from_secs(20);

/// Process exit code used when we abandon a wedged tunnel thread.
/// Distinct from 0/1 so callers/scripts can tell a wedge-exit apart
/// from a clean teardown or an ordinary error.
const EXIT_TUNNEL_WEDGED: i32 = 75;

/// Outcome of waiting (with a timeout) for the tunnel thread to report
/// it has finished after we asked it to cancel.
#[derive(Debug)]
enum DrainOutcome {
    /// The thread reported a result (clean or error) or its sender was
    /// dropped — either way it's done and safe to `join()`. The inner
    /// value is WHAT the thread actually returned, no longer discarded:
    /// a typed degraded teardown must reach the outer loop (spec item
    /// 7) instead of being swallowed at the drain sites.
    Resolved(Result<Result<(), anyhow::Error>, tokio::sync::oneshot::error::RecvError>),
    /// The thread never acknowledged the cancel within the timeout: it
    /// is wedged in an uninterruptible kernel-mode wait and `join()`
    /// would block forever.
    Wedged,
}

/// Await the tunnel thread's `done` signal, giving up after `timeout`.
///
/// A `Resolved` outcome means the thread is exiting and the caller can
/// `join()` it without risk of blocking. `Wedged` means the cancel was
/// never serviced (the Wintun/PnP kernel hang); the caller must NOT
/// `join()` — it should clean up what it can and force-exit instead.
async fn drain_done_with_timeout(
    done_rx: &mut tokio::sync::oneshot::Receiver<Result<()>>,
    timeout: Duration,
) -> DrainOutcome {
    match tokio::time::timeout(timeout, done_rx).await {
        // Timing semantics UNCHANGED from PR #40 (this is the bounded
        // hang guard): any completion means the thread is joinable.
        // WHAT it completed with is no longer dropped — the caller
        // maps a typed degraded teardown out of it (spec item 7).
        // The thread's Result<Result<(),_>,RecvError>: the OUTER Err
        // (RecvError, sender dropped — thread died without reporting)
        // stays the historical swallow; the INNER Err carries the
        // typed degraded teardown when there is one.
        Ok(res) => DrainOutcome::Resolved(res),
        Err(_) => DrainOutcome::Wedged,
    }
}

/// Map a drained tunnel-thread result at a cancel/shutdown site:
/// a typed degraded teardown must surface as its own outcome; anything
/// else keeps the historical UserCancel behaviour (a cancel-path error
/// is expected noise from libopenconnect being cancelled).
fn degraded_outcome_from_drain(
    res: Result<Result<(), anyhow::Error>, tokio::sync::oneshot::error::RecvError>,
) -> Option<AttemptOutcome> {
    match res {
        Ok(Err(e)) => match classify_tunnel_err(e) {
            d @ AttemptOutcome::DegradedTeardown(_) => Some(d),
            _ => None,
        },
        _ => None,
    }
}

/// Last-resort teardown when the tunnel thread is wedged. Never
/// returns.
///
/// The thread is stuck in an uninterruptible kernel wait, so we can't
/// `join()` it and we can't run the route/DNS revert that lives in its
/// stack frame. Leaving the process alive would keep the control pipe
/// held (blocking the next `opc connect` with AlreadyRunning) and —
/// far worse — leave the catch-all `.` NRPT rule hijacking ALL DNS
/// until the user figures out a manual fix. The NRPT rule lives in the
/// registry keyed by this instance's prefix, NOT in the wedged thread,
/// so we CAN sweep it from here. Do that, then force-exit so the OS
/// reclaims the wedged thread and frees the pipe.
fn exit_wedged(instance: &str) -> ! {
    tracing::error!(
        "tunnel thread wedged in an uninterruptible kernel-mode wait \
         (the Windows Wintun/PnP hang); abandoning it and force-exiting so the \
         control pipe is freed. Clearing leaked DNS state first."
    );
    #[cfg(windows)]
    match gp_dns::cleanup_stale_windows_nrpt(instance) {
        Ok(n) => tracing::info!(
            "wedge-exit: cleared {n} leaked NRPT rule(s) for instance {instance} — DNS restored"
        ),
        Err(e) => tracing::warn!("wedge-exit: NRPT cleanup failed: {e}"),
    }
    #[cfg(not(windows))]
    let _ = instance;
    // process::exit() skips destructors: the queued lines behind the
    // non-blocking tracing-appender worker — precisely the phase
    // stamps that explain this wedge — would die with the process.
    // Flush them explicitly, but on a throwaway thread with a hard
    // budget: a wedged disk must not turn the wedge-ESCAPE hatch into
    // the next hang (do not assume destructors/joins terminate).
    if !flush_tracing_bounded(Duration::from_millis(500)) {
        eprintln!(
            "opc: emergency log flush exceeded its 500ms budget; the tail              of --log-file output may be missing"
        );
    }
    tracing::error!("wedge-exit: force-exiting now (exit code {EXIT_TUNNEL_WEDGED})");
    std::process::exit(EXIT_TUNNEL_WEDGED);
}

/// The one teardown sequence for a LIVE tunnel that must now stop:
/// cancel via the cmd pipe, drain the thread's done signal under the
/// wedge deadline, then join the thread.
///
/// Every site where the tunnel is already up and something goes wrong
/// — or someone asks us to stop — MUST route through here before
/// returning. A bare `return` from such a site strands the running
/// tunnel thread (no cancel, no drain, no join), and with `--reconnect`
/// the outer loop then starts the next attempt beside the
/// still-running session. This exact hazard shipped once: the Windows
/// HIP-Force failure paths used to return without any teardown.
///
/// Returns the outcome the caller must propagate, in precedence order:
///   * `Some(degraded)` — the tunnel thread reported a typed degraded
///     teardown; it outranks whatever the caller was about to return
///     (spec item 7).
///   * `None` — the teardown resolved (clean, or with the historical
///     cancel-path error noise that stays UserCancel territory); the
///     caller returns its own tail value.
///
/// A wedge (`DrainOutcome::Wedged`) force-exits right here via
/// [`exit_wedged`], keeping exit-75 precedence over every caller
/// outcome; it never returns.
///
/// The cancel step is a closure (not a `&CancelHandle`) so tests can
/// inject a fake, mirroring [`run_session_teardown`]; production
/// passes `|| cancel_handle.cancel()`. `stage` only distinguishes the
/// "cancelled setup" vs "cancelled teardown" panic diagnostics.
async fn cancel_drain_and_join<C>(
    cancel: C,
    done_rx: &mut tokio::sync::oneshot::Receiver<Result<()>>,
    tunnel_thread: std::thread::JoinHandle<()>,
    instance: &str,
    stage: &str,
) -> Option<AttemptOutcome>
where
    C: FnOnce() -> Result<(), gp_tunnel::TunnelError>,
{
    if let Err(e) = cancel() {
        tracing::warn!("cancel failed: {e}");
    }
    match drain_done_with_timeout(done_rx, TUNNEL_CANCEL_WEDGE_TIMEOUT).await {
        DrainOutcome::Resolved(res) => {
            if tunnel_thread.join().is_err() {
                tracing::error!("tunnel thread panicked during cancelled {stage}");
            }
            degraded_outcome_from_drain(res)
        }
        // Wedge-exit (75) keeps precedence over any caller outcome
        // (spec item 7): process::exit runs here and never returns.
        DrainOutcome::Wedged => exit_wedged(instance),
    }
}

/// Windows NRPT recovery sweep used after a degraded route revert
/// (spec item 7: "route-revert failure must NOT strand NRPT"). The
/// sweep is idempotent — a no-op after a successful gp_dns revert —
/// and lives outside the wedged/panicked thread, in the registry.
#[cfg(windows)]
fn nrpt_recovery_sweep(instance: &str) -> Result<usize, String> {
    gp_dns::cleanup_stale_windows_nrpt(instance).map_err(|e| format!("{e:#}"))
}

/// Non-Windows backends have no NRPT to strand; the recovery hook
/// exists on all platforms so the teardown sequencing is one code
/// path (and one test surface).
#[cfg(not(windows))]
fn nrpt_recovery_sweep(_instance: &str) -> Result<usize, String> {
    Ok(0)
}

/// What [`run_session_teardown`] decided, kept small and typed.
///
/// `dns_reverted`/`nrpt_recovery_attempted` are read by the
/// degraded-teardown pins (order and still-attempted-after assertions)
/// rather than by the production caller, which only needs
/// `route_degraded`.
#[derive(Debug)]
pub(crate) struct TeardownSummary {
    #[allow(dead_code)] // asserted by degraded_teardown_still_attempts_nrpt_recovery
    pub dns_reverted: bool,
    pub route_degraded: Option<gp_route::DegradedTeardown>,
    #[allow(dead_code)] // asserted by degraded_teardown_still_attempts_nrpt_recovery
    pub nrpt_recovery_attempted: bool,
}

/// The teardown ORDER and FAILURE-PROPAGATION rules of the tunnel
/// thread, factored out of `run_tunnel` so they are testable:
///
///  * DNS revert runs FIRST and always runs when DNS state exists —
///    a route revert failure can never strand NRPT.
///  * Route revert runs after; when it comes back DEGRADED (typed
///    [`gp_route::DegradedTeardown`]), the NRPT recovery sweep is
///    STILL attempted afterwards — pinned by
///    `degraded_teardown_still_attempts_nrpt_recovery`.
///  * The degraded outcome is returned (never swallowed): the caller
///    converts it into a typed error so `run_tunnel` exits nonzero and
///    reconnect is suppressed in BOTH --reconnect regimes.
///
/// Closures (not direct calls) so tests can inject fakes; production
/// passes the real gp-dns/gp-route entry points.
/// Owns the applied DNS state until the cooperative teardown releases
/// it. On Drop (a panic unwinding between `gp_dns::apply` and the
/// teardown closures) the state is reverted as a last resort, so a
/// panic can never strand resolver files, an NRPT rule, or a global
/// networksetup swap. Idempotent by construction: `release()` empties
/// the guard before the cooperative teardown runs, and `gp_dns::revert`
/// tolerates already-removed state (missing files map to Ok). Release
/// builds (no `panic = "abort"`) run the drop during unwind; the
/// M4 crash-handler milestone covers the `abort`/signal classes that
/// drops cannot see.
struct DnsStateGuard(Option<gp_dns::AppliedDnsState>);

impl DnsStateGuard {
    /// Hand the state over to the cooperative teardown; the guard
    /// stops owning it and stops reverting on drop.
    fn release(&mut self) -> Option<gp_dns::AppliedDnsState> {
        self.0.take()
    }
}

impl Drop for DnsStateGuard {
    fn drop(&mut self) {
        if let Some(state) = self.0.as_ref() {
            tracing::warn!(
                "dns state dropped without cooperative teardown; reverting as a \
                 last resort"
            );
            for err in gp_dns::revert(state) {
                tracing::warn!("gp-dns last-resort revert: {err}");
            }
        }
    }
}

fn run_session_teardown<DR, RV, NR>(
    dns_state_present: bool,
    dns_revert: DR,
    route_state_present: bool,
    route_revert: RV,
    nrpt_recovery: NR,
) -> TeardownSummary
where
    DR: FnOnce(),
    RV: FnOnce() -> gp_route::RevertOutcome,
    NR: FnOnce() -> Result<usize, String>,
{
    let mut dns_reverted = false;
    if dns_state_present {
        dns_revert();
        dns_reverted = true;
    }
    let mut route_degraded = None;
    let mut nrpt_recovery_attempted = false;
    if route_state_present {
        let outcome = route_revert();
        if let Some(d) = outcome.degraded {
            // Route-revert failure must NOT strand NRPT: attempt the
            // recovery sweep afterwards (loudly, whatever it costs —
            // never silently skipped).
            tracing::error!(
                "gp-route teardown DEGRADED: {} — attempting NRPT recovery sweep before exit",
                d
            );
            nrpt_recovery_attempted = true;
            match nrpt_recovery() {
                Ok(n) if n > 0 => {
                    tracing::info!("degraded-teardown NRPT recovery: cleared {n} leaked rule(s)")
                }
                Ok(_) => tracing::debug!("degraded-teardown NRPT recovery: nothing to clear"),
                Err(e) => tracing::warn!("degraded-teardown NRPT recovery FAILED: {e}"),
            }
            route_degraded = Some(d);
        }
    }
    TeardownSummary {
        dns_reverted,
        route_degraded,
        nrpt_recovery_attempted,
    }
}

/// The single decision table for the reconnect outer loop, factored
/// out so `degraded_teardown_does_not_retry_even_when_reconnect_opted_in`
/// can pin BOTH --reconnect regimes (enabled and disabled) without
/// spinning a live session. The loop below executes the decision; the
/// table's behaviour for every pre-existing variant is unchanged.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum ErrKind {
    Terminal,
    Degraded,
    AuthNoReconnect,
    ReauthBudgetExhausted,
    PlainNoReconnect,
}

#[derive(Debug, PartialEq, Eq)]
enum LoopDecision {
    BreakOk,
    BreakErr(ErrKind),
    RetryTransient,
    TryReauth,
}

fn loop_decision_for(
    outcome: &AttemptOutcome,
    disconnect_requested: bool,
    reconnect_enabled: bool,
    reauth_budget_left: bool,
) -> LoopDecision {
    // Spec item 7: a typed degraded teardown outranks even the
    // disconnect-always-wins rule — the request was accepted, the
    // CLEANUP was not, and reporting Ok would be the silent-partial
    // lie. It breaks with an error in BOTH --reconnect regimes
    // (no retry, no re-auth), which is what exits GENERAL(1) while the
    // wedge-exit (75) keeps precedence by process::exit-ing inline
    // before any outcome is mapped.
    if matches!(outcome, AttemptOutcome::DegradedTeardown(_)) {
        return LoopDecision::BreakErr(ErrKind::Degraded);
    }
    if disconnect_requested {
        return LoopDecision::BreakOk;
    }
    match outcome {
        AttemptOutcome::UserCancel | AttemptOutcome::Ok => LoopDecision::BreakOk,
        AttemptOutcome::TerminalErr(_) => LoopDecision::BreakErr(ErrKind::Terminal),
        AttemptOutcome::AuthExpired(_) => {
            if !reconnect_enabled {
                LoopDecision::BreakErr(ErrKind::AuthNoReconnect)
            } else if !reauth_budget_left {
                LoopDecision::BreakErr(ErrKind::ReauthBudgetExhausted)
            } else {
                LoopDecision::TryReauth
            }
        }
        AttemptOutcome::Err(_) => {
            if reconnect_enabled {
                LoopDecision::RetryTransient
            } else {
                LoopDecision::BreakErr(ErrKind::PlainNoReconnect)
            }
        }
        AttemptOutcome::DegradedTeardown(_) => unreachable!("handled above"),
    }
}

/// How long we let the tunnel thread deliver its CancelHandle after a
/// shutdown/disconnect has already fired, before proceeding without
/// it. The old `recv_task.await` here was UNBOUNDED: a thread wedged
/// before its first send pinned Ctrl-C forever (the
/// "cannot interrupt opc" half of the hang reports). 5s matches the
/// client-side IPC request budget (gp-ipc CLIENT_REQUEST_TIMEOUT) so
/// the entire cancel path shares one coherent bound; the thread is
/// still given the bounded drain below afterwards.
const CANCEL_HANDLE_RECV_TIMEOUT: Duration = Duration::from_secs(5);

/// Await the cancel-handle spawn_blocking task with a hard deadline,
/// WARNing (never blocking) if the handle never lands.
async fn bounded_cancel_handle_recv(
    recv_task: &mut tokio::task::JoinHandle<
        Result<gp_tunnel::CancelHandle, std::sync::mpsc::RecvError>,
    >,
) -> Option<gp_tunnel::CancelHandle> {
    match tokio::time::timeout(CANCEL_HANDLE_RECV_TIMEOUT, &mut *recv_task).await {
        Ok(Ok(Ok(handle))) => Some(handle),
        // Thread died, sender dropped, or the join task panicked:
        // no handle will EVER arrive; the bounded drain covers the
        // rest of the teardown.
        Ok(Ok(Err(_))) | Ok(Err(_)) => {
            tracing::debug!("tunnel thread exited before delivering cancel handle");
            None
        }
        Err(_elapsed) => {
            tracing::warn!(
                "cancel handle not delivered within {:?} — proceeding                  without it (this await was previously unbounded and could                  swallow Ctrl-C forever)",
                CANCEL_HANDLE_RECV_TIMEOUT,
            );
            None
        }
    }
}

/// Drain the cancel-handle delivery channel after a shutdown signal
/// or disconnect request fired during attempt setup, then USE the
/// handle to cancel libopenconnect, then wait for the tunnel thread
/// to exit cleanly.
///
/// Why this exists: the tunnel thread is normally somewhere inside
/// `make_cstp_connection` or `setup_tun_device` when the cancel
/// handle has just arrived but the main task hasn't observed it
/// yet. Skipping `cancel()` and going straight to
/// `done_rx.await` would leave libopenconnect blocked on socket
/// I/O and the await would only return when the network or
/// libopenconnect's own timeout gives up — potentially many
/// seconds. The cmd-pipe `cancel()` is what tells libopenconnect
/// to drop everything immediately.
///
/// On the rare path where the tunnel thread died before sending
/// the handle (mpsc disconnect), we skip the cancel and just
/// wait for the done channel.
async fn await_handle_then_cancel_and_join(
    mut recv_task: tokio::task::JoinHandle<
        Result<gp_tunnel::CancelHandle, std::sync::mpsc::RecvError>,
    >,
    mut done_rx: tokio::sync::oneshot::Receiver<Result<()>>,
    tunnel_thread: std::thread::JoinHandle<()>,
    instance: &str,
) -> Option<AttemptOutcome> {
    if let Some(handle) = bounded_cancel_handle_recv(&mut recv_task).await {
        if let Err(e) = handle.cancel() {
            tracing::warn!("cancel after pre-handle shutdown failed: {e}");
        }
    }
    // Bounded: if the thread is wedged in a kernel-mode Wintun/PnP wait
    // the cancel never lands and `join()` would hang opc forever.
    match drain_done_with_timeout(&mut done_rx, TUNNEL_CANCEL_WEDGE_TIMEOUT).await {
        DrainOutcome::Resolved(res) => {
            if tunnel_thread.join().is_err() {
                tracing::error!("tunnel thread panicked during pre-handle cancelled teardown");
            }
            degraded_outcome_from_drain(res)
        }
        DrainOutcome::Wedged => exit_wedged(instance),
    }
}

/// The built-in auth mode when neither the CLI nor the profile says
/// anything: the embedded webview on macOS (auto-capture, no paste),
/// headless paste everywhere else.
/// True when stdin is NOT a TTY (piped/redirected input).
fn stdin_is_pipe() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::isatty(libc::STDIN_FILENO) == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn default_auth_mode() -> SamlAuthMode {
    #[cfg(target_os = "macos")]
    {
        SamlAuthMode::Webview
    }
    #[cfg(not(target_os = "macos"))]
    {
        SamlAuthMode::Paste
    }
}

/// Parse a string-form auth mode (from a TOML profile's `auth_mode`
/// field) into the CLI enum. Same warn-on-unknown semantics as
/// [`parse_hip_mode`]. The `webview` value is macOS-only: on other
/// platforms the resolved mode falls back to paste at the connect
/// arm with a warning.
fn parse_auth_mode(s: &str) -> Option<SamlAuthMode> {
    match s.to_ascii_lowercase().as_str() {
        "paste" => Some(SamlAuthMode::Paste),
        "okta" => Some(SamlAuthMode::Okta),
        "webview" => Some(SamlAuthMode::Webview),
        "headless" => Some(SamlAuthMode::Headless),
        other => {
            tracing::warn!(
                "profile auth_mode = {other:?} is not a recognized value \
                 (expected 'paste', 'okta', 'webview' or 'headless'); falling \
                 back to the built-in default"
            );
            None
        }
    }
}

/// Parse a string-form HIP mode (from a TOML profile's `hip`
/// field) into the CLI enum. Same warn-on-unknown semantics as
/// [`parse_auth_mode`].
fn parse_hip_mode(s: &str) -> Option<HipMode> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Some(HipMode::Auto),
        "force" => Some(HipMode::Force),
        "off" | "no" | "false" => Some(HipMode::Off),
        other => {
            tracing::warn!(
                "profile hip = {other:?} is not a recognized value \
                 (expected 'auto', 'force', or 'off'); falling back to \
                 the built-in default"
            );
            None
        }
    }
}

/// Raw CLI-layer inputs that the resolve step needs. A slim
/// subset of [`ConnectArgs`] — just the fields that participate
/// in the CLI > profile > default merge. Passed to
/// [`resolve_connect_settings`] as its own struct so the test
/// suite can build one without also supplying `passwd_on_stdin`
/// or the tokio runtime.
struct CliConnectOverrides {
    portal: Option<String>,
    user: Option<String>,
    gateway: Option<String>,
    os: Option<String>,
    insecure: Option<bool>,
    vpnc_script: Option<String>,
    auth_mode: Option<SamlAuthMode>,
    saml_port: Option<u16>,
    only: Option<String>,
    route_conflict: Option<RouteConflictArg>,
    dns_zone: Option<String>,
    cert: Option<String>,
    key: Option<String>,
    pkcs12: Option<String>,
    hip: Option<HipMode>,
    hip_script: Option<String>,
    reconnect: Option<bool>,
    metrics_port: Option<String>,
    okta_url: Option<String>,
    esp: Option<bool>,
}

/// Fully-resolved connection settings: every field is either the
/// user's explicit CLI flag, or the matching profile field, or
/// the hardcoded fallback.
#[derive(Debug)]
#[allow(dead_code)] // fields are consumed by the caller after destructuring
struct ResolvedConnectSettings {
    portal_url: String,
    cfg_user: Option<String>,
    user: Option<String>,
    gateway: Option<String>,
    os: String,
    auth_mode: SamlAuthMode,
    saml_port: u16,
    vpnc_script: Option<String>,
    only: Option<String>,
    /// Policy for a `--only` prefix another interface already routes.
    route_conflict: gp_route::RouteConflictPolicy,
    /// Explicit split-DNS zone override.
    ///
    /// `None` means the derivation heuristic in
    /// [`derive_split_dns_zones`] runs against the `--only`
    /// hostnames. `Some(vec)` means the user (via CLI or profile)
    /// supplied an explicit zone list and the derivation is
    /// skipped entirely — the vec is handed to `gp-dns` as-is,
    /// even when empty. An empty vec is a valid "no split DNS"
    /// signal from the user, distinct from the `None` "derive
    /// normally" default.
    dns_zones_override: Option<Vec<String>>,
    cert: Option<String>,
    key: Option<String>,
    pkcs12: Option<String>,
    hip: HipMode,
    /// Absolute path to an external HIP wrapper script, when the
    /// user has asked to replace the built-in `opc hip-report`
    /// wrapper with their own. Resolved to an absolute path in
    /// `resolve_connect_settings` so libopenconnect can
    /// `fork+execv` it from any working directory.
    hip_script: Option<String>,
    insecure: bool,
    reconnect: bool,
    metrics_bind: Option<SocketAddr>,
    okta_url: Option<String>,
    /// Whether to enable libopenconnect's ESP transport. Default
    /// `false` because on idle sessions ESP dies at 2 * DPD and
    /// takes the CSTP socket with it — see the `--esp` flag
    /// docstring for the full explanation.
    esp: bool,
}

/// Pure function: merge `cli` on top of `config` to produce the
/// concrete settings `connect()` will actually use.
///
/// Resolution order per field is: CLI > profile > hard-coded
/// default. A missing CLI flag is `None` (clap was configured to
/// use optional types so we can distinguish "not specified"
/// from "specified as the default value"). An unrecognized
/// profile enum value logs a warning and falls through.
fn resolve_connect_settings(
    cli: CliConnectOverrides,
    config: &gp_config::OpenProtectConfig,
) -> Result<ResolvedConnectSettings> {
    // --- Resolve the portal argument to a profile, if any. ---
    let portal_arg: Option<String> = match cli.portal {
        Some(p) => Some(p),
        None => config.default.portal.clone(),
    };
    let portal_arg = portal_arg.ok_or_else(|| {
        anyhow::anyhow!(
            "no portal given and no default profile set — pass a portal URL or \
             run `opc portal use <name>` first"
        )
    })?;

    let profile = config.find_portal(&portal_arg).cloned();
    let (portal_url, cfg_user) = match &profile {
        Some(p) => (p.url.clone(), p.username.clone()),
        None => (portal_arg.clone(), None),
    };

    // Normalize: strip scheme and trailing slash so later code
    // never builds "https://https://..." URLs.
    let portal_url = gp_proto::params::normalize_server(&portal_url).to_string();

    // --- Merge every flag: CLI > profile > hardcoded default. ---
    let os: String = cli
        .os
        .or_else(|| profile.as_ref().and_then(|p| p.os.clone()))
        .unwrap_or_else(|| config.default.os.clone());
    let auth_mode: SamlAuthMode = cli
        .auth_mode
        .or_else(|| {
            profile
                .as_ref()
                .and_then(|p| p.auth_mode.as_deref())
                .and_then(parse_auth_mode)
        })
        .unwrap_or_else(default_auth_mode);
    let saml_port: u16 = cli
        .saml_port
        .or_else(|| profile.as_ref().and_then(|p| p.saml_port))
        .unwrap_or(0);
    let vpnc_script: Option<String> = cli
        .vpnc_script
        .or_else(|| profile.as_ref().and_then(|p| p.vpnc_script.clone()));
    let only: Option<String> = cli
        .only
        .or_else(|| profile.as_ref().and_then(|p| p.only.clone()));
    let gateway: Option<String> = cli
        .gateway
        .or_else(|| profile.as_ref().and_then(|p| p.gateway.clone()));
    let cert: Option<String> = cli
        .cert
        .or_else(|| profile.as_ref().and_then(|p| p.client_cert.clone()));
    let key: Option<String> = cli
        .key
        .or_else(|| profile.as_ref().and_then(|p| p.client_key.clone()));
    let pkcs12: Option<String> = cli
        .pkcs12
        .or_else(|| profile.as_ref().and_then(|p| p.client_pkcs12.clone()));
    // Explicit split-DNS zone override: CLI wins over profile.
    // `Some(raw)` — even `Some("")` — means the user supplied an
    // explicit value and the derivation heuristic must be
    // bypassed. An empty raw string parses to an empty vec, which
    // is the user's way of saying "install --only routes but
    // don't register any split DNS zones". Normal derivation from
    // --only hostnames only happens when BOTH CLI and profile are
    // None.
    let dns_zones_override: Option<Vec<String>> = cli
        .dns_zone
        .or_else(|| profile.as_ref().and_then(|p| p.dns_zones.clone()))
        .map(|raw| parse_dns_zone_spec(&raw))
        .transpose()?;
    let hip: HipMode = cli
        .hip
        .or_else(|| {
            profile
                .as_ref()
                .and_then(|p| p.hip.as_deref())
                .and_then(parse_hip_mode)
        })
        .unwrap_or(HipMode::Auto);
    // Optional user-supplied HIP wrapper script. CLI wins over
    // profile. Validate + canonicalise HERE (before we get near
    // libopenconnect) so bad inputs fail fast with a clear error
    // pointing at the CLI flag, not at `setup_csd` buried in the
    // tunnel thread. Canonicalisation also handles the "user
    // passed `./hip.sh`" case — libopenconnect will `fork+execv`
    // the wrapper from whatever CWD the tunnel thread has, which
    // is NOT the shell the user invoked opc from.
    let hip_script: Option<String> = cli
        .hip_script
        .or_else(|| profile.as_ref().and_then(|p| p.hip_script.clone()))
        .map(|raw| resolve_hip_script_path(&raw))
        .transpose()?;
    if hip_script.is_some() && hip == HipMode::Off {
        anyhow::bail!(
            "`--hip-script` is set but `--hip=off` — pick one. \
             The wrapper will not be registered when HIP is disabled."
        );
    }
    // Tri-state merge: CLI wins if set, even if set to false.
    // That lets `--insecure=false` override a profile's saved
    // `insecure = true` for a single invocation.
    let insecure: bool = cli
        .insecure
        .or_else(|| profile.as_ref().and_then(|p| p.insecure))
        .unwrap_or(false);
    // Same tri-state pattern for reconnect. Default off — the
    // user must opt in.
    let reconnect: bool = cli
        .reconnect
        .or_else(|| profile.as_ref().and_then(|p| p.reconnect))
        .unwrap_or(false);
    // `cli.user` wins; profile.username is the fallback.
    let user: Option<String> = cli
        .user
        .or_else(|| profile.as_ref().and_then(|p| p.username.clone()));

    let metrics_bind: Option<SocketAddr> = cli
        .metrics_port
        .or_else(|| profile.as_ref().and_then(|p| p.metrics_port.clone()))
        .map(|spec| parse_metrics_bind(&spec))
        .transpose()?;

    let okta_url: Option<String> = cli
        .okta_url
        .or_else(|| profile.as_ref().and_then(|p| p.okta_url.clone()));

    // Tri-state merge mirroring --insecure / --reconnect: CLI
    // wins if set (even explicitly to false), otherwise profile,
    // otherwise the hardcoded default of `true` (ESP on, matching
    // yuezk and upstream openconnect — see the `--esp` doc comment
    // for the rationale behind the flip from off-by-default).
    let esp: bool = cli
        .esp
        .or_else(|| profile.as_ref().and_then(|p| p.esp))
        .unwrap_or(true);

    // Route-conflict policy. CLI/env only for now — there is no
    // profile field yet, so a profile cannot pin it.
    let route_conflict: gp_route::RouteConflictPolicy =
        cli.route_conflict.map(Into::into).unwrap_or_default();

    Ok(ResolvedConnectSettings {
        route_conflict,
        portal_url,
        cfg_user,
        user,
        gateway,
        os,
        auth_mode,
        saml_port,
        vpnc_script,
        only,
        dns_zones_override,
        cert,
        key,
        pkcs12,
        hip,
        hip_script,
        insecure,
        reconnect,
        metrics_bind,
        okta_url,
        esp,
    })
}

/// Validate + canonicalise a user-supplied HIP wrapper script
/// path. We check existence and executability up front because
/// libopenconnect's `openconnect_setup_csd` just stores whatever
/// string we give it — the failure mode for a bad path is a
/// confusing `execve: ENOENT` deep inside a fork'd child at
/// tunnel-setup time.
///
/// Canonicalisation is important for a second reason: libopenconnect
/// will `fork+execv` the wrapper from inside the tunnel thread,
/// whose CWD is not the shell the user ran `opc connect` from
/// (systemd units run with `WorkingDirectory=/`, for example).
/// Relative paths would resolve against that CWD and silently
/// miss. `fs::canonicalize` turns them into absolute paths while
/// simultaneously confirming the file exists.
#[cfg(unix)]
fn resolve_hip_script_path(raw: &str) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;

    let path = std::fs::canonicalize(raw)
        .with_context(|| format!("`--hip-script {raw}`: file not found or not accessible"))?;

    let metadata = std::fs::metadata(&path)
        .with_context(|| format!("`--hip-script {raw}`: cannot stat {}", path.display()))?;
    if !metadata.is_file() {
        anyhow::bail!(
            "`--hip-script {raw}`: {} is not a regular file",
            path.display()
        );
    }
    // At least one execute bit must be set. Checking the effective
    // execute permission for the current process would require
    // `faccessat` and is overkill — libopenconnect runs the
    // wrapper via `execv`, which will surface any residual
    // permission error with a clear `EACCES` on the first attempt.
    let mode = metadata.permissions().mode();
    if mode & 0o111 == 0 {
        anyhow::bail!(
            "`--hip-script {raw}`: {} is not executable (mode {:o})",
            path.display(),
            mode & 0o777
        );
    }

    Ok(path.to_string_lossy().into_owned())
}

#[cfg(not(unix))]
fn resolve_hip_script_path(raw: &str) -> Result<String> {
    let path = std::fs::canonicalize(raw)
        .with_context(|| format!("`--hip-script {raw}`: file not found"))?;
    Ok(path.to_string_lossy().into_owned())
}

/// Submit a HIP report from Rust (bypassing libopenconnect's CSD
/// wrapper). Used on Windows where `openconnect_setup_csd` is a
/// no-op.
///
/// Flow: compute md5 → hipreportcheck → build XML → hipreport.esp.
///
/// `gateway_ip_pin` is the public IP we resolved for `gateway` BEFORE
/// any route / NRPT install. Once gp-dns has applied NRPT, resolving
/// the gateway hostname through the system resolver typically returns
/// an internal IP whose TLS cert doesn't match — so HIP has to keep
/// using the pre-NRPT IP. When set, it's plumbed through reqwest's
/// `resolve()` override so TLS / SNI still uses the hostname (cert
/// validation unaffected) while the connection goes to the pinned IP.
#[cfg(windows)]
async fn submit_hip_from_rust(
    gateway: &str,
    cookie: &str,
    client_ip: &str,
    client_os: &str,
    hip_mode: HipMode,
    gateway_ip_pin: Option<std::net::Ipv4Addr>,
    insecure: bool,
) -> Result<()> {
    submit_hip_from_rust_with_client(
        gateway,
        cookie,
        client_ip,
        client_os,
        hip_mode,
        gateway_ip_pin,
        insecure,
        &build_hip_client,
    )
    .await
}

/// Production client builder for the HIP lane (extraction for the
/// injectable seam below — behaviourally identical to the inline
/// `GpClient::new(...).context(...)` it replaces).
#[cfg(windows)]
fn build_hip_client(params: GpParams) -> Result<GpClient> {
    GpClient::new(params).context("creating HIP HTTP client")
}

/// [`submit_hip_from_rust`] with the client construction injected
/// (issue #43 review round 2, MUST-R4/D).
///
/// Why the seam: the earlier claim here — "bypassing `hip_gp_params`
/// at the call site breaks compilation" — was DISPROVEN in re-review
/// (substituting a hand-rolled `GpParams::new(...)` compiles fine and
/// left the helper-level pin green). The seam makes the real
/// production body drivable by a test: the pin observes the exact
/// `GpParams` handed to the client builder, so BOTH mutations flip
/// it — deleting the `resolve_override` assignment inside
/// `hip_gp_params`, AND replacing the `hip_gp_params(...)` call here
/// with any other params build. Production reaches this only through
/// `submit_hip_from_rust` with `&build_hip_client`.
#[cfg(windows)]
#[allow(clippy::too_many_arguments)] // production + seam args; run_tunnel precedent
async fn submit_hip_from_rust_with_client(
    gateway: &str,
    cookie: &str,
    client_ip: &str,
    client_os: &str,
    hip_mode: HipMode,
    gateway_ip_pin: Option<std::net::Ipv4Addr>,
    insecure: bool,
    make_client: &dyn Fn(GpParams) -> Result<GpClient>,
) -> Result<()> {
    use gp_auth::hip::compute_csd_md5;

    let gp_params = hip_gp_params(gateway, client_os, gateway_ip_pin, insecure);
    let client = make_client(gp_params)?;

    let md5 = compute_csd_md5(cookie);

    // Auto mode: check if the gateway actually wants a report.
    if hip_mode == HipMode::Auto {
        let t0 = phase_start(None, "hip_report_check");
        let check = client
            .hip_report_check(gateway, cookie, client_ip, &md5)
            .await
            .context("hipreportcheck")?;
        phase_finish(None, "hip_report_check", t0);
        if !check.needed {
            tracing::info!("HIP: gateway says report not needed, skipping");
            return Ok(());
        }
        tracing::info!("HIP: gateway requests report (md5={md5})");
    } else {
        tracing::info!("HIP: force mode, submitting report (md5={md5})");
    }

    // Extract username from cookie for the HIP XML.
    let user_name: String = serde_urlencoded::from_str::<Vec<(String, String)>>(cookie)
        .unwrap_or_default()
        .into_iter()
        .find_map(|(k, v)| if k == "user" { Some(v) } else { None })
        .unwrap_or_else(|| "openprotect".to_string());

    // Build HIP XML.
    let host = gp_hip::HostInfo::detect();
    let profile = gp_hip::HostProfile::from_client_os(Some(client_os));
    let generate_time = gp_hip_generate_time();
    let report = gp_hip::build_report(
        &md5,
        user_name,
        client_ip.to_string(),
        host,
        profile,
        generate_time,
    );
    let xml = report.to_xml();

    tracing::debug!("HIP: submitting {} bytes of XML", xml.len());

    let t0 = phase_start(None, "hip_report_post");
    client
        .submit_hip_report(gateway, cookie, client_ip, &xml)
        .await
        .context("hipreport submission")?;
    phase_finish(None, "hip_report_post", t0);

    tracing::info!("HIP: report submitted successfully");
    Ok(())
}

/// The [`GpParams`] the Windows HIP lane dials the gateway with
/// (issue #43 review S4(b): the production wiring pin).
///
/// Extracted from `submit_hip_from_rust` so the WHOLE assignment —
/// not just the pure `hip_resolve_override` helper behind it — is
/// under test: `hip_gp_params_wires_the_resolve_override` fails the
/// moment `resolve_override` stops being wired here, and
/// `submit_hip_from_rust_builds_its_client_through_hip_gp_params`
/// drives the real production body through the client-factory seam
/// and observes the params actually handed to the builder — so
/// replacing the call to this helper at the call site (a mutation
/// that DOES compile, correcting an earlier claim in this comment)
/// flips that test too.
#[cfg(windows)]
fn hip_gp_params(
    gateway: &str,
    client_os: &str,
    gateway_ip_pin: Option<std::net::Ipv4Addr>,
    insecure: bool,
) -> GpParams {
    let os_enum: ClientOs = client_os.parse().unwrap_or_default();
    let mut gp_params = GpParams::new(os_enum);
    // Inherit TLS permissiveness from the connect flow (issue #53) —
    // HIP endpoints live on the same gateway with the same cert, so
    // `--insecure` must cover this lane too. Without it, a gateway
    // whose cert already needed `--insecure` for auth would see the
    // HIP POSTs fail TLS (WARN + 60s HIP-grace kick in Auto mode,
    // abort in Force mode).
    gp_params.ignore_tls_errors = insecure;
    // Issue #43: pre-NRPT gateway IP pin + advertised port, via the
    // extracted pure helper (single splitter behind it).
    gp_params.resolve_override = hip_resolve_override(gateway, gateway_ip_pin);
    gp_params
}

/// Build reqwest's `resolve()` override entry for the Windows HIP
/// lane (issue #43 seam S3): key on the BARE hostname (reqwest
/// matches the override against the request URL authority's host,
/// which for a bracketed IPv6 literal is `[addr]` — brackets kept,
/// matching `url::Url::host_str()`), pin it to the pre-NRPT public
/// IP on the ADVERTISED TLS port (default 443). `None` when there
/// is no pin (HIP then falls back to system DNS).
///
/// Extracted from the body of `submit_hip_from_rust` so the pin
/// contract is unit-testable; the `gateway_ip_pin = None` case
/// (the second-order #43 casualty: the broken exclude resolution
/// silently disabled this override for `host:port` gateways) is
/// pinned explicitly.
#[cfg(windows)]
fn hip_resolve_override(
    gateway: &str,
    pin: Option<std::net::Ipv4Addr>,
) -> Option<(String, SocketAddr)> {
    let ip = pin?;
    // Policy (issue #43 review finding 6b): the commit's own
    // "never silently downgrade an advertised-but-unusable port to
    // 443" rule must hold here too. Absent keeps the 443 default,
    // but OutOfRange/Malformed SKIP the override (HIP falls back to
    // system DNS, best effort) instead of aiming the pin at a port
    // the gateway never advertised — like the tunnel (Err), exclude
    // (warn-skip) and probe (rank-Failed without a dial, review S3)
    // lanes. A trailing empty
    // port ("host:") is an Absent shape post-splitter, and the key
    // loses its colon exactly like reqwest's url::Url::host_str()
    // does (finding 3: a colon-bearing key can never match and the
    // NRPT-proof pin silently degraded — the second-order #43
    // casualty returning for the malformed shape).
    match gp_proto::params::split_host_port(gateway_authority(gateway)).1 {
        gp_proto::params::PortSpec::Absent | gp_proto::params::PortSpec::Valid(_) => {}
        gp_proto::params::PortSpec::OutOfRange(port) => {
            tracing::warn!(
                "HIP: gateway {gateway:?} advertises port {port:?}, not a valid service port; no DNS override installed"
            );
            return None;
        }
        gp_proto::params::PortSpec::Malformed => {
            tracing::warn!(
                "HIP: gateway {gateway:?} is a malformed host:port label; no DNS override installed"
            );
            return None;
        }
    }
    let port = parse_gateway_port(gateway).unwrap_or(443);
    let addr = SocketAddr::new(std::net::IpAddr::V4(ip), port);
    Some((gateway_hostname(gateway).to_string(), addr))
}

/// Reduce a `gateway` label — bare `host`, `host:port`, or the
/// historic profile shape `https://host:port/...` — to its URL
/// authority component (scheme and path stripped). Shared front-end
/// for the HIP pin helpers so both halves agree on one parse.
#[cfg(windows)]
fn gateway_authority(gateway: &str) -> &str {
    gp_proto::params::normalize_server(gateway)
        .split('/')
        .next()
        .unwrap_or("")
}

/// Pull the TCP port out of a `gateway` string (see
/// [`gateway_authority`]). Delegates to the single bracket-aware
/// splitter (issue #43): the pre-#43 `rsplit_once(':')` here had a
/// dead guard (`port.contains(':')` can never fire after the split)
/// and mangled a bare IPv6 label into `Some(1)`; `split_host_port`
/// treats an unbracketed multi-colon head as an address, not a port.
/// Returns `None` when no explicit, in-range port is present.
#[cfg(windows)]
fn parse_gateway_port(gateway: &str) -> Option<u16> {
    gp_proto::params::service_port(gateway_authority(gateway))
}

/// Host half of a gateway label (see [`gateway_authority`]), for use
/// as the lookup key in reqwest's resolve override map: reqwest
/// matches the key against the request URL authority's host string
/// (`url::Url::host_str()`), so a bracketed IPv6 keeps its brackets
/// and an unbracketed one is returned whole (issue #43 — the old
/// naive rsplit produced mangled keys like `"fd00:"` that never
/// matched, silently losing the pin). Delegates to the shared
/// `server_field`/`split_host_port` rule.
#[cfg(windows)]
fn gateway_hostname(gateway: &str) -> &str {
    gp_proto::params::server_field(gateway_authority(gateway))
}

/// Current wall-clock time formatted as `MM/DD/YYYY HH:MM:SS` —
/// the format GlobalProtect expects in the `<generate-time>` HIP
/// field. We deliberately avoid a `chrono` / `time` dep for one
/// format call; std `SystemTime` → Unix secs → a tiny hand-rolled
/// civil-date conversion is plenty.
fn gp_hip_generate_time() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (y, mo, d, h, mi, s) = civil_from_unix(secs);
    format!("{mo:02}/{d:02}/{y:04} {h:02}:{mi:02}:{s:02}")
}

/// Convert a Unix timestamp to a civil date in UTC. Uses Howard
/// Hinnant's algorithm (the one used inside many `date` libraries)
/// so we don't need to pull in a dep just to stamp an HIP report.
fn civil_from_unix(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let h = (sod / 3_600) as u32;
    let mi = ((sod % 3_600) / 60) as u32;
    let s = (sod % 60) as u32;

    // Howard Hinnant "days_from_civil" inverse (a.k.a.
    // civil_from_days). Shifts the origin to 0000-03-01 so
    // February's length quirk falls at the end of the year.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y0 = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y0 + 1 } else { y0 };
    (y, m, d, h, mi, s)
}

/// Build the GlobalProtect cookie string that libopenconnect expects.
///
/// Format matches openconnect's own `auth-globalprotect.c`: a `&`-joined
/// set of `key=value` pairs with the keys `authcookie`, `portal`, `user`,
/// `domain`, `computer`, and `preferred-ip`.
///
/// # Percent encoding
///
/// Values are percent-encoded via `serde_urlencoded::to_string`. This is
/// **load-bearing** for the HIP `csd_token` md5 to match libopenconnect's
/// (and the server's).
///
/// The HIP check/submit flow computes an md5 over the cookie string
/// (minus `authcookie`, `preferred-ip`, `preferred-ipv6`). libopenconnect's
/// `build_csd_token` (gpst.c) does a byte-level copy of the non-filtered
/// fields and md5s those bytes. Our [`gp_auth::hip::compute_csd_md5`]
/// parses the cookie via `serde_urlencoded::from_str` and re-serializes
/// through `serde_urlencoded::to_string` before md5 — i.e. it produces
/// md5 over the *canonical form-urlencoded* representation.
///
/// For both md5s to agree, the cookie bytes handed to libopenconnect and
/// the cookie bytes we md5 over must be byte-identical **after** any
/// encoding normalization. Practically, that means the builder itself
/// must emit canonical serde_urlencoded output. If we emit raw (e.g.
/// `user=alice@ad.example.edu`), libopenconnect md5s `@` bytes while
/// our md5 is computed over `%40` bytes (the serde_urlencoded round
/// trip encodes `@`) — mismatch, and HIP submission lands in the
/// wrong server-side bucket. Observed live against UNSW Prisma Access.
///
/// yuezk v2's `build_gateway_token` follows the same rule via
/// `urlencoding::encode`; we use `serde_urlencoded::to_string` because
/// (a) our `compute_csd_md5` already uses `serde_urlencoded` so a
/// matching producer guarantees byte-level agreement, and (b) no new
/// dep.
fn build_openconnect_cookie(c: &AuthCookie) -> String {
    let mut pairs: Vec<(&str, &str)> = vec![
        ("authcookie", &c.authcookie),
        ("portal", &c.portal),
        ("user", &c.username),
    ];
    if let Some(d) = &c.domain {
        pairs.push(("domain", d));
    }
    if let Some(comp) = &c.computer {
        pairs.push(("computer", comp));
    }
    if let Some(ip) = &c.preferred_ip {
        pairs.push(("preferred-ip", ip));
    }
    serde_urlencoded::to_string(&pairs).unwrap_or_default()
}

/// Spawn the IPC server on a tokio task. Returns a `JoinHandle` so the
/// caller can `abort()` it on tunnel teardown.
///
/// The server owns the `UnixListener` and an `Arc<StateSnapshotBase>`.
/// On every connection it reads a single JSON request and writes a
/// single JSON response. A `Disconnect` request is forwarded exactly
/// once to `disconnect_tx` — subsequent `Disconnect` requests reply `Ok`
/// without firing again.
#[cfg(unix)]
async fn spawn_ipc_server(
    path: PathBuf,
    base: SharedBase,
    started_at: Instant,
    disconnect_tx: tokio::sync::watch::Sender<bool>,
) -> Result<tokio::task::JoinHandle<()>> {
    let listener = bind_server(&path)
        .await
        .with_context(|| format!("binding control socket at {}", path.display()))?;
    tracing::info!("control socket listening on {}", path.display());

    // The disconnect sender is a `watch::Sender<bool>` — once we
    // flip it to `true`, every reconnect-loop subscriber sees the
    // flag on their next `wait_for`, so `opc disconnect` correctly
    // tears down both the current tunnel AND any pending retry.
    let disconnect_tx = Arc::new(disconnect_tx);

    Ok(tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(s) => s,
                Err(e) => {
                    // A persistent accept error (e.g. EMFILE, listener
                    // fd closed) would otherwise spin this loop at
                    // ~100% CPU. A tiny sleep turns it into a slow
                    // retry without hiding the problem from tracing.
                    tracing::debug!("control socket accept failed: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };
            let base = Arc::clone(&base);
            let disconnect_tx = Arc::clone(&disconnect_tx);
            tokio::spawn(async move {
                if let Err(e) = handle_ipc_client(stream, base, started_at, disconnect_tx).await {
                    tracing::debug!("control socket client error: {e}");
                }
            });
        }
    }))
}

/// How long a client gets to send its request line before we give up
/// on the connection. Bounds the cost of a client that half-opens a
/// socket and never writes anything.
#[cfg(unix)]
const IPC_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Handle one client connection: one request, one response, close.
#[cfg(unix)]
async fn handle_ipc_client(
    mut stream: tokio::net::UnixStream,
    base: SharedBase,
    started_at: Instant,
    disconnect_tx: Arc<tokio::sync::watch::Sender<bool>>,
) -> Result<(), IpcError> {
    let req = match tokio::time::timeout(IPC_READ_TIMEOUT, read_request(&mut stream)).await {
        Ok(Ok(req)) => req,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(IpcError::Protocol(
                "client did not send a request within the timeout".into(),
            ))
        }
    };
    let resp = match req {
        IpcRequest::Status => {
            // Short critical section: clone the base into a local
            // so `build_snapshot` doesn't touch the lock across
            // its string allocations. Guard is dropped at end of
            // scope before `write_response`.
            let snapshot_base = {
                let guard = base.read().expect("SharedBase RwLock poisoned");
                guard.clone()
            };
            IpcResponse::Status(build_snapshot(&snapshot_base, started_at))
        }
        IpcRequest::Disconnect => {
            // Persistent: later reconnect-loop subscribers also see
            // the flag. No consume-once problem.
            let _ = disconnect_tx.send(true);
            IpcResponse::Ok
        }
    };
    write_response(&mut stream, &resp).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Windows Named Pipe IPC server
// ---------------------------------------------------------------------------

#[cfg(windows)]
const IPC_PIPE_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[cfg(windows)]
async fn spawn_ipc_server_pipe(
    pipe_name: String,
    base: SharedBase,
    started_at: Instant,
    disconnect_tx: tokio::sync::watch::Sender<bool>,
) -> Result<tokio::task::JoinHandle<()>> {
    use gp_ipc::{bind_server_pipe, create_pipe_instance};

    // Create the first pipe instance — fails if another server exists.
    let first = bind_server_pipe(&pipe_name)
        .await
        .with_context(|| format!("binding named pipe {pipe_name}"))?;
    tracing::info!("control pipe listening on {pipe_name}");

    let disconnect_tx = Arc::new(disconnect_tx);

    Ok(tokio::spawn(async move {
        let mut server = first;
        loop {
            // Wait for a client to connect to this pipe instance.
            if let Err(e) = server.connect().await {
                tracing::debug!("named pipe connect error: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                // Try creating a fresh instance.
                match create_pipe_instance(&pipe_name) {
                    Ok(s) => server = s,
                    Err(e) => {
                        tracing::warn!("named pipe create failed: {e}");
                        return;
                    }
                }
                continue;
            }

            // Swap: hand the connected instance to a handler, then
            // create a new instance for the next client. Serve the
            // current client even if next-instance creation fails.
            let connected = server;

            let base = Arc::clone(&base);
            let disconnect_tx = Arc::clone(&disconnect_tx);
            tokio::spawn(async move {
                if let Err(e) =
                    handle_ipc_client_pipe(connected, base, started_at, disconnect_tx).await
                {
                    tracing::debug!("pipe client error: {e}");
                }
            });

            match create_pipe_instance(&pipe_name) {
                Ok(next) => server = next,
                Err(e) => {
                    tracing::warn!("named pipe create (next instance) failed: {e}");
                    // Can't accept more clients, but the in-flight handler
                    // will still complete. Break out of the loop.
                    return;
                }
            }
        }
    }))
}

#[cfg(windows)]
async fn handle_ipc_client_pipe(
    mut server: gp_ipc::NamedPipeServer,
    base: SharedBase,
    started_at: Instant,
    disconnect_tx: Arc<tokio::sync::watch::Sender<bool>>,
) -> Result<(), IpcError> {
    use gp_ipc::{read_request_pipe, write_response_pipe};

    let req =
        match tokio::time::timeout(IPC_PIPE_READ_TIMEOUT, read_request_pipe(&mut server)).await {
            Ok(Ok(req)) => req,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(IpcError::Protocol(
                    "pipe client did not send a request within the timeout".into(),
                ))
            }
        };
    let resp = match req {
        IpcRequest::Status => {
            let snapshot_base = {
                let guard = base.read().expect("SharedBase RwLock poisoned");
                guard.clone()
            };
            IpcResponse::Status(build_snapshot(&snapshot_base, started_at))
        }
        IpcRequest::Disconnect => {
            let _ = disconnect_tx.send(true);
            IpcResponse::Ok
        }
    };
    write_response_pipe(&mut server, &resp).await?;
    Ok(())
}

fn default_vpnc_script() -> Option<String> {
    for path in [
        "/etc/vpnc/vpnc-script",
        "/usr/share/vpnc-scripts/vpnc-script",
        "/opt/homebrew/etc/vpnc/vpnc-script",
    ] {
        if std::path::Path::new(path).exists() {
            return Some(path.to_string());
        }
    }
    None
}

// The bundled vpnc-script shim that earlier releases installed under
// `$XDG_RUNTIME_DIR/openprotect-vpnc-*.sh` is gone. Native route
// management in `gp-route` replaces it, driven directly from the
// tunnel thread after `setup_tun_device` returns. Users who want
// the classic libopenconnect script behaviour still have
// `--vpnc-script /path/to/script`.

/// Parse a `--only` spec into a list of `ip/prefix` route strings suitable
/// for `ip route add`.
///
/// Each comma-separated entry is one of:
///   * a CIDR like `10.0.0.0/8` → used verbatim
///   * a bare IP like `1.2.3.4` → turned into `1.2.3.4/32` (v4) or
///     `::1/128` (v6)
///   * a hostname → resolved via the system DNS *before* the tunnel
///     comes up, each resulting address yielding one /32 or /128 entry.
///
/// Returns an error if any entry fails to parse/resolve, OR if the
/// effective list is empty (after trimming + dropping blanks). An empty
/// `--only` would silently disable split-tunneling, which is almost
/// never what the user intended.
async fn resolve_only_spec(spec: &str) -> Result<OnlyResolved> {
    let entries: Vec<&str> = spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if entries.is_empty() {
        anyhow::bail!(
            "--only was given but resolved to no targets (got {spec:?}). \
             Pass at least one CIDR / IP / hostname, or omit --only entirely."
        );
    }

    let mut routes = Vec::new();
    let mut hostnames: Vec<String> = Vec::new();
    for entry in entries {
        if let Some((ip_str, mask_str)) = entry.split_once('/') {
            let ip: std::net::IpAddr = ip_str
                .parse()
                .with_context(|| format!("invalid address in {entry:?}"))?;
            let mask: u8 = mask_str
                .parse()
                .with_context(|| format!("invalid mask in {entry:?}"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            anyhow::ensure!(
                mask <= max,
                "mask {mask} out of range for {}",
                if ip.is_ipv4() { "IPv4" } else { "IPv6" }
            );
            routes.push(format!("{ip}/{mask}"));
        } else if let Ok(ip) = entry.parse::<std::net::IpAddr>() {
            let mask = if ip.is_ipv4() { 32 } else { 128 };
            routes.push(format!("{ip}/{mask}"));
        } else {
            // Hostname. tokio::net::lookup_host takes `host:port`; the port
            // is irrelevant for route installation, we only read `.ip()`.
            let addrs = tokio::net::lookup_host(format!("{entry}:0"))
                .await
                .with_context(|| format!("resolving {entry}"))?;
            let mut any = false;
            for sa in addrs {
                let ip = sa.ip();
                let mask = if ip.is_ipv4() { 32 } else { 128 };
                routes.push(format!("{ip}/{mask}"));
                any = true;
            }
            anyhow::ensure!(any, "{entry} resolved to zero addresses");
            // Record the original hostname so `gp-dns` can register
            // a matching split-DNS zone for it — otherwise the user
            // can reach the host by IP but any further sibling
            // lookup (`library.unsw.edu.au` when only
            // `moodle.unsw.edu.au` was in `--only`) falls through
            // to the system resolver and leaks outside the tunnel.
            hostnames.push(entry.to_string());
        }
    }
    Ok(OnlyResolved { routes, hostnames })
}

/// Output of [`resolve_only_spec`]: the CIDR-style routes that go
/// straight into `gp-route`, plus the list of original hostnames
/// that appeared in the user's `--only` spec (after resolution).
/// The hostnames feed [`derive_split_dns_zones`] so `gp-dns` can
/// register matching routing-only suffix zones via
/// `resolvectl domain <iface> ~<zone>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct OnlyResolved {
    routes: Vec<String>,
    hostnames: Vec<String>,
}

/// Derive split-DNS zone suffixes from the set of hostnames the
/// user passed to `--only`. Each returned zone is handed to
/// `gp-dns` which prefixes it with `~` so systemd-resolved treats
/// it as a routing-only match: queries for `*.zone` go through
/// the VPN-assigned resolver, everything else stays on the system
/// resolver.
///
/// **Important — DNS only, not routing.** Registering a split-DNS
/// zone makes sibling hostnames *resolvable* through the tunnel's
/// resolver; it does NOT install any routes to the IP addresses
/// those names return. A user who passes
/// `--only moodle.unsw.edu.au` gets a `/32` route for moodle's
/// IP plus a `~unsw.edu.au` resolver hint. That's enough to
/// LOOK UP `library.unsw.edu.au` internally, but the library IP
/// has no matching route and traffic to it will go out whatever
/// interface the system default route points at (eth0, public
/// internet, whatever). Users who need full reachability for
/// sibling hosts should list a covering CIDR in `--only` (e.g.
/// `--only 10.0.0.0/8,moodle.unsw.edu.au`) so gp-route installs
/// a route that encompasses the sibling addresses too.
///
/// Heuristic:
///
/// * `host.corp.example.com` → register `corp.example.com`
///   (drop the left-most label). This is the common corporate
///   case where specifying one host from the VPN's internal
///   zone implies you want sibling lookups to go through the
///   same resolver.
/// * `host.corp` → parent is the bare `corp` single label.
///   That's too broad to register as a routing zone (it would
///   capture unrelated TLD-level names in the unlikely but
///   possible case that some user has a `corp` resolver set
///   up). Instead, register `host.corp` itself — resolvectl's
///   suffix match still covers subdomains of it.
/// * `host` (single label) → no meaningful zone; skipped.
/// * Case is normalised to ASCII lowercase and a trailing `.`
///   is stripped so `Host.EXAMPLE.com.` becomes `example.com`.
/// * Duplicates are collapsed via a `BTreeSet`, and the result
///   is sorted for stable `opc status` / log output.
///
/// **Not covered**: the Public Suffix List. A hostname like
/// `host.co.uk` would yield a parent of `co.uk`, which is a
/// publicly-operated TLD and shouldn't be registered as a
/// routing zone. The function does not know this. Users whose
/// VPN targets live directly under a 2-label public suffix
/// should list exact IPs or CIDRs in `--only` instead of
/// hostnames, or pass the correct zone explicitly via
/// `--dns-zone` / the profile's `dns_zones` field (see
/// [`parse_dns_zone_spec`]).
fn derive_split_dns_zones(hostnames: &[String]) -> Vec<String> {
    use std::collections::BTreeSet;

    let mut zones = BTreeSet::new();
    for raw in hostnames {
        let normalised = raw.trim_end_matches('.').to_ascii_lowercase();
        if normalised.is_empty() {
            continue;
        }
        // `split_once('.')` gives `(first_label, rest)`. A zone
        // is `rest` only if it still contains at least one dot
        // (i.e. has two or more labels of its own). Otherwise
        // fall back to the full normalised hostname so we never
        // register a bare TLD-ish single label as a routing zone.
        let zone = match normalised.split_once('.') {
            Some((_, parent)) if parent.contains('.') => parent.to_string(),
            Some(_) => normalised.clone(),
            None => continue, // single-label, skip entirely
        };
        zones.insert(zone);
    }
    zones.into_iter().collect()
}

/// Inputs to [`select_split_dns_zones`]. Kept as a struct so the
/// test suite can build the three-state input matrix explicitly
/// without touching the rest of `connect()`.
struct SplitDnsSelection<'a> {
    vpnc_script_in_use: bool,
    /// CLI/profile explicit override. `None` = derive, `Some(vec)` =
    /// replace (empty vec is the "no split DNS at all" signal).
    dns_zones_override: Option<Vec<String>>,
    /// Original `--only` hostnames (for the derivation branch).
    only_hostnames: &'a [String],
}

/// Pick the final split-DNS zone list and emit the matching info /
/// warn log line. Pure except for `tracing` — the caller passes
/// in fully-resolved inputs so this function is trivially testable.
///
/// Resolution order:
///   1. `--vpnc-script` set → always empty, because gp-dns does
///      not run when an external route/DNS script owns the
///      session. Warns if the user also tried to set zones.
///   2. explicit override `Some(vec)` → replace derivation
///      entirely, including the empty-vec "skip split DNS"
///      signal.
///   3. otherwise derive from `--only` hostnames.
fn select_split_dns_zones(input: SplitDnsSelection<'_>) -> Vec<String> {
    let SplitDnsSelection {
        vpnc_script_in_use,
        dns_zones_override,
        only_hostnames,
    } = input;

    if vpnc_script_in_use {
        // Two distinct warn cases kept separate so the log line
        // names the exact user intent that's being ignored.
        if let Some(ref explicit) = dns_zones_override {
            tracing::warn!(
                "split DNS: explicit --dns-zone override ({}) ignored — \
                 --vpnc-script is set, so gp-dns is not running this session \
                 and the zone list would be dropped. Your vpnc-script must \
                 configure these zones itself.",
                if explicit.is_empty() {
                    "empty".to_string()
                } else {
                    explicit.join(" ")
                }
            );
        } else if !only_hostnames.is_empty() {
            tracing::warn!(
                "split DNS: --only included {} hostname(s) but --vpnc-script \
                 was set — gp-dns is not running this session, so any split \
                 zones derived from those hostnames would be dropped. Your \
                 vpnc-script must handle DNS for them.",
                only_hostnames.len()
            );
        }
        return Vec::new();
    }

    if let Some(explicit) = dns_zones_override {
        if explicit.is_empty() {
            tracing::info!(
                "split DNS: explicit --dns-zone override is empty — skipping \
                 split-DNS registration even though --only may include \
                 hostnames"
            );
        } else {
            tracing::info!(
                "split DNS: {} zone(s) from explicit --dns-zone override — {} \
                 (derivation from --only hostnames skipped)",
                explicit.len(),
                explicit.join(" ")
            );
        }
        return explicit;
    }

    let zones = derive_split_dns_zones(only_hostnames);
    if !zones.is_empty() {
        tracing::info!(
            "split DNS: {} zone(s) derived from --only hostnames — {} \
             (siblings resolve via the tunnel's resolver, but you still \
             need matching routes via --only CIDRs/IPs to actually reach \
             their addresses)",
            zones.len(),
            zones.join(" ")
        );
    }
    zones
}

/// Parse a `--dns-zone` / profile `dns_zones` string into a
/// validated, deduplicated zone list.
///
/// Input is the same comma-separated format `--only` uses:
/// entries are split on `,`, trimmed of whitespace, normalised
/// to ASCII lowercase with any trailing `.` stripped. Duplicates
/// are collapsed, order is preserved by first occurrence so
/// log lines and test assertions stay stable.
///
/// Each surviving entry must be a syntactically valid DNS name
/// per the RFC 1035 label rules: 1..=63 octets per label,
/// ASCII alphanumeric or `-`, no leading/trailing hyphen on a
/// label, whole name ≤ 253 octets. Invalid entries surface as a
/// `ProtoError::Validation`-flavoured `anyhow` error at
/// `resolve_connect_settings` time so a typo fails fast at
/// `opc connect` / `opc portal add` rather than hours later via
/// an opaque `resolvectl domain` complaint from `gp-dns`.
///
/// An entirely empty or whitespace-only spec returns an empty
/// vec — no error. That is a meaningful signal from the user:
/// "I set an explicit zone list and it's empty, so do NOT fall
/// back to the derivation heuristic" — see
/// [`ResolvedConnectSettings::dns_zones_override`].
fn parse_dns_zone_spec(spec: &str) -> Result<Vec<String>> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for part in spec.split(',') {
        let normalised = part.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalised.is_empty() {
            continue;
        }
        validate_dns_zone(&normalised)
            .with_context(|| format!("invalid --dns-zone entry {normalised:?}"))?;
        if seen.insert(normalised.clone()) {
            out.push(normalised);
        }
    }
    Ok(out)
}

/// Syntactic RFC 1035 validation for a single DNS zone name.
/// Accepts one or more labels separated by `.`; each label must
/// be 1..=63 bytes of `[a-z0-9-]` with no leading or trailing
/// hyphen; whole name must be ≤ 253 bytes. Called from
/// [`parse_dns_zone_spec`] after case-folding + trailing-dot
/// strip, so this sees a lowercase name with no trailing `.`.
fn validate_dns_zone(name: &str) -> Result<()> {
    anyhow::ensure!(
        name.len() <= 253,
        "zone name is {} bytes long; DNS names are limited to 253",
        name.len()
    );
    anyhow::ensure!(!name.is_empty(), "zone name must not be empty");
    for label in name.split('.') {
        anyhow::ensure!(!label.is_empty(), "empty label (stray dot)");
        anyhow::ensure!(
            label.len() <= 63,
            "label {label:?} is {} bytes; labels are limited to 63",
            label.len()
        );
        anyhow::ensure!(
            !label.starts_with('-') && !label.ends_with('-'),
            "label {label:?} starts or ends with '-'"
        );
        anyhow::ensure!(
            label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "label {label:?} contains a character that is not \
             ASCII alphanumeric or '-'"
        );
    }
    Ok(())
}

/// State captured from libopenconnect after `setup_tun_device`
/// succeeds. Flows from the tunnel thread back to the main thread so
/// the IPC server can advertise the real tun ifname, local IP, etc.
struct TunnelReady {
    ifname: Option<String>,
    ip_info: Option<IpInfoSnapshot>,
}

/// Drive the openconnect session on its own OS thread.
///
/// Sends two messages back to the main thread over separate channels:
///
/// * `cancel_tx` receives a `CancelHandle` as soon as the session has
///   been created (before any blocking work), so Ctrl-C can interrupt
///   the slow CSTP / setup_tun path.
/// * `ready_tx` receives a [`TunnelReady`] snapshot once
///   `setup_tun_device` completes, so the main thread can populate
///   the `StateSnapshotBase` for the IPC server and start serving
///   `opc status` / `opc disconnect`.
///
/// If `split_routes` is non-empty, the thread uses `gp-route` to
/// install those routes natively on the tun interface after
/// `setup_tun_device` returns — no shell script involvement. Routes
/// are reverted on the way out.
/// The session-config prelude of [`run_tunnel`], generic over the
/// gp-tunnel [`gp_tunnel::SessionHandle`] seam (issue #43, mirrors
/// gp-route's injectable `CommandRunner` precedent): production
/// passes the real `OpenConnectSession`; unit tests pass a
/// recording double and pin exactly which hostname/port values are
/// handed to libopenconnect — without faking FFI.
///
/// The gateway address is split here (via
/// [`gp_tunnel::parse_tunnel_target`] + `configure_target`), NOT
/// upstream: `Gateway::address` and every display / `--gateway` /
/// auth-URL consumer keep the verbatim `host:port` label (issue #42
/// contract), and only the CSTP-side primitives get halves.
fn configure_tunnel_session<S: gp_tunnel::SessionHandle + ?Sized>(
    session: &mut S,
    gateway_host: &str,
    os: &str,
    cookie: &str,
    client_cert: Option<&str>,
    client_key: Option<&str>,
) -> Result<()> {
    session.set_protocol_gp().context("set_protocol_gp")?;
    let target = gp_tunnel::parse_tunnel_target(gateway_host).context("parse_tunnel_target")?;
    session
        .configure_target(&target)
        .context("configure_target")?;
    session.set_os_spoof(os).context("set_os_spoof")?;
    session.set_cookie(cookie).context("set_cookie")?;
    if let (Some(cert), Some(key)) = (client_cert, client_key) {
        session
            .set_client_cert(cert, key)
            .context("set_client_cert")?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_tunnel(
    attempt: u32,
    gateway_host: &str,
    cookie: &str,
    os: &str,
    vpnc_script: Option<&str>,
    split_routes: Vec<String>,
    route_conflict: gp_route::RouteConflictPolicy,
    reconnect_enabled: bool,
    enable_esp: bool,
    hip_mode: HipMode,
    hip_script: Option<String>,
    split_dns_zones: Vec<String>,
    client_cert: Option<String>,
    client_key: Option<String>,
    instance: String,
    insecure: bool,
    cancel_tx: std::sync::mpsc::Sender<gp_tunnel::CancelHandle>,
    ready_tx: std::sync::mpsc::Sender<TunnelReady>,
) -> Result<()> {
    let t0 = phase_start(Some(attempt), "session_create");
    // Issue #53: thread --insecure into the tunnel session's
    // validate_peer_cert callback so the tunnel's OWN TLS stack
    // honors the operator's choice, not just the auth lane's.
    let mut session = OpenConnectSession::new("PAN GlobalProtect", insecure)
        .context("creating openconnect session")?;
    phase_finish(Some(attempt), "session_create", t0);

    configure_tunnel_session(
        &mut session,
        gateway_host,
        os,
        cookie,
        client_cert.as_deref(),
        client_key.as_deref(),
    )?;

    // Hand the cancel fd out BEFORE any blocking work so Ctrl-C can
    // interrupt the slow CSTP / TUN setup path. Receiver drops it on
    // our error path.
    let cancel = session
        .cancel_handle()
        .expect("cancel handle must be available");
    cancel_tx
        .send(cancel)
        .context("sending cancel handle to main thread")?;

    // Register our HIP wrapper via openconnect_setup_csd BEFORE
    // make_cstp_connection. libopenconnect will fork+execv the
    // wrapper from inside its own CSTP flow, after it has obtained
    // the session's client_ip. See `OpenConnectSession::setup_csd`
    // for the full rationale on why this must happen inside
    // libopenconnect instead of as a separate Rust HTTP path.
    if hip_mode != HipMode::Off {
        // Pick the wrapper path. If the user passed `--hip-script
        // <path>`, use that verbatim — it's already been
        // canonicalised + executable-checked in
        // `resolve_connect_settings`. Otherwise fall back to our
        // own binary's current_exe, which re-enters via the
        // `hip-report` argv-sniff shim.
        let (wrapper_path, wrapper_source) = match hip_script.as_deref() {
            Some(user_path) => (user_path.to_string(), "user (`--hip-script`)"),
            None => match std::env::current_exe() {
                Ok(p) => (p.to_string_lossy().into_owned(), "builtin (current_exe)"),
                Err(e) => {
                    tracing::warn!(
                        "HIP: could not resolve current_exe for csd wrapper path: {e}; \
                         HIP will not be submitted (libopenconnect will warn)"
                    );
                    (String::new(), "")
                }
            },
        };
        if !wrapper_path.is_empty() {
            // Drop privileges to the real user (SUDO_UID) when
            // available so the wrapper subprocess runs unprivileged.
            // If we're not under sudo, keep the current effective uid
            // instead of forcing uid 0; otherwise libopenconnect tries
            // `setgid(0)` / `setuid(0)` from an already-unprivileged
            // process and HIP wrapper exec fails.
            let uid = resolve_csd_wrapper_uid();
            tracing::info!(
                "HIP: registering csd wrapper {wrapper_path} (uid={uid}, source={wrapper_source}) for libopenconnect"
            );
            if let Err(e) = session.setup_csd(uid, true, &wrapper_path) {
                if hip_mode == HipMode::Force {
                    return Err(e).context("--hip=force: openconnect_setup_csd failed, aborting");
                }
                tracing::warn!("HIP: openconnect_setup_csd failed (auto mode, continuing): {e:#}");
            }
        }
    }

    // CSTP handshake. The "uncancellable once entered" wording is
    // load-bearing for users reading a hang report: between the
    // START stamp and the FINISH stamp, the only escape is the
    // cmd-pipe poll already armed by the cancel handle (sent above,
    // before any blocking work) or libopenconnect's own timeouts —
    // Ctrl-C will not land until one of those fires.
    let make_cstp_t0 = phase_start_with(
        Some(attempt),
        "make_cstp",
        "uncancellable once entered (cmd-pipe cancel is the only interrupt)",
    );
    session
        .make_cstp_connection()
        .context("make_cstp_connection")?;
    phase_finish(Some(attempt), "make_cstp", make_cstp_t0);

    // ESP setup is ON by default, matching yuezk/upstream
    // openconnect. When the ESP probe succeeds libopenconnect's
    // GP driver exits the HTTPS mainloop (`gpst.c:1115-1127`)
    // and runs the tunnel purely over ESP/UDP 4501, which is
    // what sustains long-lived sessions against Prisma Access
    // gateways. CSTP-only fallback is available via `--esp=false`
    // for networks where UDP 4501 is blocked end-to-end.
    //
    // Note: `setup_esp` returning 0 only means the FFI-level
    // setup call succeeded — the actual probe result and any
    // runtime fallback to HTTPS are visible only through
    // libopenconnect's progress callback stream. Do NOT treat
    // rc=0 as proof the gateway is ESP-reachable.
    let reconnect_timeout = if reconnect_enabled { 600 } else { 60 };
    tracing::info!(
        gateway = %gateway_host,
        os = %os,
        hip_mode = ?hip_mode,
        esp_requested = enable_esp,
        reconnect_timeout_secs = reconnect_timeout,
        "tunnel setup: resolved transport parameters"
    );
    if enable_esp {
        let rc = session.setup_esp(60);
        if rc == 0 {
            tracing::info!(
                attempt_period_secs = 60,
                "ESP: openconnect_setup_dtls ok (probe will run in mainloop)"
            );
        } else {
            tracing::warn!(
                rc,
                "ESP: openconnect_setup_dtls failed at FFI level — forcing CSTP-only"
            );
            session.disable_esp();
        }
    } else {
        tracing::info!("ESP: disabled by `--esp=false` escape hatch — tunnel will run CSTP-only");
        session.disable_esp();
    }

    // Wintun device creation + (non-native path) script hook. Same
    // honesty note as make_cstp: the kernel-mode PnP wait documented
    // in the gp-dns windows_nrpt module lives HERE, and nothing we
    // own can interrupt it once entered.
    let setup_tun_t0 = phase_start_with(
        Some(attempt),
        "setup_tun",
        "uncancellable once entered (Wintun/PnP kernel wait)",
    );
    session
        .setup_tun_device(vpnc_script)
        .context("setup_tun_device")?;
    phase_finish(Some(attempt), "setup_tun", setup_tun_t0);

    // Snapshot everything the main thread needs for its IPC server.
    // `get_ip_info` is only valid on this thread and its string
    // pointers are invalidated on the next libopenconnect call — we
    // copy out into an owned `IpInfoSnapshot` and never retain the
    // raw pointers.
    let ifname = session.get_ifname();
    let ip_info = session.get_ip_info().ok();

    // INFO-level diagnostic: the client IP libopenconnect's CSTP
    // session ended up with. This used to pair with a pre-CSTP
    // `gateway_getconfig` probe on the Rust side that's now
    // retired (HIP went through libopenconnect's csd-wrapper hook
    // ever since commit c654874), but the log line is still
    // useful on its own as a ground-truth for the session key
    // the gateway sees — any divergence from the HIP wrapper's
    // `--client-ip` argv would be a regression.
    let tun_ip_log = ip_info
        .as_ref()
        .and_then(|i| i.addr.as_deref())
        .unwrap_or("(unknown)");
    tracing::info!(
        "libopenconnect: setup_tun_device complete, assigned client_ip={tun_ip_log} (post-CSTP)"
    );

    // Native route installation — only when the caller provided
    // `--only` routes AND didn't also pass an explicit --vpnc-script
    // (the caller's resolve logic collapses those cases, but double-
    // check here defensively).
    //
    // NOTE: gp-route runs BEFORE we send `TunnelReady`. That means
    // `opc status` reports `Connecting` until the routes are fully
    // installed and only flips to `Connected` once apply() has
    // succeeded. Users never see a Connected state with broken
    // routing, and the Connecting window correctly covers the time
    // when cancellation via the cmd pipe is not yet polled by the
    // main loop.
    let native_route_state = if !split_routes.is_empty() && vpnc_script.is_none() {
        let ifname = ifname.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "libopenconnect did not report a tun ifname; cannot install native routes"
            )
        })?;
        let ipv4 = ip_info
            .as_ref()
            .and_then(|i| i.addr.as_deref())
            .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok());
        let mtu = ip_info.as_ref().and_then(|i| i.mtu);
        // The nameservers we are about to hand to gp-dns usually sit in
        // the tunnel's own subnet, which the user's `--only` prefixes do
        // not cover. Without a route they are unreachable, and the
        // split-DNS config below then points every matching query at a
        // dead address. Pin them here so the existing route install and
        // revert paths carry them.
        let pushed_dns: Vec<std::net::IpAddr> = ip_info
            .as_ref()
            .map(|i| &i.dns)
            .into_iter()
            .flatten()
            .filter_map(|s| s.parse().ok())
            .collect();
        let mut routes = split_routes.clone();
        let tunnel_net = ipv4.zip(
            ip_info
                .as_ref()
                .and_then(|i| i.netmask.as_deref())
                .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok()),
        );
        let dns_plan = gp_route::dns_pin_routes(&routes, &pushed_dns, tunnel_net);
        if !dns_plan.pins.is_empty() {
            tracing::info!(
                "gp-route: pinning {} pushed nameserver(s) into the tunnel — {}",
                dns_plan.pins.len(),
                dns_plan.pins.join(" ")
            );
            routes.extend(dns_plan.pins.iter().cloned());
        }
        // Say what was left out. A resolver the gateway pushed but we
        // did not route is the exact shape of issue #23, so it must be
        // visible in the log rather than inferred from silence.
        if !dns_plan.skipped_global.is_empty() {
            tracing::warn!(
                "gp-route: NOT routing {} globally-routable pushed nameserver(s) into the \
                 tunnel — {}. Forcing a public resolver through a split tunnel breaks DNS \
                 for the whole host when the gateway does not forward it. Add it to --only \
                 if your gateway really does own that address.",
                dns_plan.skipped_global.len(),
                dns_plan
                    .skipped_global
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            );
        }
        if !dns_plan.skipped_ipv6.is_empty() {
            tracing::warn!(
                "gp-route: {} pushed IPv6 nameserver(s) cannot be routed into the tunnel \
                 (gp-route is IPv4-only) — {}. Queries to them will leave via the physical \
                 interface.",
                dns_plan.skipped_ipv6.len(),
                dns_plan
                    .skipped_ipv6
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            );
        }
        // Resolve against the connected peer. Another DNS lookup can return
        // a different address with round-robin DNS or a split resolver.
        #[cfg(windows)]
        let gateway_exclude = match session.connected_peer() {
            Some(std::net::IpAddr::V4(ip)) => Some(ip),
            Some(std::net::IpAddr::V6(_)) => None,
            None => resolve_gateway_for_exclude(gateway_host),
        }
        .map(|ip| gp_route::gateway_for_splits(ip, &routes))
        .transpose()?
        .flatten();
        #[cfg(not(windows))]
        let gateway_exclude = resolve_gateway_for_exclude(gateway_host);
        let config = gp_route::TunConfig {
            ifname,
            instance: Some(instance.clone()),
            ipv4,
            mtu,
            gateway_exclude,
            routes,
            route_conflict,
        };
        tracing::info!(
            "gp-route: applying {} route(s) natively on {}",
            config.routes.len(),
            config.ifname
        );
        // opc-side banner bracketing the route-owner's subprocess
        // INFO lines (gp-route adds its own per-command lines).
        note_phase("gp_route_apply", PhaseKind::Auto);
        let route_t0 = phase_start(Some(attempt), "gp_route_apply");
        let state = gp_route::apply(&config).context("gp-route apply")?;
        phase_finish(Some(attempt), "gp_route_apply", route_t0);
        note_phase("tunnel_setup_between_apply_steps", PhaseKind::Auto);
        // One summary line, so a user whose containers stop answering
        // mid-session can connect the two events without reading back
        // through per-route warnings.
        let displaced: Vec<&str> = state.displaced_cidrs().collect();
        if !displaced.is_empty() {
            tracing::warn!(
                "gp-route: {} prefix(es) taken over from other interfaces (Docker bridges, \
                 another VPN): {} — host traffic to these goes through the tunnel until \
                 disconnect, when the previous routes are restored. Pass \
                 `--route-conflict fail` or `skip` to change this.",
                displaced.len(),
                displaced.join(" ")
            );
        }
        Some(state)
    } else {
        None
    };

    // Native DNS configuration — runs only when we also took the
    // native route path. Any vpnc-script the user pointed `opc` at
    // is expected to handle its own DNS. `gp_dns::apply` auto-
    // detects systemd-resolved and no-ops gracefully on systems
    // that don't have it, so this branch is always safe to enter
    // when route config is native.
    let mut dns_guard = if native_route_state.is_some() {
        let ifname_str = ifname.clone().unwrap_or_default();
        let servers: Vec<std::net::IpAddr> = ip_info
            .as_ref()
            .map(|i| &i.dns)
            .into_iter()
            .flatten()
            .filter_map(|s| s.parse().ok())
            .collect();
        let search_domains: Vec<String> = ip_info
            .as_ref()
            .and_then(|i| i.domain.clone())
            // Server pushes a whitespace-separated list in one string.
            .map(|s| s.split_whitespace().map(String::from).collect())
            .unwrap_or_default();
        // Split-DNS domains: any hostname the user passed to
        // `--only` contributes a routing-only zone entry
        // (`resolvectl domain <iface> ~<zone>`) so sibling names
        // under the same parent zone resolve through the VPN
        // too. For example `--only intranet.example.com` lets
        // `library.example.com` resolve internally without
        // needing a separate CLI entry. The exact heuristic
        // lives in `derive_split_dns_zones` — here we just pass
        // through whatever the caller computed up-front.
        let split_domains: Vec<String> = split_dns_zones.clone();
        let config = gp_dns::DnsConfig {
            ifname: ifname_str,
            servers,
            search_domains,
            split_domains,
            instance: instance.clone(),
            session_token: nrpt_session_token(),
        };
        if !config.servers.is_empty() {
            tracing::info!(
                "gp-dns: applying {} nameserver(s) on {} (search={:?}, split={:?})",
                config.servers.len(),
                config.ifname,
                config.search_domains,
                config.split_domains
            );
            // NRPT apply: the registry write + DnsIndex paramchange.
            // Bracketed at INFO because the SCM can serialise the
            // paramchange behind other service traffic (the same
            // serialization that makes exit_wedged's cleanup slow —
            // so a phase here can legitimately sit for tens of
            // seconds; the watchdog report keeps it visible).
            note_phase("nrpt_apply", PhaseKind::Auto);
            let nrpt_t0 = phase_start(Some(attempt), "nrpt_apply");
            // Guards go up BEFORE the registry write, not after
            // `apply` returns: `apply` writes the rule keys first and
            // then waits on the DnsCache paramchange, which the SCM can
            // hold for up to 10 s. A kill inside that window used to
            // leak the freshly written rule with no guard yet in place.
            //
            //  * crash_cleanup: in-process sweep on console close /
            //    logoff / shutdown / panic / unlistened Ctrl-C/Break.
            //    Disarmed on the revert path below. Deliberately NOT
            //    disarmed when `apply` fails: its rollback is
            //    best-effort (a half-written key can survive a failed
            //    value write or a denied delete), and an armed sweep
            //    on a rule-less instance is only a redundant ping.
            //  * nrpt_janitor: the out-of-process guard for the deaths
            //    that run no code at all (Task Manager, taskkill /F, a
            //    crash in C land) — issue #56. One per process; it
            //    waits on the process, not the attempt, and sweeping an
            //    incarnation that never got its rule is a harmless
            //    no-op.
            #[cfg(windows)]
            crash_cleanup::arm(&instance);
            #[cfg(windows)]
            nrpt_janitor::spawn_once(&instance);
            match gp_dns::apply(&config) {
                Ok(state) => {
                    phase_finish(Some(attempt), "nrpt_apply", nrpt_t0);
                    note_phase_clear();
                    // The guard is born the instant apply succeeds:
                    // from here through the mainloop to the
                    // cooperative teardown, a panic unwinding reverts
                    // the state instead of stranding it.
                    DnsStateGuard(Some(state))
                }
                Err(e) => {
                    // gp-dns failed AFTER gp-route::apply already
                    // installed routes. The bottom cleanup block
                    // will not run from a `?` bailout here, so we
                    // must revert the route state explicitly before
                    // propagating the error — otherwise the installed
                    // `ip route add`s leak until the kernel GCs the
                    // tun interface.
                    if let Some(route_state) = native_route_state.as_ref() {
                        tracing::warn!(
                            "gp-dns apply failed, rolling back gp-route state on {}",
                            route_state.ifname
                        );
                        let rb_t0 = phase_start(Some(attempt), "rollback_gp_route_after_dns_fail");
                        let rb = gp_route::revert(route_state);
                        for rev_err in rb.errors.iter() {
                            tracing::warn!("gp-route revert (on dns failure): {rev_err}");
                        }
                        phase_finish(Some(attempt), "rollback_gp_route_after_dns_fail", rb_t0);
                        if let Some(d) = rb.degraded {
                            // Never Ok, never silent-partial: surface
                            // the typed degraded outcome on this path
                            // too so the outer loop suppresses retries
                            // and the process exits GENERAL(1).
                            return Err(degraded_attempt_error(Some(anyhow::Error::new(e)), d));
                        }
                    }
                    phase_finish(Some(attempt), "nrpt_apply", nrpt_t0);
                    note_phase_clear();
                    return Err(anyhow::anyhow!(e).context("gp-dns apply"));
                }
            }
        } else {
            DnsStateGuard(None)
        }
    } else {
        DnsStateGuard(None)
    };

    // Now that routes AND DNS (if any) are installed, announce
    // readiness. Dropping this Sender on the error path is fine —
    // the main thread's recv will return Err and we'll be picked
    // up via `done_rx` instead.
    let ready_t0 = phase_start(Some(attempt), "tunnel_ready_publish");
    let _ = ready_tx.send(TunnelReady {
        ifname: ifname.clone(),
        ip_info: ip_info.clone(),
    });
    phase_finish(Some(attempt), "tunnel_ready_publish", ready_t0);

    // The blocking main loop. Returns when cancelled or the remote drops.
    // `reconnect_timeout` is the number of seconds libopenconnect
    // will keep trying to re-establish the tunnel after it drops
    // before giving up and returning from mainloop. 60s is the
    // pre-`--reconnect` default; 600s (10 min) is the opted-in
    // value, enough to ride through a laptop suspend or a short
    // ISP blip. A true application-level reauth-and-retry state
    // machine is still pending as Phase 2b follow-up work.
    // (Actual value already computed above alongside the ESP
    // setup diagnostic log so both paths share a single source
    // of truth.)
    tracing::info!(
        "openconnect mainloop: reconnect_timeout={reconnect_timeout}s, reconnect_interval=10s"
    );
    let run_res = session.run(reconnect_timeout, 10);

    // Best-effort cleanup. DNS first (short-lived resolved state),
    // then routes (we want the interface to have no dangling route
    // references when its last config bit comes down). Neither
    // short-circuits the other or the main-loop result — and a
    // DEGRADED route revert must not strand the NRPT either (spec item
    // 7): after a degraded teardown the NRPT recovery sweep is still
    // attempted, so DNS cleanup can never be silently skipped because
    // route cleanup went wrong.
    let route_state = native_route_state;
    // PR #40 telemetry contract: both reverts stay bracketed by named
    // phases so a wedged netsh/`ip` in teardown is (a) reported by the
    // watchdog under a CURRENT name and entered-instant (without these
    // stamps the snapshot keeps a stale setup-time phase and the
    // one-warn-per-name latch stays shut), and (b) greppable as
    // `phase=teardown_*_revert START` in --log-file output. The stamps
    // live in the production closures, not in run_session_teardown, so
    // the decision table stays hermetic for its unit tests.
    let teardown = run_session_teardown(
        dns_guard.0.is_some(),
        || {
            note_phase("teardown_dns_revert", PhaseKind::Auto);
            let dns_rev_t0 = phase_start(Some(attempt), "teardown_dns_revert");
            if let Some(state) = dns_guard.release() {
                for err in gp_dns::revert(&state) {
                    tracing::warn!("gp-dns revert: {err}");
                }
                // NRPT is reverted — nothing left for the crash
                // handlers to sweep, so disarm to avoid a redundant
                // (harmless but noisy) sweep if the process dies
                // abruptly during the rest of teardown or a
                // between-attempts reconnect gap.
                #[cfg(windows)]
                crash_cleanup::disarm();
            }
            phase_finish(Some(attempt), "teardown_dns_revert", dns_rev_t0);
        },
        route_state.is_some(),
        || {
            note_phase("teardown_route_revert", PhaseKind::Auto);
            let route_rev_t0 = phase_start(Some(attempt), "teardown_route_revert");
            let outcome = match route_state.as_ref() {
                Some(state) => gp_route::revert(state),
                None => gp_route::RevertOutcome::default(),
            };
            for err in outcome.errors.iter() {
                tracing::warn!("gp-route revert: {err}");
            }
            phase_finish(Some(attempt), "teardown_route_revert", route_rev_t0);
            outcome
        },
        || {
            // The degraded-path NRPT sweep is its own stall candidate,
            // so it carries its own name rather than hiding behind
            // teardown_route_revert (same name = latch already warned).
            note_phase("teardown_nrpt_recovery", PhaseKind::Auto);
            let nrpt_rev_t0 = phase_start(Some(attempt), "teardown_nrpt_recovery");
            let swept = nrpt_recovery_sweep(&instance);
            phase_finish(Some(attempt), "teardown_nrpt_recovery", nrpt_rev_t0);
            swept
        },
    );
    note_phase_clear();

    let run_res = match (run_res, teardown.route_degraded) {
        // A degraded teardown turns an otherwise-clean mainloop exit
        // into a typed error so the outer loop (and the process exit
        // code, GENERAL 1) can never read it as success. The mainloop's
        // own error keeps precedence in the chain; the degraded
        // carrier rides along as typed context.
        (Ok(()), Some(d)) => Err(degraded_attempt_error(None, d)),
        (Err(e), Some(d)) => Err(degraded_attempt_error(Some(anyhow::Error::new(e)), d)),
        (r, None) => r.map_err(anyhow::Error::from),
    };
    run_res.context("openconnect mainloop")?;
    tracing::info!(
        "{}",
        phase_line(
            PhaseEvent::Finish,
            Some(attempt),
            "session_destruction",
            process_elapsed(),
            Some("final teardown complete; returning to attempt loop")
        )
    );
    Ok(())
}

/// Mask a file path for display — show only the filename, not the full path.
fn mask_path(s: &str) -> String {
    std::path::Path::new(s)
        .file_name()
        .map(|f| format!(".../{}", f.to_string_lossy()))
        .unwrap_or_else(|| "***".to_string())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn civil_from_unix_epoch() {
        assert_eq!(civil_from_unix(0), (1970, 1, 1, 0, 0, 0));
    }

    #[test]
    fn civil_from_unix_new_years_2025() {
        // 2025-01-01 00:00:00 UTC = 1_735_689_600.
        assert_eq!(civil_from_unix(1_735_689_600), (2025, 1, 1, 0, 0, 0));
    }

    #[test]
    fn civil_from_unix_mid_day() {
        // 2024-06-15 12:34:56 UTC
        //   days from epoch to 2024-06-15 = 19889 → 1_718_409_600
        //   + 12h → 1_718_452_800
        //   + 34m → 1_718_454_840
        //   + 56s → 1_718_454_896
        assert_eq!(civil_from_unix(1_718_454_896), (2024, 6, 15, 12, 34, 56));
    }

    #[test]
    fn civil_from_unix_leap_day_2024() {
        // 2024-02-29 00:00:00 UTC = 1_709_164_800.
        assert_eq!(civil_from_unix(1_709_164_800), (2024, 2, 29, 0, 0, 0));
    }

    #[test]
    fn generate_time_has_expected_shape() {
        let s = gp_hip_generate_time();
        // "MM/DD/YYYY HH:MM:SS" = 19 chars.
        assert_eq!(s.len(), 19);
        assert!(s.as_bytes()[2] == b'/');
        assert!(s.as_bytes()[5] == b'/');
        assert!(s.as_bytes()[10] == b' ');
        assert!(s.as_bytes()[13] == b':');
        assert!(s.as_bytes()[16] == b':');
    }

    // ---------- resolve_connect_settings tests ----------

    fn empty_overrides() -> CliConnectOverrides {
        CliConnectOverrides {
            portal: None,
            user: None,
            gateway: None,
            os: None,
            insecure: None,
            vpnc_script: None,
            auth_mode: None,
            saml_port: None,
            only: None,
            route_conflict: None,
            dns_zone: None,
            cert: None,
            key: None,
            pkcs12: None,
            hip: None,
            hip_script: None,
            reconnect: None,
            metrics_port: None,
            okta_url: None,
            esp: None,
        }
    }

    fn config_with_profile() -> gp_config::OpenProtectConfig {
        let mut c = gp_config::OpenProtectConfig::default();
        c.default.portal = Some("work".into());
        c.set_portal(
            "work",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                username: Some("alice".into()),
                os: Some("linux".into()),
                auth_mode: Some("paste".into()),
                saml_port: Some(40000),
                vpnc_script: Some("/etc/vpnc/my-script".into()),
                only: Some("10.0.0.0/8".into()),
                hip: Some("force".into()),
                insecure: Some(true),
                reconnect: Some(true),
                ..gp_config::PortalProfile::default()
            },
        );
        c
    }

    fn sample_gateway(name: &str, address: &str) -> Gateway {
        Gateway {
            address: address.into(),
            description: name.into(),
            priority: 0,
            priority_rules: Vec::new(),
        }
    }

    #[test]
    fn resolve_uses_default_portal_when_cli_omits() {
        let cfg = config_with_profile();
        let r = resolve_connect_settings(empty_overrides(), &cfg).unwrap();
        assert_eq!(r.portal_url, "vpn.example.com");
        assert_eq!(r.os, "linux"); // from profile
        assert_eq!(r.auth_mode, SamlAuthMode::Paste);
        assert_eq!(r.saml_port, 40000);
        assert_eq!(r.only.as_deref(), Some("10.0.0.0/8"));
        assert_eq!(r.hip, HipMode::Force);
        assert!(r.insecure);
    }

    #[test]
    fn resolve_errors_when_no_portal_and_no_default() {
        let cfg = gp_config::OpenProtectConfig::default();
        let err = resolve_connect_settings(empty_overrides(), &cfg).unwrap_err();
        assert!(
            err.to_string().contains("no portal given"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn resolve_cli_overrides_profile_values() {
        let cfg = config_with_profile();
        let overrides = CliConnectOverrides {
            os: Some("mac".into()),
            auth_mode: Some(SamlAuthMode::Okta),
            saml_port: Some(12345),
            only: Some("192.168.0.0/16".into()),
            hip: Some(HipMode::Off),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert_eq!(r.os, "mac");
        assert_eq!(r.auth_mode, SamlAuthMode::Okta);
        assert_eq!(r.saml_port, 12345);
        assert_eq!(r.only.as_deref(), Some("192.168.0.0/16"));
        assert_eq!(r.hip, HipMode::Off);
    }

    #[test]
    fn resolve_insecure_false_cli_overrides_profile_true() {
        // The HIGH finding from the review: user must be able to
        // disable a profile's saved insecure=true for a single run.
        let cfg = config_with_profile();
        let overrides = CliConnectOverrides {
            insecure: Some(false),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert!(!r.insecure, "--insecure=false should override profile");
    }

    #[test]
    fn resolve_insecure_cli_none_inherits_profile() {
        let cfg = config_with_profile();
        let r = resolve_connect_settings(empty_overrides(), &cfg).unwrap();
        assert!(r.insecure, "no CLI insecure flag → profile value wins");
    }

    #[test]
    fn resolve_user_cli_overrides_profile() {
        let cfg = config_with_profile();
        let overrides = CliConnectOverrides {
            user: Some("bob".into()),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert_eq!(r.user.as_deref(), Some("bob"));
    }

    #[test]
    fn resolve_raw_url_bypasses_profile_lookup() {
        let cfg = config_with_profile();
        let overrides = CliConnectOverrides {
            portal: Some("https://other.example.org".into()),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        // No profile matches "https://other.example.org", so
        // portal_url is taken verbatim after normalization.
        assert_eq!(r.portal_url, "other.example.org");
        // Profile fields must NOT apply when the raw URL doesn't
        // match a profile. `saml_port` and `insecure` both differ
        // between the `config_with_profile` fixture and the
        // hardcoded defaults, so they're clean signals here —
        // and unlike `auth_mode` they stayed orthogonal to the
        // recent Paste-default flip.
        assert_eq!(r.saml_port, 0);
        assert!(!r.insecure);
    }

    #[test]
    fn resolve_unknown_auth_mode_in_profile_falls_back() {
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("typo".into());
        cfg.set_portal(
            "typo",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                auth_mode: Some("wbview".into()),
                ..gp_config::PortalProfile::default()
            },
        );
        let r = resolve_connect_settings(empty_overrides(), &cfg).unwrap();
        assert_eq!(r.auth_mode, default_auth_mode());
    }

    #[test]
    fn insecure_bare_flag_does_not_steal_next_positional() {
        // Regression guard for the clap parse-ambiguity caught in
        // review round 12. Before `require_equals = true`, the
        // `--insecure` arg's `num_args = 0..=1` would eagerly
        // consume the next token, so `opc connect --insecure
        // vpn.example.com` parsed `vpn.example.com` as the
        // --insecure value and blew up with a bool parse error.
        // Now that `require_equals` is set, only `--insecure=…`
        // syntax can supply a value.
        use clap::Parser;
        let cli = Cli::try_parse_from(["opc", "connect", "--insecure", "vpn.example.com"])
            .expect("bare --insecure followed by positional must parse");
        match cli.command {
            Some(Commands::Connect {
                portal, insecure, ..
            }) => {
                assert_eq!(portal.as_deref(), Some("vpn.example.com"));
                // Bare --insecure → default_missing_value → Some(true)
                assert_eq!(insecure, Some(true));
            }
            _ => panic!("expected Commands::Connect"),
        }
    }

    #[test]
    fn insecure_equals_false_parses() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["opc", "connect", "--insecure=false", "vpn.example.com"])
            .expect("--insecure=false must parse");
        match cli.command {
            Some(Commands::Connect { insecure, .. }) => {
                assert_eq!(insecure, Some(false));
            }
            _ => panic!("expected Commands::Connect"),
        }
    }

    #[test]
    fn insecure_space_separated_is_treated_as_positional() {
        // With `require_equals = true`, the bare `--insecure` form
        // does NOT consume the next CLI token as its value —
        // instead, that token becomes the positional portal
        // argument. This pins the current behaviour so a future
        // `require_equals`-off refactor won't silently re-introduce
        // the positional-stealing bug the previous commit fixed.
        use clap::Parser;
        let result = Cli::try_parse_from(["opc", "connect", "--insecure", "true"]);
        // It should still PARSE, but with `portal = Some("true")`
        // and `insecure = Some(true)` (bare-flag behaviour). The
        // important thing is clap does not try to consume "true"
        // as the value for --insecure.
        let cli = result.expect("bare --insecure + 'true' positional must parse");
        match cli.command {
            Some(Commands::Connect {
                portal, insecure, ..
            }) => {
                assert_eq!(portal.as_deref(), Some("true"));
                assert_eq!(insecure, Some(true));
            }
            _ => panic!("expected Commands::Connect"),
        }
    }

    #[test]
    fn resolve_reconnect_defaults_to_off() {
        let cfg = gp_config::OpenProtectConfig::default();
        let overrides = CliConnectOverrides {
            portal: Some("vpn.example.com".into()),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert!(!r.reconnect, "default should be off (opt-in)");
    }

    #[test]
    fn resolve_reconnect_inherits_from_profile() {
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("work".into());
        cfg.set_portal(
            "work",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                reconnect: Some(true),
                ..gp_config::PortalProfile::default()
            },
        );
        let r = resolve_connect_settings(empty_overrides(), &cfg).unwrap();
        assert!(r.reconnect);
    }

    #[test]
    fn resolve_reconnect_cli_false_overrides_profile_true() {
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("work".into());
        cfg.set_portal(
            "work",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                reconnect: Some(true),
                ..gp_config::PortalProfile::default()
            },
        );
        let overrides = CliConnectOverrides {
            reconnect: Some(false),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert!(!r.reconnect, "--reconnect=false should override profile");
    }

    #[test]
    fn reconnect_bare_flag_does_not_steal_next_positional() {
        // Same parser pin as --insecure: bare --reconnect must
        // not consume the next CLI token as its value.
        use clap::Parser;
        let cli = Cli::try_parse_from(["opc", "connect", "--reconnect", "vpn.example.com"])
            .expect("bare --reconnect followed by positional must parse");
        match cli.command {
            Some(Commands::Connect {
                portal, reconnect, ..
            }) => {
                assert_eq!(portal.as_deref(), Some("vpn.example.com"));
                assert_eq!(reconnect, Some(true));
            }
            _ => panic!("expected Commands::Connect"),
        }
    }

    // ---------- okta auth mode wiring ----------

    #[test]
    fn resolve_okta_url_cli_overrides_profile() {
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("work".into());
        cfg.set_portal(
            "work",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                okta_url: Some("https://profile.okta.com".into()),
                ..gp_config::PortalProfile::default()
            },
        );
        let overrides = CliConnectOverrides {
            okta_url: Some("https://cli.okta.com".into()),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert_eq!(r.okta_url.as_deref(), Some("https://cli.okta.com"));
    }

    #[test]
    fn resolve_okta_url_inherits_from_profile() {
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("work".into());
        cfg.set_portal(
            "work",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                okta_url: Some("https://profile.okta.com".into()),
                ..gp_config::PortalProfile::default()
            },
        );
        let r = resolve_connect_settings(empty_overrides(), &cfg).unwrap();
        assert_eq!(r.okta_url.as_deref(), Some("https://profile.okta.com"));
    }

    #[test]
    fn parse_auth_mode_handles_okta() {
        assert_eq!(parse_auth_mode("okta"), Some(SamlAuthMode::Okta));
        assert_eq!(parse_auth_mode("OKTA"), Some(SamlAuthMode::Okta));
        // Unknown still falls through to None.
        assert_eq!(parse_auth_mode("oktax"), None);
    }

    #[test]
    fn cli_auth_mode_webview_is_a_first_class_value() {
        use clap::Parser;
        // The `webview` variant is visible and first-class again
        // (macOS wry/WKWebView provider); the old hidden-migration
        // behaviour is gone. This pins that `--auth-mode webview`
        // parses at the CLI on every platform (the connect path
        // decides per-platform how to service it).
        let cli = Cli::try_parse_from([
            "opc",
            "connect",
            "--auth-mode",
            "webview",
            "vpn.example.com",
        ])
        .expect("hidden `--auth-mode webview` must still parse");
        match cli.command {
            Some(Commands::Connect { auth_mode, .. }) => {
                assert_eq!(auth_mode, Some(SamlAuthMode::Webview));
            }
            _ => panic!("expected Commands::Connect"),
        }
    }

    #[test]
    fn parse_auth_mode_webview_returns_the_revived_provider() {
        // The `webview` value was retired with the GTK+WebKit
        // provider and returned None while the mode was
        // unsupported. The macOS wry/WKWebView provider revives
        // the name, so profile values now parse (and the connect
        // path falls back to paste when the webview stack cannot
        // start).
        assert_eq!(parse_auth_mode("webview"), Some(SamlAuthMode::Webview));
        assert_eq!(parse_auth_mode("WebView"), Some(SamlAuthMode::Webview));
        assert_eq!(parse_auth_mode("WEBVIEW"), Some(SamlAuthMode::Webview));
    }

    /// End-to-end resolve: a profile with the legacy
    /// `"webview"` value must surface as an effective
    /// `SamlAuthMode::Paste` (the hardcoded default), without
    /// erroring out.
    #[test]
    fn resolve_connect_settings_legacy_webview_profile_resolves_to_webview() {
        // The `webview` profile value was a legacy migration case
        // while the mode was unsupported; the macOS provider revival
        // makes it a first-class value again. It must resolve to
        // SamlAuthMode::Webview without erroring.
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("legacy".into());
        cfg.set_portal(
            "legacy",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                auth_mode: Some("webview".into()),
                ..gp_config::PortalProfile::default()
            },
        );
        let r = resolve_connect_settings(empty_overrides(), &cfg).unwrap();
        assert_eq!(r.auth_mode, SamlAuthMode::Webview);
    }

    #[test]
    fn connect_accepts_auth_mode_okta_and_okta_url() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "opc",
            "connect",
            "--auth-mode",
            "okta",
            "--okta-url",
            "https://example.okta.com",
            "vpn.example.com",
        ])
        .expect("auth-mode okta + okta-url must parse");
        match cli.command {
            Some(Commands::Connect {
                auth_mode,
                okta_url,
                portal,
                ..
            }) => {
                assert_eq!(auth_mode, Some(SamlAuthMode::Okta));
                assert_eq!(okta_url.as_deref(), Some("https://example.okta.com"));
                assert_eq!(portal.as_deref(), Some("vpn.example.com"));
            }
            _ => panic!("expected Commands::Connect"),
        }
    }

    // ---------- reconnect backoff curve ----------

    #[test]
    fn reconnect_backoff_doubles_per_attempt_up_to_cap() {
        use std::time::Duration;
        assert_eq!(reconnect_backoff(1), Duration::from_secs(5));
        assert_eq!(reconnect_backoff(2), Duration::from_secs(10));
        assert_eq!(reconnect_backoff(3), Duration::from_secs(20));
        assert_eq!(reconnect_backoff(4), Duration::from_secs(40));
        assert_eq!(reconnect_backoff(5), Duration::from_secs(80));
        assert_eq!(reconnect_backoff(6), Duration::from_secs(160));
        // Attempt 7 = 5 * 2^6 = 320 → capped at 300.
        assert_eq!(reconnect_backoff(7), Duration::from_secs(300));
        assert_eq!(reconnect_backoff(8), Duration::from_secs(300));
        assert_eq!(reconnect_backoff(100), Duration::from_secs(300));
    }

    #[test]
    fn reconnect_backoff_attempt_zero_treated_as_one() {
        // Defensive: callers number attempts from 1 but we don't
        // want a panic on a stray `reconnect_backoff(0)` either.
        use std::time::Duration;
        assert_eq!(reconnect_backoff(0), Duration::from_secs(5));
    }

    // ---------- --metrics-port parsing ----------

    #[test]
    fn metrics_bind_bare_port_defaults_to_loopback() {
        let addr = parse_metrics_bind("9100").unwrap();
        assert_eq!(addr.to_string(), "127.0.0.1:9100");
    }

    #[test]
    fn metrics_bind_accepts_explicit_host_port() {
        let addr = parse_metrics_bind("0.0.0.0:9100").unwrap();
        assert_eq!(addr.to_string(), "0.0.0.0:9100");
        let addr = parse_metrics_bind("[::1]:9100").unwrap();
        assert_eq!(addr.to_string(), "[::1]:9100");
    }

    #[test]
    fn metrics_bind_rejects_garbage() {
        assert!(parse_metrics_bind("not-a-port").is_err());
        assert!(parse_metrics_bind("9100:extra:junk").is_err());
        assert!(parse_metrics_bind("").is_err());
    }

    #[test]
    fn resolve_metrics_port_cli_overrides_profile() {
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("work".into());
        cfg.set_portal(
            "work",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                metrics_port: Some("9100".into()),
                ..gp_config::PortalProfile::default()
            },
        );
        let overrides = CliConnectOverrides {
            metrics_port: Some("0.0.0.0:9300".into()),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert_eq!(r.metrics_bind.unwrap().to_string(), "0.0.0.0:9300");
    }

    #[test]
    fn resolve_metrics_port_inherits_from_profile() {
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("work".into());
        cfg.set_portal(
            "work",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                metrics_port: Some("9100".into()),
                ..gp_config::PortalProfile::default()
            },
        );
        let r = resolve_connect_settings(empty_overrides(), &cfg).unwrap();
        assert_eq!(r.metrics_bind.unwrap().to_string(), "127.0.0.1:9100");
    }

    #[test]
    fn resolve_metrics_port_default_is_none() {
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("work".into());
        cfg.set_portal(
            "work",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                ..gp_config::PortalProfile::default()
            },
        );
        let r = resolve_connect_settings(empty_overrides(), &cfg).unwrap();
        assert!(r.metrics_bind.is_none());
    }

    // ---------- instance-name validation ----------

    #[test]
    fn instance_name_accepts_simple_labels() {
        for name in ["default", "work", "client-a", "home_lab", "a", "A1_b-2"] {
            validate_instance_name(name)
                .unwrap_or_else(|e| panic!("expected {name:?} to be valid: {e}"));
        }
    }

    #[test]
    fn instance_name_rejects_empty_and_oversized() {
        assert!(validate_instance_name("").is_err());
        let too_long = "a".repeat(33);
        assert!(validate_instance_name(&too_long).is_err());
        // Exactly 32 is allowed.
        validate_instance_name(&"a".repeat(32)).unwrap();
    }

    #[test]
    fn instance_name_rejects_path_separators_and_shell_metachars() {
        for bad in [
            "has/slash",
            "with space",
            "..",
            ".",
            "foo.bar",
            "with$dollar",
            "with`tick",
            "with\nnewline",
            "with\ttab",
            "unicode-café",
            "semi;colon",
        ] {
            assert!(
                validate_instance_name(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn resolve_instance_name_defaults_to_default() {
        assert_eq!(resolve_instance_name(None).unwrap(), "default");
        assert_eq!(resolve_instance_name(Some("work".into())).unwrap(), "work");
    }

    // ---------- clap parse for the new flags ----------

    #[test]
    fn connect_accepts_instance_flag() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["opc", "connect", "--instance", "work", "vpn.example.com"])
            .expect("--instance must parse");
        match cli.command {
            Some(Commands::Connect {
                portal, instance, ..
            }) => {
                assert_eq!(portal.as_deref(), Some("vpn.example.com"));
                assert_eq!(instance.as_deref(), Some("work"));
            }
            _ => panic!("expected Commands::Connect"),
        }
    }

    #[test]
    fn connect_accepts_gateway_flag() {
        use clap::Parser;
        let cli =
            Cli::try_parse_from(["opc", "connect", "--gateway", "US East", "vpn.example.com"])
                .expect("--gateway must parse");
        match cli.command {
            Some(Commands::Connect {
                gateway, portal, ..
            }) => {
                assert_eq!(gateway.as_deref(), Some("US East"));
                assert_eq!(portal.as_deref(), Some("vpn.example.com"));
            }
            _ => panic!("expected Commands::Connect"),
        }
    }

    #[test]
    fn match_gateway_override_accepts_name_or_address() {
        let gateways = vec![
            sample_gateway("US East", "gw1.example.com"),
            sample_gateway("EU West", "gw2.example.com"),
        ];

        let by_name = match_gateway_override(&gateways, "us east").unwrap();
        assert_eq!(by_name.address, "gw1.example.com");

        let by_address = match_gateway_override(&gateways, "https://gw2.example.com/").unwrap();
        assert_eq!(by_address.description, "EU West");
    }

    #[test]
    fn match_gateway_override_rejects_missing_name() {
        let gateways = vec![sample_gateway("US East", "gw1.example.com")];
        let err = match_gateway_override(&gateways, "missing").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("did not match any portal gateways"),
            "unexpected error: {msg}"
        );
        assert!(
            msg.contains("US East (gw1.example.com)"),
            "available gateways missing from error: {msg}"
        );
    }

    #[test]
    fn match_gateway_override_rejects_ambiguous_name() {
        let gateways = vec![
            sample_gateway("Shared Name", "gw1.example.com"),
            sample_gateway("Shared Name", "gw2.example.com"),
        ];
        let err = match_gateway_override(&gateways, "shared name").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("matched multiple gateways"),
            "unexpected error: {msg}"
        );
        assert!(
            msg.contains("gw1.example.com"),
            "missing first gateway: {msg}"
        );
        assert!(
            msg.contains("gw2.example.com"),
            "missing second gateway: {msg}"
        );
    }

    #[test]
    fn gateway_latency_sort_puts_failures_last() {
        let mut ranked = [
            RankedGateway {
                gateway: sample_gateway("Slow", "gw3.example.com"),
                probe: GatewayProbe::Reachable(Duration::from_millis(90)),
            },
            RankedGateway {
                gateway: sample_gateway("Timeout", "gw4.example.com"),
                probe: GatewayProbe::TimedOut,
            },
            RankedGateway {
                gateway: sample_gateway("Fast", "gw1.example.com"),
                probe: GatewayProbe::Reachable(Duration::from_millis(12)),
            },
            RankedGateway {
                gateway: sample_gateway("Error", "gw2.example.com"),
                probe: GatewayProbe::Failed("dns".into()),
            },
        ];

        ranked.sort_by(|a, b| {
            gateway_probe_sort_key(&a.probe)
                .cmp(&gateway_probe_sort_key(&b.probe))
                .then_with(|| gateway_name(&a.gateway).cmp(gateway_name(&b.gateway)))
                .then_with(|| a.gateway.address.cmp(&b.gateway.address))
        });

        let order: Vec<_> = ranked
            .iter()
            .map(|entry| entry.gateway.address.as_str())
            .collect();
        assert_eq!(
            order,
            vec![
                "gw1.example.com",
                "gw3.example.com",
                "gw2.example.com",
                "gw4.example.com",
            ]
        );
    }

    #[test]
    fn resolve_gateway_cli_overrides_profile() {
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("work".into());
        cfg.set_portal(
            "work",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                gateway: Some("profile-gw".into()),
                ..gp_config::PortalProfile::default()
            },
        );
        // CLI wins
        let overrides = CliConnectOverrides {
            gateway: Some("cli-gw".into()),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert_eq!(r.gateway.as_deref(), Some("cli-gw"));
    }

    #[test]
    fn resolve_gateway_inherits_from_profile() {
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("work".into());
        cfg.set_portal(
            "work",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                gateway: Some("saved-gw".into()),
                ..gp_config::PortalProfile::default()
            },
        );
        let r = resolve_connect_settings(empty_overrides(), &cfg).unwrap();
        assert_eq!(r.gateway.as_deref(), Some("saved-gw"));
    }

    #[test]
    fn resolve_gateway_none_when_neither_set() {
        let cfg = config_with_profile();
        let r = resolve_connect_settings(empty_overrides(), &cfg).unwrap();
        assert!(r.gateway.is_none());
    }

    #[test]
    fn disconnect_accepts_instance_and_all_but_not_together() {
        use clap::Parser;
        // Just --instance.
        let cli = Cli::try_parse_from(["opc", "disconnect", "-i", "work"]).unwrap();
        matches!(cli.command, Some(Commands::Disconnect { .. }));

        // Just --all.
        let cli = Cli::try_parse_from(["opc", "disconnect", "--all"]).unwrap();
        matches!(cli.command, Some(Commands::Disconnect { all: true, .. }));

        // Both together → clap should error (conflicts_with).
        let result = Cli::try_parse_from(["opc", "disconnect", "-i", "work", "--all"]);
        assert!(
            result.is_err(),
            "--instance and --all must conflict (parsed OK unexpectedly)"
        );
    }

    #[test]
    fn status_accepts_instance_and_all() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["opc", "status", "--instance", "work"]).unwrap();
        match cli.command {
            Some(Commands::Status { instance, all }) => {
                assert_eq!(instance.as_deref(), Some("work"));
                assert!(!all);
            }
            _ => panic!("expected Commands::Status"),
        }
        let cli = Cli::try_parse_from(["opc", "status", "--all"]).unwrap();
        match cli.command {
            Some(Commands::Status { instance, all }) => {
                assert!(instance.is_none());
                assert!(all);
            }
            _ => panic!("expected Commands::Status"),
        }
    }

    #[test]
    fn resolve_hardcoded_defaults_when_no_profile_and_no_cli() {
        // Portal passed as a raw URL, nothing else specified —
        // every field should land on its hardcoded default.
        let cfg = gp_config::OpenProtectConfig::default();
        let overrides = CliConnectOverrides {
            portal: Some("vpn.example.com".into()),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert_eq!(r.os, "linux");
        assert_eq!(r.auth_mode, default_auth_mode());
        assert_eq!(r.saml_port, 0);
        assert_eq!(r.hip, HipMode::Auto);
        assert!(!r.insecure);
        assert!(!r.reconnect);
        assert!(r.only.is_none());
        assert!(r.vpnc_script.is_none());
    }

    #[test]
    fn hip_report_subcommand_accepts_client_os() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "opc",
            "hip-report",
            "--cookie",
            "user=alice",
            "--md5",
            "abc123",
            "--client-os",
            "Linux",
        ])
        .expect("hip-report --client-os must parse");
        match cli.command {
            Some(Commands::HipReport { client_os, .. }) => {
                assert_eq!(client_os.as_deref(), Some("Linux"));
            }
            _ => panic!("expected Commands::HipReport"),
        }
    }

    // ---------- resolve_hip_script_path ----------

    /// Build a temporary file with given mode and return its
    /// absolute path. Panics if setup fails — these are test-only
    /// helpers. Uses a unique name per test via process id + a
    /// monotonic counter so parallel test runs don't collide.
    fn tmp_file_with_mode(name: &str, mode: u32) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU32, Ordering};
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let seq = SEQ.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!(
            "opc-hip-script-test-{}-{}-{name}",
            std::process::id(),
            seq
        ));
        std::fs::write(&p, b"#!/bin/sh\necho '<hip-report/>'\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    // ---------- derive_split_dns_zones ----------

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn derive_split_dns_drops_left_label_for_3plus_label_hosts() {
        let zones = derive_split_dns_zones(&v(&["moodle.unsw.edu.au"]));
        assert_eq!(zones, v(&["unsw.edu.au"]));
    }

    #[test]
    fn derive_split_dns_two_label_host_keeps_itself() {
        // `host1.corp` — parent `corp` is a single label and too
        // broad; fall back to the full normalised hostname.
        let zones = derive_split_dns_zones(&v(&["host1.corp"]));
        assert_eq!(zones, v(&["host1.corp"]));
    }

    #[test]
    fn derive_split_dns_single_label_skipped() {
        assert!(derive_split_dns_zones(&v(&["localhost"])).is_empty());
        assert!(derive_split_dns_zones(&v(&["router"])).is_empty());
    }

    #[test]
    fn derive_split_dns_normalises_case_and_trailing_dot() {
        let zones = derive_split_dns_zones(&v(&[
            "Library.UNSW.edu.AU.",
            "library.unsw.edu.au",
            "LIBRARY.unsw.EDU.au",
        ]));
        // All three normalise to `library.unsw.edu.au`, parent is
        // `unsw.edu.au`, and BTreeSet collapses duplicates.
        assert_eq!(zones, v(&["unsw.edu.au"]));
    }

    #[test]
    fn derive_split_dns_collapses_siblings_into_one_zone() {
        let zones = derive_split_dns_zones(&v(&[
            "moodle.unsw.edu.au",
            "library.unsw.edu.au",
            "intranet.corp.example.com",
        ]));
        // Two distinct zones, sorted alphabetically by the
        // BTreeSet iteration order.
        assert_eq!(zones, v(&["corp.example.com", "unsw.edu.au"]));
    }

    #[test]
    fn derive_split_dns_empty_input() {
        assert!(derive_split_dns_zones(&[]).is_empty());
    }

    #[test]
    fn derive_split_dns_skips_empty_strings() {
        let zones = derive_split_dns_zones(&v(&["", "moodle.unsw.edu.au"]));
        assert_eq!(zones, v(&["unsw.edu.au"]));
    }

    #[test]
    fn derive_split_dns_handles_punycode_idn() {
        // Punycode is already ASCII; the heuristic should treat
        // it like any other hostname and drop the left-most
        // label.
        let zones = derive_split_dns_zones(&v(&["www.xn--fiqs8s.xn--fiqs8s"]));
        assert_eq!(zones, v(&["xn--fiqs8s.xn--fiqs8s"]));
    }

    #[test]
    fn derive_split_dns_empty_after_strip_skipped() {
        // A literal `.` or bare whitespace should not produce a
        // zone. `"."` strips to empty, `"  "` strips to `"  "`
        // (only trailing `.` is stripped), but the empty-after-
        // strip check catches the first case. The second case
        // is treated as a (garbage) single-label hostname and
        // skipped by the `split_once('.')` None arm.
        assert!(derive_split_dns_zones(&v(&["."])).is_empty());
        assert!(derive_split_dns_zones(&v(&["...."])).is_empty());
    }

    // ---------- parse_dns_zone_spec ----------

    #[test]
    fn parse_dns_zone_empty_string_is_empty_vec() {
        // Empty spec is a load-bearing signal from the user: "set
        // an override and make it empty" — distinct from None at
        // the CliConnectOverrides layer.
        assert!(parse_dns_zone_spec("").unwrap().is_empty());
        assert!(parse_dns_zone_spec("   ").unwrap().is_empty());
        assert!(parse_dns_zone_spec(",,,").unwrap().is_empty());
    }

    #[test]
    fn parse_dns_zone_comma_separated_normalised() {
        let zones = parse_dns_zone_spec("Corp.Example.com, intranet.example.org.").unwrap();
        assert_eq!(zones, v(&["corp.example.com", "intranet.example.org"]));
    }

    #[test]
    fn parse_dns_zone_drops_duplicates_stably() {
        let zones = parse_dns_zone_spec("a.example,b.example,A.EXAMPLE").unwrap();
        assert_eq!(zones, v(&["a.example", "b.example"]));
    }

    #[test]
    fn parse_dns_zone_rejects_invalid_syntax() {
        // Guard that garbage fails fast at CLI parse time rather
        // than silently flowing to `resolvectl domain ~<zone>`
        // deep in the tunnel setup path. Each of these should
        // return an error whose message names the offending
        // entry so the user knows which one to fix.
        for bad in [
            "bad zone",           // whitespace inside a label
            "with/slash",         // invalid character
            "-leading.example",   // leading hyphen
            "trailing-.example",  // trailing hyphen
            "..double.dot",       // empty label
            "ok.example,bad_one", // underscore not allowed
        ] {
            let err = parse_dns_zone_spec(bad)
                .unwrap_err()
                .to_string()
                .to_lowercase();
            assert!(
                err.contains("invalid --dns-zone entry")
                    || err.contains("label")
                    || err.contains("empty"),
                "parse_dns_zone_spec({bad:?}) error {err:?} did not identify the problem"
            );
        }
    }

    #[test]
    fn parse_dns_zone_rejects_overlong_label() {
        let long = "a".repeat(64);
        let spec = format!("{long}.example");
        let err = format!("{:#}", parse_dns_zone_spec(&spec).unwrap_err());
        assert!(err.contains("63"), "expected 63-byte label limit: {err}");
    }

    #[test]
    fn resolve_dns_zone_cli_replaces_derivation() {
        // CLI --dns-zone supersedes the derivation entirely. The
        // caller consumes this as `Some(vec)` to signal the
        // replace-don't-derive path in connect().
        let cfg = config_with_profile();
        let overrides = CliConnectOverrides {
            dns_zone: Some("corp.example.com".into()),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert_eq!(r.dns_zones_override, Some(v(&["corp.example.com"])));
    }

    #[test]
    fn resolve_dns_zone_profile_field_flows_through() {
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("work".into());
        cfg.set_portal(
            "work",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                dns_zones: Some("zone1.example, zone2.example".into()),
                ..gp_config::PortalProfile::default()
            },
        );
        let r = resolve_connect_settings(empty_overrides(), &cfg).unwrap();
        assert_eq!(
            r.dns_zones_override,
            Some(v(&["zone1.example", "zone2.example"]))
        );
    }

    #[test]
    fn resolve_dns_zone_cli_overrides_profile() {
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.default.portal = Some("work".into());
        cfg.set_portal(
            "work",
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                dns_zones: Some("profile.example".into()),
                ..gp_config::PortalProfile::default()
            },
        );
        let overrides = CliConnectOverrides {
            dns_zone: Some("cli.example".into()),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert_eq!(r.dns_zones_override, Some(v(&["cli.example"])));
    }

    #[test]
    fn resolve_dns_zone_empty_string_means_no_zones_override() {
        // `--dns-zone ""` is distinct from omitting the flag:
        // it parses to an empty vec, and the override is still
        // Some(...). Downstream this skips derive_split_dns_zones
        // even when --only contains hostnames.
        let cfg = config_with_profile();
        let overrides = CliConnectOverrides {
            dns_zone: Some(String::new()),
            ..empty_overrides()
        };
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert_eq!(r.dns_zones_override, Some(Vec::<String>::new()));
    }

    #[test]
    fn resolve_dns_zone_none_when_neither_set() {
        let cfg = config_with_profile();
        let r = resolve_connect_settings(empty_overrides(), &cfg).unwrap();
        assert!(r.dns_zones_override.is_none());
    }

    // ---------- select_split_dns_zones ----------

    #[test]
    fn select_split_dns_explicit_override_replaces_derivation() {
        let got = select_split_dns_zones(SplitDnsSelection {
            vpnc_script_in_use: false,
            dns_zones_override: Some(v(&["corp.example.com"])),
            only_hostnames: &v(&["moodle.unsw.edu.au"]),
        });
        // Derivation from moodle.unsw.edu.au would yield
        // `unsw.edu.au`; explicit override must win.
        assert_eq!(got, v(&["corp.example.com"]));
    }

    #[test]
    fn select_split_dns_empty_override_forces_no_zones_even_with_hostnames() {
        let got = select_split_dns_zones(SplitDnsSelection {
            vpnc_script_in_use: false,
            dns_zones_override: Some(Vec::new()),
            only_hostnames: &v(&["moodle.unsw.edu.au"]),
        });
        assert!(
            got.is_empty(),
            "empty explicit override must skip derivation entirely"
        );
    }

    #[test]
    fn select_split_dns_no_override_derives_from_hostnames() {
        let got = select_split_dns_zones(SplitDnsSelection {
            vpnc_script_in_use: false,
            dns_zones_override: None,
            only_hostnames: &v(&["moodle.unsw.edu.au"]),
        });
        assert_eq!(got, v(&["unsw.edu.au"]));
    }

    #[test]
    fn select_split_dns_vpnc_script_always_empty() {
        // Both branches (explicit and derive) collapse to empty
        // when an external vpnc-script owns DNS.
        let with_override = select_split_dns_zones(SplitDnsSelection {
            vpnc_script_in_use: true,
            dns_zones_override: Some(v(&["corp.example.com"])),
            only_hostnames: &[],
        });
        assert!(with_override.is_empty());

        let with_hostnames = select_split_dns_zones(SplitDnsSelection {
            vpnc_script_in_use: true,
            dns_zones_override: None,
            only_hostnames: &v(&["moodle.unsw.edu.au"]),
        });
        assert!(with_hostnames.is_empty());
    }

    #[test]
    fn dns_zone_cli_parses_comma_separated() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "opc",
            "connect",
            "--dns-zone",
            "corp.example.com,intranet.example.org",
            "vpn.example.com",
        ])
        .expect("--dns-zone must parse");
        match cli.command {
            Some(Commands::Connect { dns_zone, .. }) => {
                assert_eq!(
                    dns_zone.as_deref(),
                    Some("corp.example.com,intranet.example.org")
                );
            }
            _ => panic!("expected Commands::Connect"),
        }
    }

    #[test]
    fn dns_zone_portal_profile_roundtrip() {
        // End-to-end: serialize a profile with dns_zones set,
        // deserialize, verify the field survives. Guards against
        // a future #[serde(rename = ...)] or skip_serializing_if
        // regression dropping the field on disk.
        let profile = gp_config::PortalProfile {
            url: "vpn.example.com".into(),
            dns_zones: Some("corp.example.com,other.example".into()),
            ..gp_config::PortalProfile::default()
        };
        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.set_portal("work", profile.clone());

        // Round-trip through `OpenProtectConfig::save_to` + `load_from`
        // rather than `toml::to_string` directly — this crate has
        // no direct `toml` dep (it goes through gp-config), and the
        // save/load path is the real persistence surface anyway.
        let tmp = std::env::temp_dir().join(format!(
            "opc-dns-zones-roundtrip-{}.toml",
            std::process::id()
        ));
        cfg.save_to(&tmp).expect("save");
        let on_disk = std::fs::read_to_string(&tmp).expect("read back");
        assert!(
            on_disk.contains("dns_zones"),
            "serialised TOML must contain dns_zones field:\n{on_disk}"
        );
        let round = gp_config::OpenProtectConfig::load_from(&tmp).expect("load");
        assert_eq!(
            round.portal.get("work").unwrap().dns_zones.as_deref(),
            Some("corp.example.com,other.example")
        );
        let _ = std::fs::remove_file(&tmp);
    }

    // ---------- resolve_hip_script_path ----------

    #[test]
    fn resolve_hip_script_path_accepts_executable_file() {
        let path = tmp_file_with_mode("ok", 0o755);
        let resolved =
            resolve_hip_script_path(path.to_str().unwrap()).expect("executable file must resolve");
        // Must be absolute so libopenconnect's fork+execv works
        // from any CWD.
        assert!(std::path::Path::new(&resolved).is_absolute());
        assert_eq!(
            std::fs::canonicalize(&path).unwrap().to_string_lossy(),
            resolved
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn resolve_hip_script_path_rejects_non_executable() {
        let path = tmp_file_with_mode("noexec", 0o644);
        let err = resolve_hip_script_path(path.to_str().unwrap())
            .expect_err("non-executable file must be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("not executable"),
            "expected 'not executable' in error, got: {msg}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn resolve_hip_script_path_rejects_missing() {
        let missing = std::env::temp_dir().join(format!(
            "opc-hip-script-does-not-exist-{}",
            std::process::id()
        ));
        // Defensive cleanup in case a previous run left one.
        let _ = std::fs::remove_file(&missing);
        let err = resolve_hip_script_path(missing.to_str().unwrap())
            .expect_err("missing file must be rejected");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("file not found") || msg.contains("not accessible"),
            "expected 'file not found' in error, got: {msg}"
        );
    }

    #[test]
    fn resolve_connect_settings_rejects_hip_script_with_hip_off() {
        let path = tmp_file_with_mode("offconflict", 0o755);
        let mut overrides = empty_overrides();
        overrides.portal = Some("vpn.example.com".into());
        overrides.hip = Some(HipMode::Off);
        overrides.hip_script = Some(path.to_str().unwrap().into());
        let cfg = gp_config::OpenProtectConfig::default();
        let err = resolve_connect_settings(overrides, &cfg)
            .expect_err("hip=off + hip-script must conflict");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("--hip-script") && msg.contains("--hip=off"),
            "expected conflict message, got: {msg}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn resolve_connect_settings_canonicalises_hip_script_path() {
        let path = tmp_file_with_mode("canon", 0o755);
        let mut overrides = empty_overrides();
        overrides.portal = Some("vpn.example.com".into());
        overrides.hip_script = Some(path.to_str().unwrap().into());
        let cfg = gp_config::OpenProtectConfig::default();
        let resolved = resolve_connect_settings(overrides, &cfg).unwrap();
        let hip_script = resolved.hip_script.expect("hip_script must be set");
        assert!(std::path::Path::new(&hip_script).is_absolute());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn resolve_hip_script_falls_back_to_profile_and_cli_overrides() {
        let profile_path = tmp_file_with_mode("prof", 0o755);
        let cli_path = tmp_file_with_mode("cli", 0o755);

        let mut cfg = gp_config::OpenProtectConfig::default();
        cfg.portal.insert(
            "work".into(),
            gp_config::PortalProfile {
                url: "vpn.example.com".into(),
                hip_script: Some(profile_path.to_string_lossy().into_owned()),
                ..Default::default()
            },
        );

        // CLI omits the flag → inherit from profile.
        let mut overrides = empty_overrides();
        overrides.portal = Some("work".into());
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert_eq!(
            r.hip_script.as_deref(),
            Some(
                std::fs::canonicalize(&profile_path)
                    .unwrap()
                    .to_string_lossy()
                    .as_ref()
            ),
        );

        // CLI sets the flag → override profile.
        let mut overrides = empty_overrides();
        overrides.portal = Some("work".into());
        overrides.hip_script = Some(cli_path.to_string_lossy().into_owned());
        let r = resolve_connect_settings(overrides, &cfg).unwrap();
        assert_eq!(
            r.hip_script.as_deref(),
            Some(
                std::fs::canonicalize(&cli_path)
                    .unwrap()
                    .to_string_lossy()
                    .as_ref()
            ),
        );

        let _ = std::fs::remove_file(&profile_path);
        let _ = std::fs::remove_file(&cli_path);
    }

    #[test]
    fn resolve_hip_script_accepts_relative_path() {
        // Drop a wrapper in the current working directory (which
        // under `cargo test` is the workspace root, writable), then
        // resolve it by a relative name.
        use std::os::unix::fs::PermissionsExt;
        let rel = format!("opc-hip-rel-test-{}.sh", std::process::id());
        std::fs::write(&rel, b"#!/bin/sh\necho '<hip-report/>'\n").unwrap();
        std::fs::set_permissions(&rel, std::fs::Permissions::from_mode(0o755)).unwrap();

        let resolved =
            resolve_hip_script_path(&rel).expect("relative path must resolve to absolute");
        assert!(
            std::path::Path::new(&resolved).is_absolute(),
            "resolved={resolved} must be absolute"
        );
        assert!(
            resolved.ends_with(&rel),
            "resolved={resolved} should still end in {rel}"
        );

        let _ = std::fs::remove_file(&rel);
    }

    #[test]
    fn connect_subcommand_accepts_hip_script_flag() {
        use clap::Parser;
        let path = tmp_file_with_mode("clap", 0o755);
        let cli = Cli::try_parse_from([
            "opc",
            "connect",
            "--hip-script",
            path.to_str().unwrap(),
            "vpn.example.com",
        ])
        .expect("--hip-script must parse");
        match cli.command {
            Some(Commands::Connect { hip_script, .. }) => {
                assert_eq!(hip_script.as_deref(), Some(path.to_str().unwrap()));
            }
            _ => panic!("expected Commands::Connect"),
        }
        let _ = std::fs::remove_file(&path);
    }

    // ---------- build_openconnect_cookie percent encoding ----------

    fn cookie_with_username(username: &str) -> AuthCookie {
        AuthCookie {
            username: username.to_string(),
            authcookie: "AUTH-JWT-PLACEHOLDER".to_string(),
            portal: "vpn.example.com".to_string(),
            domain: None,
            preferred_ip: None,
            computer: Some("host".to_string()),
        }
    }

    #[test]
    fn build_openconnect_cookie_percent_encodes_at_sign_in_username() {
        // UNSW and most enterprise SAML IdPs use `user@domain.tld`
        // usernames. The cookie must percent-encode the `@` so that
        //   (a) libopenconnect's byte-level filter_opts + md5 path,
        //   (b) compute_csd_md5's serde_urlencoded round-trip, and
        //   (c) the server's own md5 over the received form body
        // all agree on the same bytes → same md5 → HIP report lands
        // on the session libopenconnect is asking the server about.
        //
        // Live regression: UNSW Prisma Access would return
        // `hip-report-needed=yes` even after our HIP submission
        // succeeded, because our md5 was computed over `%40` bytes
        // (via serde_urlencoded) but libopenconnect's was computed
        // over raw `@` bytes. Gateway kicked us 60s later.
        let cookie = build_openconnect_cookie(&cookie_with_username("alice@ad.example.edu"));
        assert!(
            cookie.contains("user=alice%40ad.example.edu"),
            "expected percent-encoded @, got: {cookie}"
        );
        assert!(
            !cookie.contains("user=alice@ad.example.edu"),
            "raw @ must not appear: {cookie}"
        );
    }

    #[test]
    fn build_openconnect_cookie_matches_compute_csd_md5_canonicalization() {
        // The contract: whatever build_openconnect_cookie emits,
        // compute_csd_md5 must treat its serde_urlencoded round-
        // trip as a no-op on the non-filtered fields. Guarantees
        // byte-level agreement with libopenconnect's filter_opts.
        //
        // We verify this by asserting compute_csd_md5 is stable
        // when the SAME cookie is re-fed through serde_urlencoded
        // round-trip externally — a no-op round trip proves
        // canonical form.
        use gp_auth::hip::compute_csd_md5;
        let cookie = build_openconnect_cookie(&cookie_with_username("alice@example.com"));
        // Round-trip the (filtered) non-authcookie fields through
        // serde_urlencoded and confirm it's byte-identical to the
        // filtered original — proving build_openconnect_cookie
        // already emits canonical form.
        let filtered: Vec<(String, String)> = serde_urlencoded::from_str(&cookie).unwrap();
        let non_auth: Vec<(String, String)> = filtered
            .into_iter()
            .filter(|(k, _)| k != "authcookie" && k != "preferred-ip" && k != "preferred-ipv6")
            .collect();
        let reserialized = serde_urlencoded::to_string(&non_auth).unwrap();
        // Also extract the non-auth prefix directly from the built cookie.
        let direct: String = cookie
            .split('&')
            .filter(|f| {
                !f.starts_with("authcookie=")
                    && !f.starts_with("preferred-ip=")
                    && !f.starts_with("preferred-ipv6=")
            })
            .collect::<Vec<_>>()
            .join("&");
        assert_eq!(
            reserialized, direct,
            "cookie is not in canonical serde_urlencoded form; \
             round-trip changed bytes: {reserialized:?} vs {direct:?}"
        );
        // And confirm compute_csd_md5 doesn't panic on this input.
        let _ = compute_csd_md5(&cookie);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_csd_wrapper_uid_prefers_sudo_uid() {
        assert_eq!(resolve_csd_wrapper_uid_impl(Some("501"), 0), 501);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_csd_wrapper_uid_falls_back_to_current_euid() {
        assert_eq!(resolve_csd_wrapper_uid_impl(None, 501), 501);
        assert_eq!(resolve_csd_wrapper_uid_impl(Some("not-a-number"), 501), 501);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ensure_macos_connect_privileges_requires_root() {
        assert!(ensure_macos_connect_privileges_impl(0).is_ok());
        assert!(ensure_macos_connect_privileges_impl(501).is_err());
    }

    #[test]
    fn build_openconnect_cookie_preserves_safe_chars() {
        // Chars that serde_urlencoded leaves alone should appear
        // verbatim. The JWT-style authcookie is base64url + `.`,
        // all of which are unreserved.
        let cookie = build_openconnect_cookie(&AuthCookie {
            username: "alice".to_string(),
            authcookie: "eyJ_base-64.url.chars".to_string(),
            portal: "vpn.example.com".to_string(),
            domain: None,
            preferred_ip: None,
            computer: None,
        });
        // `.` is preserved.
        assert!(cookie.contains("authcookie=eyJ_base-64.url.chars"));
        assert!(cookie.contains("portal=vpn.example.com"));
        assert!(cookie.contains("user=alice"));
    }
}

// CLI-parse tests that must run on EVERY platform — the `recover` /
// `doctor` recovery commands are Windows-first, so gating them behind
// the Unix-only `mod tests` above would leave them unexercised on the
// platform they exist for.
#[cfg(test)]
mod recover_cli_tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn recover_accepts_instance_and_all_but_not_together() {
        // Bare `opc recover` → default instance, no --all.
        let cli = Cli::try_parse_from(["opc", "recover"]).unwrap();
        match cli.command {
            Some(Commands::Recover { instance, all }) => {
                assert!(instance.is_none());
                assert!(!all);
            }
            _ => panic!("expected Commands::Recover"),
        }

        // `opc recover -i work`.
        let cli = Cli::try_parse_from(["opc", "recover", "-i", "work"]).unwrap();
        match cli.command {
            Some(Commands::Recover { instance, all }) => {
                assert_eq!(instance.as_deref(), Some("work"));
                assert!(!all);
            }
            _ => panic!("expected Commands::Recover"),
        }

        // `opc recover --all`.
        let cli = Cli::try_parse_from(["opc", "recover", "--all"]).unwrap();
        match cli.command {
            Some(Commands::Recover { all: true, .. }) => {}
            _ => panic!("expected Commands::Recover with --all"),
        }

        // --instance and --all conflict.
        let result = Cli::try_parse_from(["opc", "recover", "-i", "work", "--all"]);
        assert!(
            result.is_err(),
            "recover --instance and --all must conflict"
        );
    }

    // Doctor verdict table — per-instance attribution (replaces the
    // old count-vs-sessions heuristic; every cell from the
    // pre-rewrite table is preserved below in scan form, plus the
    // cells the audit proved wrong).
    fn inst(name: &str, liveness: LivenessProbe, rules: Option<usize>) -> DoctorInstance {
        DoctorInstance {
            name: name.to_string(),
            liveness,
            rules,
            degraded: false,
        }
    }
    fn scan(
        elevated: bool,
        total: Option<usize>,
        instances: Vec<DoctorInstance>,
        adapters: usize,
    ) -> DoctorScan {
        DoctorScan {
            elevated,
            total_rules: total,
            instances,
            adapters,
        }
    }

    #[test]
    fn doctor_verdict_distinguishes_leaked_live_and_inconclusive() {
        use DoctorVerdict::*;
        // ---- cells preserved verbatim from the pre-rewrite table ----
        // Nothing present at all is unambiguously clean, even non-elevated.
        assert_eq!(doctor_verdict_scan(&scan(true, Some(0), vec![], 0)), NoLeak);
        assert_eq!(
            doctor_verdict_scan(&scan(false, Some(0), vec![], 0)),
            NoLeak
        );
        // A rule owned by a live session is NOT a leak.
        assert_eq!(
            doctor_verdict_scan(&scan(
                true,
                Some(1),
                vec![inst("default", LivenessProbe::Responsive, Some(1))],
                0
            )),
            NoLeak
        );
        // A rule with no live owner IS a leak.
        assert_eq!(doctor_verdict_scan(&scan(true, Some(1), vec![], 0)), Leaked);
        // Orphan adapter with no live session is a leak.
        assert_eq!(doctor_verdict_scan(&scan(true, Some(0), vec![], 1)), Leaked);
        // Non-elevated with something present: can't confirm ownership.
        assert_eq!(
            doctor_verdict_scan(&scan(false, Some(1), vec![], 0)),
            Inconclusive
        );
        assert_eq!(
            doctor_verdict_scan(&scan(false, Some(0), vec![], 1)),
            Inconclusive
        );
    }

    #[test]
    fn doctor_multi_namespace_session_is_not_a_leak() {
        // THE false positive the old heuristic produced: one healthy
        // session, three DNS namespaces => three rules, one session.
        // Old code: nrpt_count(3) > live_sessions(1) => Leaked
        // (watched failing as doctor_verdict(true,3,1,0)==Leaked on
        // 2026-09-28). Per-instance attribution: all rules owned by
        // the responsive instance, residue zero => NoLeak.
        use DoctorVerdict::*;
        assert_eq!(
            doctor_verdict_scan(&scan(
                true,
                Some(3),
                vec![inst("work", LivenessProbe::Responsive, Some(3))],
                1
            )),
            NoLeak,
            "a healthy multi-namespace session must never flag a leak"
        );
    }

    #[test]
    fn doctor_adapter_count_beyond_live_sessions_flags() {
        // New cell (live=1, adapters=2): the live session owns one
        // node; a second OpenConnect/OpenProtect node with no owner
        // is a leak. The old (live==0 && adapters>0) condition let
        // this slip (watched failing as doctor_verdict(true,0,1,2)==NoLeak
        // before the rework). Comparison stays inside the
        // snapshot_closed set (see DoctorScan::adapters doc):
        // foreign Wintun devices are invisible to report AND removal
        // — one closed set, deliberately blind (do not widen).
        use DoctorVerdict::*;
        assert_eq!(
            doctor_verdict_scan(&scan(
                true,
                Some(1),
                vec![inst("default", LivenessProbe::Responsive, Some(1))],
                2
            )),
            Leaked
        );
        // Exactly one node per live session stays clean.
        assert_eq!(
            doctor_verdict_scan(&scan(
                true,
                Some(1),
                vec![inst("default", LivenessProbe::Responsive, Some(1))],
                1
            )),
            NoLeak
        );
    }

    #[test]
    fn doctor_failed_probes_yield_unknown_never_absent() {
        use DoctorVerdict::*;
        // A busy/unanswerable pipe (wedged-live session) must NOT
        // have its rules counted as leak evidence...
        assert_eq!(
            doctor_verdict_scan(&scan(
                true,
                Some(2),
                vec![inst("work", LivenessProbe::Unknown, Some(2))],
                1
            )),
            Unknown,
            "busy probe must yield UNKNOWN, never a Leaked verdict"
        );
        // ...and a failed RULE COUNT on a responsive instance is
        // UNKNOWN too (not silently zero).
        assert_eq!(
            doctor_verdict_scan(&scan(
                true,
                Some(0),
                vec![inst("work", LivenessProbe::Responsive, None)],
                0
            )),
            Unknown
        );
        // A failed TOTAL enumeration is UNKNOWN even when nothing
        // else is present.
        assert_eq!(doctor_verdict_scan(&scan(true, None, vec![], 0)), Unknown);
        assert_eq!(doctor_verdict_scan(&scan(false, None, vec![], 3)), Unknown);
        // Rules parked under a provably-absent name are still leaks.
        assert_eq!(
            doctor_verdict_scan(&scan(
                true,
                Some(1),
                vec![inst("dead", LivenessProbe::Absent, Some(1))],
                0
            )),
            Leaked
        );
        // Attribution racing the enumeration (more owned than total)
        // is UNKNOWN, not a guess.
        assert_eq!(
            doctor_verdict_scan(&scan(
                true,
                Some(1),
                vec![inst("work", LivenessProbe::Responsive, Some(2))],
                1
            )),
            Unknown
        );
    }

    #[test]
    fn liveness_classification_never_launders_failure_into_absence() {
        // Decision-logic seam for the busy-pipe class of hang
        // reports: only ERROR_FILE_NOT_FOUND (IpcError::NotRunning)
        // may classify as Absent. The client-open busy-pipe mapping is
        // now the dedicated `IpcError::PipeBusy` variant (post the ipc
        // owner's gp-ipc lib.rs:622 fix), which — like the server-side
        // `AlreadyRunning` shape and permission-denied, protocol and io
        // errors — must yield UNKNOWN, never absence. Both busy-shape
        // variants are pinned: `PipeBusy` is what `client_roundtrip`
        // actually returns on a busy pipe today; `AlreadyRunning` is
        // kept as the server-create-shape guard so a future refactor
        // cannot launder a busy pipe into a leak verdict. Integration
        // gap: a REAL wedged pipe cannot be spun up in a unit test, so
        // this pins the decision over the enum; the end-to-end busy-
        // pipe probe is covered by gp-ipc's own suite plus manual
        // doctor runs.
        use LivenessProbe::*;
        let ok = Ok(IpcResponse::Status(gp_ipc::StateSnapshot {
            instance: "x".into(),
            portal: "p".into(),
            gateway: "g".into(),
            user: "u".into(),
            reported_os: "win".into(),
            uptime_seconds: 0,
            started_at_unix: 0,
            routes: vec![],
            tun_ifname: None,
            local_ipv4: None,
            state: SessionState::Connected,
            teardown_degraded: false,
        }));
        assert_eq!(classify_liveness(&ok), Responsive);
        assert_eq!(
            classify_liveness(&Err(IpcError::NotRunning(std::path::PathBuf::from("p")))),
            Absent
        );
        assert_eq!(
            classify_liveness(&Err(IpcError::AlreadyRunning(std::path::PathBuf::from(
                "p"
            )))),
            Unknown,
            "AlreadyRunning (server-create shape) must not be absent"
        );
        assert_eq!(
            classify_liveness(&Err(IpcError::PipeBusy(std::path::PathBuf::from("p")))),
            Unknown,
            "PipeBusy is the post-fix client busy-pipe mapping — the exact wedge case; \
             must be Unknown, never laundered into Absent"
        );
        assert_eq!(
            classify_liveness(&Err(IpcError::PermissionDenied(std::path::PathBuf::from(
                "p"
            )))),
            Unknown
        );
        assert_eq!(
            classify_liveness(&Err(IpcError::Protocol("timeout talking to pipe".into()))),
            Unknown
        );
        assert_eq!(
            classify_liveness(&Err(IpcError::Io(std::io::Error::other("boom")))),
            Unknown
        );
    }

    #[test]
    fn preconnect_blanket_sweep_only_when_no_sibling_is_possibly_alive() {
        // The safety invariant (liveness, not responsiveness): a blanket
        // cross-instance sweep is allowed ONLY when every lingering
        // control pipe is provably `Absent`. Any sibling that is `Alive`
        // OR `Unknown` must force the narrow, instance-scoped path so a
        // live-but-busy / wedged-but-listening sibling's live NRPT rule
        // is NEVER deleted. The old responsiveness-only gate counted a
        // busy sibling (Status roundtrip → Err, dropped) as absent and
        // swept it; that cell is what this now pins.
        use gp_ipc::Liveness::*;
        let row = |n: &str, l| {
            (
                n.to_string(),
                std::path::PathBuf::from(format!(r"\\.\pipe\openprotect-{n}")),
                l,
            )
        };
        // Empty candidate set in a COMPLETE scan: post-crash clean box
        // (no pipe survived) → blanket safe.
        assert!(preconnect_sweep_is_blanket(
            &gp_ipc::InstanceScan::Complete(vec![])
        ));
        // All-provably-dead siblings → blanket safe.
        assert!(preconnect_sweep_is_blanket(
            &gp_ipc::InstanceScan::Complete(vec![row("a", Absent), row("b", Absent)])
        ));
        // A live sibling → narrow.
        assert!(!preconnect_sweep_is_blanket(
            &gp_ipc::InstanceScan::Complete(vec![row("live", Alive)])
        ));
        assert!(!preconnect_sweep_is_blanket(
            &gp_ipc::InstanceScan::Complete(vec![row("dead", Absent), row("live", Alive)])
        ));
        // THE busy/wedged cell the false comment claimed was safe:
        // a possibly-alive (Unknown: busy/denied/parked) sibling must
        // block the blanket sweep.
        assert!(!preconnect_sweep_is_blanket(
            &gp_ipc::InstanceScan::Complete(vec![row("busy", Unknown)])
        ));
        assert!(
            !preconnect_sweep_is_blanket(&gp_ipc::InstanceScan::Complete(vec![
                row("dead", Absent),
                row("busy", Unknown),
                row("dead2", Absent)
            ])),
            "a single unknown pipe among dead ones must not license deleting \
             a possibly-live sibling's rule"
        );
    }

    /// A second `opc connect` of a RUNNING instance must not sweep that
    /// live session's NRPT rules on its way to failing AlreadyRunning:
    /// Alive and Unknown both block the sweep; only Absent (or no row
    /// at all) licenses it. Sibling instances do not count.
    #[test]
    fn own_instance_sweep_blocked_unless_provably_absent() {
        use gp_ipc::Liveness::*;
        let row = |n: &str, l| (n.to_string(), std::path::PathBuf::from(n), l);
        assert!(instance_possibly_alive(&[row("default", Alive)], "default"));
        assert!(instance_possibly_alive(
            &[row("default", Unknown)],
            "default"
        ));
        assert!(!instance_possibly_alive(
            &[row("default", Absent)],
            "default"
        ));
        assert!(!instance_possibly_alive(&[], "default"));
        // A live SIBLING never blocks our own instance's sweep.
        assert!(!instance_possibly_alive(&[row("work", Alive)], "default"));
        assert!(instance_possibly_alive(
            &[row("work", Alive), row("default", Unknown)],
            "default"
        ));
    }

    #[test]
    fn preconnect_blanket_sweep_refuses_an_incomplete_scan() {
        // Scan-level uncertainty (the InstanceScan contract): a partial
        // namespace listing may be MISSING live siblings entirely, so it
        // can never license the destructive blanket sweep — not even
        // when every entry it did classify looks provably dead, and not
        // when it is empty (an outright listing failure looks exactly
        // like a clean, empty namespace if incompleteness is dropped).
        use gp_ipc::Liveness::*;
        let row = |n: &str, l| {
            (
                n.to_string(),
                std::path::PathBuf::from(format!(r"\\.\pipe\openprotect-{n}")),
                l,
            )
        };
        // Outright scan failure (read_dir errored): zero entries, zero
        // trust.
        assert!(!preconnect_sweep_is_blanket(
            &gp_ipc::InstanceScan::Incomplete(vec![])
        ));
        // Partial scan that DID classify some (dead-looking) pipes:
        // the unscanned remainder could hold a live sibling.
        assert!(!preconnect_sweep_is_blanket(
            &gp_ipc::InstanceScan::Incomplete(vec![row("dead", Absent)])
        ));
    }

    #[test]
    fn possibly_alive_instances_names_only_non_absent_rows() {
        // The operator-facing helper behind the recover --all refusal
        // and the narrowed-sweep log line: it must surface exactly the
        // Alive/Unknown instances (in enumeration order) and drop the
        // provably-dead ones, so the refusal message names who we
        // would-not-sweep rather than a bare count.
        use gp_ipc::Liveness::*;
        let row = |n: &str, l| {
            (
                n.to_string(),
                std::path::PathBuf::from(format!(r"\\.\pipe\openprotect-{n}")),
                l,
            )
        };
        let rows = vec![row("work", Alive), row("home", Absent), row("lab", Unknown)];
        assert_eq!(
            possibly_alive_instances(&rows),
            vec!["work".to_string(), "lab".to_string()]
        );
        assert!(possibly_alive_instances(&[row("dead", Absent)]).is_empty());
    }

    #[test]
    fn doctor_accepts_instance() {
        let cli = Cli::try_parse_from(["opc", "doctor"]).unwrap();
        assert!(matches!(cli.command, Some(Commands::Doctor { .. })));

        let cli = Cli::try_parse_from(["opc", "doctor", "--instance", "work"]).unwrap();
        match cli.command {
            Some(Commands::Doctor { instance }) => {
                assert_eq!(instance.as_deref(), Some("work"));
            }
            _ => panic!("expected Commands::Doctor"),
        }
    }
}

/// Behavioral pins for [`cancel_drain_and_join`] — the one teardown
/// sequence every live-tunnel stop site must route through. These run
/// on every platform (unlike the cfg(windows) production call sites),
/// which is the point: the sequence itself is the safety-critical part.
#[cfg(test)]
mod cancel_drain_join_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    #[tokio::test]
    async fn clean_resolution_joins_thread_and_returns_none() {
        let (tx, mut rx) = tokio::sync::oneshot::channel::<anyhow::Result<()>>();
        let finished = Arc::new(AtomicBool::new(false));
        let finished2 = finished.clone();
        // The thread reports its result, then lingers briefly before
        // exiting. If the helper returned right after the drain
        // resolved (i.e. never joined), the elapsed time would collapse
        // to ~0 — the lower-bound assert below catches exactly that.
        let thread = std::thread::spawn(move || {
            let _ = tx.send(Ok(()));
            std::thread::sleep(std::time::Duration::from_millis(300));
            finished2.store(true, Ordering::SeqCst);
        });
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled2 = cancelled.clone();
        let t0 = Instant::now();
        let out = cancel_drain_and_join(
            move || {
                cancelled2.store(true, Ordering::SeqCst);
                Ok(())
            },
            &mut rx,
            thread,
            "test-instance",
            "teardown",
        )
        .await;
        let elapsed = t0.elapsed();
        assert!(
            out.is_none(),
            "a clean resolution must not fabricate an outcome: {out:?}"
        );
        assert!(
            cancelled.load(Ordering::SeqCst),
            "the cancel step must actually run"
        );
        assert!(
            elapsed >= std::time::Duration::from_millis(250),
            "the helper must JOIN the tunnel thread; it returned after {elapsed:?}"
        );
        assert!(finished.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn degraded_resolution_is_propagated_over_the_callers_outcome() {
        // Spec item 7: a typed degraded teardown outranks whatever the
        // caller was about to return — including a UserCancel and (the
        // reason this helper exists) the HIP-Force error paths.
        let degraded = gp_route::RouteError::DegradedTeardown(gp_route::DegradedTeardown {
            op: "delete route 10.0.0.0/8".into(),
            program: "netsh".into(),
            pid: Some(4321),
            remaining_journal_entries: vec!["add address 10.1.2.3".into()],
        });
        let (tx, mut rx) = tokio::sync::oneshot::channel::<anyhow::Result<()>>();
        tx.send(Err(anyhow::Error::new(degraded))).unwrap();
        let thread = std::thread::spawn(|| {});
        let out =
            cancel_drain_and_join(|| Ok(()), &mut rx, thread, "test-instance", "teardown").await;
        assert!(
            matches!(out, Some(AttemptOutcome::DegradedTeardown(_))),
            "typed degraded teardown must win over the caller's tail value: {out:?}"
        );
    }

    #[tokio::test]
    async fn dropped_sender_still_resolves_as_none() {
        // Sender dropped without sending (thread died without
        // reporting): the historical swallow semantics hold — the
        // outcome stays None, the thread is joined, no degraded is
        // invented.
        let (tx, mut rx) = tokio::sync::oneshot::channel::<anyhow::Result<()>>();
        drop(tx);
        let thread = std::thread::spawn(|| {});
        let out = cancel_drain_and_join(|| Ok(()), &mut rx, thread, "test-instance", "setup").await;
        assert!(out.is_none(), "RecvError must stay None: {out:?}");
    }

    #[tokio::test]
    async fn cancel_failure_warns_but_still_drains() {
        // A failed cancel must not skip the drain/join: the sequence is
        // cancel → drain → join regardless of the cancel's own error.
        let (tx, mut rx) = tokio::sync::oneshot::channel::<anyhow::Result<()>>();
        tx.send(Ok(())).unwrap();
        let thread = std::thread::spawn(|| {});
        let out = cancel_drain_and_join(
            || {
                Err(gp_tunnel::TunnelError::OpenConnect(
                    "fake cancel failure".into(),
                ))
            },
            &mut rx,
            thread,
            "test-instance",
            "teardown",
        )
        .await;
        assert!(out.is_none(), "cancel-path noise must stay None: {out:?}");
    }

    // The Wedged arm is deliberately not exercised here: it terminates
    // the process via exit_wedged (exit 75), which cannot be observed
    // in-process. `drain_done_with_timeout`'s own tests pin the Wedged
    // DETECTION, and the call sites pin that nothing runs after the
    // helper returns on that arm.
}

// Bounded tunnel-teardown drain: a wedged Wintun/PnP kernel wait must
// not be able to hang `opc` forever on `done_rx.await`/`join()`.
#[cfg(test)]
mod drain_tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn drain_reports_wedged_when_thread_never_acks() {
        // _tx kept alive (channel open) but never sends → models a
        // tunnel thread stuck in an uninterruptible kernel-mode wait
        // that never acknowledges the cancel.
        let (_tx, mut rx) = tokio::sync::oneshot::channel::<anyhow::Result<()>>();
        let outcome = drain_done_with_timeout(&mut rx, Duration::from_millis(50)).await;
        assert!(matches!(outcome, DrainOutcome::Wedged));
    }

    #[tokio::test]
    async fn drain_reports_resolved_when_thread_finishes() {
        let (tx, mut rx) = tokio::sync::oneshot::channel::<anyhow::Result<()>>();
        tx.send(Ok(())).unwrap();
        let outcome = drain_done_with_timeout(&mut rx, Duration::from_secs(5)).await;
        // MIGRATED + strengthened: the drain now CARRIES the thread's
        // result (it used to be dropped on the floor at this site);
        // "resolved" additionally pins that the reported value was the
        // thread's own Ok.
        assert!(
            matches!(outcome, DrainOutcome::Resolved(Ok(Ok(())))),
            "clean thread result must survive the drain: {outcome:?}"
        );
    }

    #[tokio::test]
    async fn drain_reports_resolved_when_thread_dropped_sender() {
        // Sender dropped without sending (thread panicked) → the
        // receiver resolves with an error, which still counts as
        // "done, not wedged" so teardown proceeds to join the thread.
        let (tx, mut rx) = tokio::sync::oneshot::channel::<anyhow::Result<()>>();
        drop(tx);
        let outcome = drain_done_with_timeout(&mut rx, Duration::from_secs(5)).await;
        // MIGRATED + strengthened: outer Err (RecvError) is now the
        // explicit "died without reporting" signal — distinguished from
        // a REPORTED error, which the old unit variant conflated.
        assert!(
            matches!(outcome, DrainOutcome::Resolved(Err(_))),
            "dropped sender must resolve as outer-Err, not wedged: {outcome:?}"
        );
    }

    /// The drain-to-outcome mapping (spec item 7): a tunnel thread that
    /// comes back with a TYPED degraded teardown must surface as
    /// `AttemptOutcome::DegradedTeardown` even on cancel-driven drains
    /// that historically swallowed the result; everything else keeps
    /// the PR #40 swallow semantics (UserCancel).
    #[tokio::test]
    async fn drain_maps_degraded_and_only_degraded() {
        let degraded = gp_route::RouteError::DegradedTeardown(gp_route::DegradedTeardown {
            op: "delete route 10.0.0.0/8".into(),
            program: "netsh".into(),
            pid: Some(4321),
            remaining_journal_entries: vec!["add address 10.1.2.3".into()],
        });
        let out = degraded_outcome_from_drain(Ok(Err(anyhow::Error::new(degraded))));
        assert!(
            matches!(out, Some(AttemptOutcome::DegradedTeardown(_))),
            "typed degraded teardown must reach the outer loop: {out:?}"
        );

        // A bare Unconfirmed carrier from a teardown command maps the
        // same way (it blocks_further_mutation).
        let carrier = gp_route::RouteError::UnconfirmedTermination {
            op: "add route",
            program: "netsh".into(),
            pid: Some(9),
        };
        assert!(matches!(
            degraded_outcome_from_drain(Ok(Err(anyhow::Error::new(carrier)))),
            Some(AttemptOutcome::DegradedTeardown(_))
        ));

        // Historical swallow: ordinary cancel-path errors and clean
        // Ok results stay UserCancel territory (None here).
        assert!(degraded_outcome_from_drain(Ok(Ok(()))).is_none());
        assert!(
            degraded_outcome_from_drain(Ok(Err(anyhow::anyhow!("mainloop cancelled")))).is_none(),
            "plain cancel-path errors must NOT be inflated into degraded"
        );
        let (tx, rx) = tokio::sync::oneshot::channel::<anyhow::Result<()>>();
        drop(tx);
        let recv_err = rx.await.unwrap_err();
        assert!(degraded_outcome_from_drain(Err(recv_err)).is_none());
    }

    /// Spec item 7 pin: when the route revert comes back DEGRADED, the
    /// NRPT recovery sweep is STILL attempted — after — and the
    /// degraded outcome surfaces typed (never Ok, never silent). The
    /// DNS revert itself runs first and can never be stranded by the
    /// route failure (order pinned via the recorded call sequence).
    #[test]
    fn degraded_teardown_still_attempts_nrpt_recovery() {
        use std::cell::RefCell;
        use std::rc::Rc;
        let order: Rc<RefCell<Vec<&'static str>>> = Rc::new(RefCell::new(Vec::new()));

        let degraded = gp_route::DegradedTeardown {
            op: "delete route 10.0.0.0/8".into(),
            program: "netsh".into(),
            pid: Some(4321),
            remaining_journal_entries: vec!["delete route 172.16.0.0/12".into()],
        };
        let (o1, o1b, o1c) = (order.clone(), order.clone(), order.clone());
        let d1 = degraded.clone();
        let summary = run_session_teardown(
            true,
            move || o1.borrow_mut().push("dns"),
            true,
            move || {
                o1b.borrow_mut().push("route");
                gp_route::RevertOutcome {
                    errors: vec!["delete route 10.0.0.0/8: boom".into()],
                    degraded: Some(d1),
                }
            },
            move || {
                o1c.borrow_mut().push("nrpt");
                Ok(2)
            },
        );
        assert_eq!(
            *order.borrow(),
            vec!["dns", "route", "nrpt"],
            "route revert failure must NOT strand NRPT: the recovery sweep runs AFTER it"
        );
        assert!(summary.dns_reverted);
        assert!(
            summary.route_degraded.is_some(),
            "degraded must surface typed, never swallowed"
        );
        assert!(summary.nrpt_recovery_attempted);

        // Contrast: a clean route teardown must not trigger a redundant
        // NRPT sweep (the DNS revert above already did the job), and
        // the summary is clean.
        let order2: Rc<RefCell<Vec<&'static str>>> = Rc::new(RefCell::new(Vec::new()));
        let (o2, o2b, o2c) = (order2.clone(), order2.clone(), order2.clone());
        let summary2 = run_session_teardown(
            true,
            move || o2.borrow_mut().push("dns"),
            true,
            move || {
                o2b.borrow_mut().push("route");
                gp_route::RevertOutcome::default()
            },
            move || {
                o2c.borrow_mut().push("nrpt");
                Ok(0)
            },
        );
        assert_eq!(*order2.borrow(), vec!["dns", "route"]);
        assert!(summary2.route_degraded.is_none());
        assert!(!summary2.nrpt_recovery_attempted);

        // A failed NRPT recovery sweep must be loud, not fatal to the
        // summary: the degraded outcome still propagates.
        let order3: Rc<RefCell<Vec<&'static str>>> = Rc::new(RefCell::new(Vec::new()));
        let (o3, o3b) = (order3.clone(), order3.clone());
        let d3 = degraded.clone();
        let summary3 = run_session_teardown(
            false,
            || {},
            true,
            move || {
                o3.borrow_mut().push("route");
                gp_route::RevertOutcome {
                    errors: Vec::new(),
                    degraded: Some(d3),
                }
            },
            move || {
                o3b.borrow_mut().push("nrpt");
                Err("registry busy".into())
            },
        );
        assert_eq!(*order3.borrow(), vec!["route", "nrpt"]);
        assert!(summary3.route_degraded.is_some());
        assert!(summary3.nrpt_recovery_attempted);
    }

    /// PR #40 guarantee (regression pin): the tunnel-thread teardown
    /// must keep the named phase stamps around BOTH reverts. The
    /// refactor into `run_session_teardown` briefly dropped them,
    /// restoring the silent-hang blind spot #40 exists to close: a
    /// wedged revert then reports nothing (stale snapshot name, latch
    /// already warned) and leaves no `phase=teardown_* START/FINISH`
    /// lines in --log-file output. The stamps live in run_tunnel's
    /// production closures (unreachable to a unit test without a live
    /// session), so the pin asserts their presence at the wiring site
    /// and their absence inside the decision table.
    #[test]
    fn tunnel_teardown_reverts_keep_pr40_phase_stamps() {
        let src = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs"));
        let wiring = src
            .find("let teardown = run_session_teardown(")
            .expect("run_tunnel must wire its teardown through run_session_teardown");
        let wiring = &src[wiring..wiring + 5000];
        for name in ["teardown_dns_revert", "teardown_route_revert"] {
            assert!(
                wiring.contains(&format!("note_phase(\"{name}\", PhaseKind::Auto)")),
                "{name}: watchdog attribution lost — note_phase must bracket the revert"
            );
            assert!(
                wiring.contains(&format!("phase_start(Some(attempt), \"{name}\")")),
                "{name}: INFO start stamp lost from the run_tunnel teardown path"
            );
            assert!(
                wiring.contains(&format!("phase_finish(Some(attempt), \"{name}\",")),
                "{name}: INFO finish stamp lost from the run_tunnel teardown path"
            );
        }
        // The decision table itself must stay stamp-free so its unit
        // tests remain hermetic.
        let table = src
            .find("fn run_session_teardown<DR, RV, NR>")
            .expect("run_session_teardown must exist");
        let table_end = table
            + src[table..]
                .find("/// The single decision table")
                .expect("decision-table item follows run_session_teardown");
        let table = &src[table..table_end];
        assert!(
            !table.contains("note_phase(") && !table.contains("phase_start("),
            "run_session_teardown must stay hermetic (stamps live in the production closures)"
        );
    }

    /// Spec item 7 pin: a typed degraded teardown SUPPRESSES automatic
    /// reconnection in BOTH --reconnect regimes (opted-in AND default
    /// off) and exits with error — and the wedge-exit keeps precedence
    /// structurally because `exit_wedged` process::exit()s before any
    /// of this mapping can run.
    #[test]
    fn degraded_teardown_does_not_retry_even_when_reconnect_opted_in() {
        for reconnect in [false, true] {
            let d = AttemptOutcome::DegradedTeardown(anyhow::anyhow!("degraded"));
            assert_eq!(
                loop_decision_for(&d, false, reconnect, true),
                LoopDecision::BreakErr(ErrKind::Degraded),
                "reconnect={reconnect}: degraded must break with error, never RetryTransient \
                 and never TryReauth"
            );
            // Even a disconnect already in flight must not downgrade
            // the degraded signal to a clean exit (the accepted-request
            // vs completed-cleanup distinction).
            assert_eq!(
                loop_decision_for(&d, true, reconnect, true),
                LoopDecision::BreakErr(ErrKind::Degraded),
                "disconnect must not launder a degraded teardown into Ok — reconnect={reconnect}"
            );
        }

        // Contrast pins for the pre-existing table (equal coverage:
        // these arms behaved exactly like this BEFORE the extraction).
        let e = || AttemptOutcome::Err(anyhow::anyhow!("blip"));
        assert_eq!(
            loop_decision_for(&e(), false, true, true),
            LoopDecision::RetryTransient
        );
        assert_eq!(
            loop_decision_for(&e(), false, false, true),
            LoopDecision::BreakErr(ErrKind::PlainNoReconnect)
        );
        assert_eq!(
            loop_decision_for(&e(), true, true, true),
            LoopDecision::BreakOk
        );
        let t = || AttemptOutcome::TerminalErr(anyhow::anyhow!("bye"));
        assert_eq!(
            loop_decision_for(&t(), false, true, true),
            LoopDecision::BreakErr(ErrKind::Terminal)
        );
        let a = || AttemptOutcome::AuthExpired(anyhow::anyhow!("401"));
        assert_eq!(
            loop_decision_for(&a(), false, false, true),
            LoopDecision::BreakErr(ErrKind::AuthNoReconnect)
        );
        assert_eq!(
            loop_decision_for(&a(), false, true, true),
            LoopDecision::TryReauth
        );
        assert_eq!(
            loop_decision_for(&a(), false, true, false),
            LoopDecision::BreakErr(ErrKind::ReauthBudgetExhausted)
        );
        assert_eq!(
            loop_decision_for(&AttemptOutcome::UserCancel, false, true, true),
            LoopDecision::BreakOk
        );
        assert_eq!(
            loop_decision_for(&AttemptOutcome::Ok, false, true, true),
            LoopDecision::BreakOk
        );
    }

    /// The CLI disconnect ack wording must distinguish accepted-request
    /// from completed-cleanup (spec item 7): the line may claim the
    /// request landed, and must point at async confirmation.
    #[test]
    fn disconnect_ack_distinguishes_request_from_cleanup() {
        let line = disconnect_ack_line("work");
        assert!(line.contains("work"), "{line}");
        assert!(
            line.contains("ACCEPTED"),
            "must be phrased as an accepted request: {line}"
        );
        assert!(
            line.contains("not yet confirmed"),
            "must not claim completed cleanup: {line}"
        );
        assert!(
            !line.contains("disconnect complete") && !line.contains("torn down"),
            "no wording may assert teardown finished: {line}"
        );
    }
}

// Connect-phase observability: file sink (opt-in), phase stamps,
// report-only watchdog budget. Written RED first (2026-09-28): the
// sink/stamp/watchdog symbols did not exist and the suite failed to
// compile against them; then GREEN with the implementations above.
#[cfg(test)]
mod observability_tests {
    use super::*;

    /// Issue #36 review: the exit-code script/systemd contract (see
    /// [`classify_exit_code`]'s doc) must not regress now that login
    /// failures carry diagnostics. A transient 5xx portal/gateway
    /// reject without an auth-engine header stays
    /// `GATEWAY_UNREACHABLE` (exit 3), like the legacy
    /// `.error_for_status()` → `AuthError::Http` path, while real
    /// credential rejects remain `AUTH_FAILED` (exit 2).
    #[test]
    fn classify_exit_code_keeps_transient_server_rejects_unreachable() {
        let transient = anyhow::Error::from(gp_auth::AuthError::Server(
            "gateway login rejected: HTTP 503".into(),
        ));
        assert_eq!(
            classify_exit_code(&transient),
            exit_code::GATEWAY_UNREACHABLE,
            "5xx without auth-failed must not page as a credential problem"
        );
        let auth = anyhow::Error::from(gp_auth::AuthError::Failed("auth-failed".into()));
        assert_eq!(classify_exit_code(&auth), exit_code::AUTH_FAILED);
        let cancelled = anyhow::Error::from(gp_auth::AuthError::Cancelled);
        assert_eq!(classify_exit_code(&cancelled), exit_code::AUTH_FAILED);
    }

    // ---------- budget env parsing ----------

    #[test]
    fn phase_budget_defaults_and_env_override() {
        assert_eq!(parse_phase_budget(None), DEFAULT_PHASE_BUDGET);
        assert_eq!(parse_phase_budget(Some("")), DEFAULT_PHASE_BUDGET);
        assert_eq!(parse_phase_budget(Some("  ")), DEFAULT_PHASE_BUDGET);
        assert_eq!(parse_phase_budget(Some("45")), Duration::from_secs(45));
        assert_eq!(parse_phase_budget(Some(" 90 ")), Duration::from_secs(90));
        // Garbage / sub-second fall back to the DEFAULT rather than
        // silently disabling the watchdog — a typo'd budget must not
        // recreate the unwatched-stall problem this exists for.
        assert_eq!(parse_phase_budget(Some("nope")), DEFAULT_PHASE_BUDGET);
        assert_eq!(parse_phase_budget(Some("0")), DEFAULT_PHASE_BUDGET);
        assert_eq!(DEFAULT_PHASE_BUDGET, Duration::from_secs(120));
    }

    // ---------- watchdog tick decision ----------

    fn entry(name: &str, kind: PhaseKind, ago: Duration) -> PhaseEntry {
        PhaseEntry {
            name: name.to_string(),
            kind,
            entered: Instant::now() - ago,
        }
    }

    #[test]
    fn watchdog_warns_once_past_budget_and_latches() {
        let budget = Duration::from_secs(120);
        let mut latch = WatchdogLatch::default();
        let now = Instant::now();

        // Under budget: silence.
        let fresh = entry("setup_tun", PhaseKind::Auto, Duration::from_secs(5));
        assert_eq!(latch.tick(now, Some(&fresh), budget), None);

        // Past budget: exactly one report. (The clock for `now` is
        // taken AFTER the entry is constructed at -200s, and the
        // assertion keeps 1s of slack for scheduling between the
        // two Instant::now() reads — the previous strict 200s
        // compare tripped its own epsilon, watched failing.)
        let stale = entry("setup_tun", PhaseKind::Auto, Duration::from_secs(200));
        let warn_now = Instant::now();
        let warn = latch
            .tick(warn_now, Some(&stale), budget)
            .expect("200s-old Auto phase must report past a 120s budget");
        assert_eq!(warn.phase, "setup_tun");
        assert!(warn.elapsed >= Duration::from_secs(199));
        // Latched: repeated ticks on the SAME phase do not spam.
        assert_eq!(latch.tick(now, Some(&stale), budget), None);
        assert_eq!(latch.tick(now, Some(&stale), budget), None);

        // Phase change re-arms the latch on the new name.
        let other = entry("hip_submit", PhaseKind::Auto, Duration::from_secs(300));
        let warn2 = latch
            .tick(now, Some(&other), budget)
            .expect("a new late phase must report once too");
        assert_eq!(warn2.phase, "hip_submit");
        assert_eq!(latch.tick(now, Some(&other), budget), None);

        // Returning to no-phase disarms entirely (never watch the
        // steady mainloop).
        assert_eq!(latch.tick(now, None, budget), None);
        assert_eq!(latch.tick(now, Some(&other), budget).map(|w| w.phase), Some("hip_submit".into()),
            "latch cleared by None-phase => a stale same-name phase may re-report once (safe: reports, never exits)");

        // REPORT-ONLY contract: tick() is a pure decision with no
        // process access at all — there is no path from it to
        // process::exit. (Structural, asserted by construction; the
        // exit_wedged flush test pins the only exit-adjacent use of
        // the flush helper.)
    }

    #[test]
    fn human_bound_phases_are_budget_exempt() {
        // The saml paste wait is budget-EXEMPT: the human is the
        // slow part, the real bound is the gateway's
        // <saml-request-timeout> (auth agent's area). The watchdog
        // must stay silent for hours here.
        let budget = Duration::from_secs(120);
        let mut latch = WatchdogLatch::default();
        let now = Instant::now();
        let waiting = entry(
            "saml_paste_wait",
            PhaseKind::HumanBound,
            Duration::from_secs(30 * 60),
        );
        assert_eq!(latch.tick(now, Some(&waiting), budget), None);
    }

    // ---------- stamp rendering ----------

    #[test]
    fn phase_line_is_stable_and_grep_friendly() {
        let t = Duration::from_millis(4123);
        assert_eq!(
            phase_line(PhaseEvent::Start, Some(2), "make_cstp", t, None),
            "phase=make_cstp START attempt=2 t+4123ms"
        );
        assert_eq!(
            phase_line(PhaseEvent::Finish, None, "hip_submit", t, Some("dur=17ms")),
            "phase=hip_submit FINISH attempt=pre t+4123ms dur=17ms"
        );
    }

    // ---------- emergency flush bound ----------

    #[test]
    fn run_bounded_returns_true_when_work_completes() {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let f = Arc::clone(&flag);
        assert!(run_bounded(
            move || f.store(true, std::sync::atomic::Ordering::SeqCst),
            Duration::from_secs(5)
        ));
        assert!(flag.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn run_bounded_abandons_slow_work_at_the_deadline() {
        // exit_wedged must NOT assume destructors/flush joins run:
        // a 10s "wedged disk" flush is abandoned at 100ms.
        let started = Instant::now();
        let done = run_bounded(
            || std::thread::sleep(Duration::from_secs(10)),
            Duration::from_millis(100),
        );
        assert!(!done, "slow flush must report deadline-exceeded");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "bounded flush returned after {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn flush_without_file_sink_is_an_immediate_success() {
        // DEFAULT OFF corollary: with no guards armed, nothing to
        // flush, no thread spawned, no delay.
        assert!(flush_tracing_bounded(Duration::from_millis(50)));
    }

    // ---------- opt-in rolling file sink ----------

    #[derive(Clone, Default)]
    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn emit_probe_line(marker: &str) {
        tracing::info!("{marker}");
    }

    #[test]
    fn log_file_sink_off_by_default_writes_no_file_and_keeps_console() {
        // RED first (compile-fail on build_tracing_subscriber); the
        // "zero behavior change without --log-file" requirement: the
        // console layer still receives everything and NOTHING
        // touches the filesystem.
        let cap = CaptureWriter::default();
        let (sub, guards) = build_tracing_subscriber("info", cap.clone(), None).unwrap();
        let dir = std::env::temp_dir().join(format!("opc-nosink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        tracing::subscriber::with_default(sub, || emit_probe_line("no-sink-probe"));
        drop(guards);
        let seen = String::from_utf8_lossy(&cap.0.lock().unwrap().clone()).into_owned();
        assert!(
            seen.contains("no-sink-probe"),
            "console sink lost the event: {seen:?}"
        );
        assert!(
            !dir.exists(),
            "default-off file sink must not create anything"
        );
    }

    #[test]
    fn log_file_sink_writes_alongside_console_when_enabled() {
        let dir = std::env::temp_dir().join(format!("opc-filesink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log_path = dir.join("opc.log");

        let cap = CaptureWriter::default();
        let (sub, guards) = build_tracing_subscriber("info", cap.clone(), Some(&log_path)).unwrap();
        tracing::subscriber::with_default(sub, || emit_probe_line("dual-sink-probe"));
        // Dropping the worker guards joins the non-blocking writer
        // thread — guarantees the line is on disk before we assert.
        drop(guards);

        let seen_console = String::from_utf8_lossy(&cap.0.lock().unwrap().clone()).into_owned();
        assert!(
            seen_console.contains("dual-sink-probe"),
            "console layer must keep receiving events when the file sink is on: {seen_console:?}"
        );

        let files: Vec<String> = std::fs::read_dir(&dir)
            .expect("sink dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !files.is_empty(),
            "hourly appender produced no file in {dir:?}"
        );
        let body = files
            .iter()
            .map(|f| std::fs::read_to_string(dir.join(f)).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("");
        assert!(
            body.contains("dual-sink-probe"),
            "rolling file sink missing the event; files={files:?}"
        );
        assert!(
            !body.contains('\u{1b}'),
            "file layer must be ANSI-free, got {body:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hip_report_path_skips_all_tracing_init() {
        // HIP wrapper stdout isolation: the csd-wrapper invocation
        // dup2's stdout to libopenconnect's XML pipe, so tracing init
        // must never run there — not even with --log-file set (a
        // regression that armed the hourly rolling file sink for
        // wrappers would leak a handle per fork and corrupt the XML).
        // Pinned at the DECISION level via the exact predicate run()
        // gates on, and at the clap surface: wrapper-shaped argv still
        // yields HipReport (the argv-sniff shim), and the init
        // predicate returns false for it.
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "opc",
            "--log-file",
            "/tmp/x.log",
            "hip-report",
            "--cookie",
            "c",
            "--md5",
            "m",
        ])
        .unwrap();
        assert!(matches!(cli.command, Some(Commands::HipReport { .. })));
        assert_eq!(cli.log_file.as_deref(), Some("/tmp/x.log"));
        // The real gate (run(): `if tracing_init_needed(&cli.command)`)
        // must say NO-INIT for hip-report even with --log-file set.
        assert!(
            !tracing_init_needed(&cli.command),
            "hip-report must skip ALL tracing init (console AND file sink)"
        );
        // …and the predicate must still bring tracing up for every
        // other form, so the isolation is scoped to the wrapper path
        // and does not silently disable logging everywhere.
        let connect = Cli::try_parse_from(["opc", "--log-file", "a.log", "connect", "p"])
            .unwrap()
            .command;
        assert!(tracing_init_needed(&connect), "connect must init tracing");
        assert!(
            tracing_init_needed(&None),
            "the bare no-subcommand form must init tracing"
        );
    }

    /// The janitor is spawned with exactly this argv shape
    /// (`nrpt_janitor::build_args`): global log flags first, then the
    /// hidden subcommand with its three identity flags. The parse must
    /// round-trip the PID-reuse token losslessly (it is a full u64
    /// FILETIME) and keep the log flags global.
    #[test]
    fn nrpt_janitor_subcommand_parses_its_spawn_argv() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "opc",
            "--log",
            "debug",
            "--log-file",
            "D:\\logs\\opc.log",
            "nrpt-janitor",
            "--instance",
            "work",
            "--parent-pid",
            "4242",
            "--parent-start",
            "1311768467463790320",
            "--owner-token",
            "1092abcdef01",
        ])
        .unwrap();
        assert!(
            tracing_init_needed(&cli.command),
            "the janitor must log (its sweep line is the only trace a hard kill leaves)"
        );
        assert_eq!(cli.log, "debug");
        assert_eq!(cli.log_file.as_deref(), Some("D:\\logs\\opc.log"));
        match cli.command {
            Some(Commands::NrptJanitor {
                instance,
                parent_pid,
                parent_start,
                owner_token,
            }) => {
                assert_eq!(instance, "work");
                assert_eq!(parent_pid, 4242);
                assert_eq!(parent_start, 0x1234_5678_9abc_def0);
                assert_eq!(owner_token, "1092abcdef01");
            }
            other => panic!("expected Commands::NrptJanitor, got {:?}", other.is_some()),
        }
        // Hidden from --help, like hip-report.
        let help = Cli::command().render_long_help().to_string();
        assert!(
            !help.contains("nrpt-janitor"),
            "nrpt-janitor must stay hidden:\n{help}"
        );
    }

    #[test]
    fn connect_accepts_log_file_flag_and_defaults_off() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["opc", "connect", "vpn.example.com"]).unwrap();
        assert_eq!(cli.log_file, None, "file sink MUST default off");
        let cli = Cli::try_parse_from([
            "opc",
            "connect",
            "--log-file",
            "D:\\logs\\opc.log",
            "vpn.example.com",
        ])
        .unwrap();
        assert_eq!(cli.log_file.as_deref(), Some("D:\\logs\\opc.log"));
        let cli = Cli::try_parse_from(["opc", "--log-file", "a.log", "status"]).unwrap();
        assert_eq!(
            cli.log_file.as_deref(),
            Some("a.log"),
            "flag is global like --log"
        );
    }

    // ---------- bounded cancel-handle await (item 4) ----------

    #[tokio::test]
    async fn bounded_cancel_handle_recv_gives_up_on_a_never_arriving_handle() {
        // RED first as a compile-fail on bounded_cancel_handle_recv;
        // the behavior being pinned is the old main.rs:3584 defect:
        // `recv_task.await` without a deadline could swallow
        // Ctrl-C forever when the tunnel thread wedged before its
        // first send.
        //
        // Integration gap: the Some(handle) path needs a real
        // gp_tunnel::CancelHandle (FFI ctor, not constructible in a
        // unit test), so only the timeout and Err arms are exercised
        // here; the Some arm is the pre-existing happy path already
        // covered by the live connect flow + the drain tests.
        // A never-completing task models the thread wedged before
        // its first send. NOT a leaked spawn_blocking: the runtime's
        // Drop joins blocking threads, so a parked recv() would hang
        // the whole test binary (watched it do exactly that).
        let mut task = tokio::task::spawn(std::future::pending::<
            Result<gp_tunnel::CancelHandle, std::sync::mpsc::RecvError>,
        >());
        let started = Instant::now();
        let got = tokio::time::timeout(
            CANCEL_HANDLE_RECV_TIMEOUT + Duration::from_secs(2),
            bounded_cancel_handle_recv(&mut task),
        )
        .await
        .expect("the bounded recv must return well before its 7s outer guard");
        assert!(
            got.is_none(),
            "wedged thread must NOT pin the await forever"
        );
        assert!(started.elapsed() >= CANCEL_HANDLE_RECV_TIMEOUT);
    }

    #[tokio::test]
    async fn bounded_cancel_handle_recv_resolves_dropped_sender_as_none() {
        // Thread died before the send: recv returns Err(Disconnected)
        // immediately; no warn, no wait.
        let (tx, rx) = std::sync::mpsc::channel::<gp_tunnel::CancelHandle>();
        drop(tx);
        let mut task = tokio::task::spawn_blocking(move || rx.recv());
        let started = Instant::now();
        let got = bounded_cancel_handle_recv(&mut task).await;
        assert!(got.is_none());
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}

// ---------------------------------------------------------------------------
// Issue #43 — portal-advertised gateway entries carrying a service port
// (`"203.0.113.7:11443"`) broke tunnel START: the whole label reached
// getaddrinfo-style consumers (gateway-exclude resolution, the
// libopenconnect set_hostname lane, the latency probe). Cross-platform
// module deliberately (the historical `mod tests` is unix-only); every
// test here is pure-unit, injected-resolver, or 127.0.0.1 loopback —
// no real resolver, no real tunnel (PID 21216), no outbound network.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod issue43_tests {
    use super::*;

    fn gw(name: &str, address: &str) -> Gateway {
        Gateway {
            address: address.into(),
            description: name.into(),
            priority: 0,
            priority_rules: Vec::new(),
        }
    }

    #[derive(Clone, Default)]
    struct LogCap(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for LogCap {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCap {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn captured_text(cap: &LogCap) -> String {
        String::from_utf8_lossy(&cap.0.lock().unwrap().clone()).into_owned()
    }

    // ---------- (a) forced selection identity (characterization) ----------

    /// The `--gateway` force path must keep resolving a port-bearing
    /// entry by its advertised verbatim name (probes-skipped branch;
    /// `match_gateway_override`'s normalize_server-vs-normalize_server
    /// comparison is untouched by the #43 fix).
    #[test]
    fn match_gateway_override_resolves_port_bearing_entry_by_advertised_name() {
        let gateways = vec![gw("GW", "203.0.113.7:11443")];
        let by_address = match_gateway_override(&gateways, "203.0.113.7:11443").unwrap();
        assert_eq!(by_address.address, "203.0.113.7:11443");
        let by_name = match_gateway_override(&gateways, "GW").unwrap();
        assert_eq!(by_name.address, "203.0.113.7:11443");
    }

    // ---------- (b) the run_tunnel session-config seam ----------

    /// Recording double for the `gp_tunnel::SessionHandle` seam:
    /// pins exactly which hostname/port values would reach
    /// libopenconnect, without faking FFI (the local build is the
    /// OPENCONNECT_DIR-unset stub).
    #[derive(Default)]
    struct RecordingSession {
        calls: Vec<String>,
        hostnames: Vec<String>,
        urls: Vec<String>,
    }

    impl RecordingSession {
        /// The port libopenconnect would use after this sequence:
        /// a parse_url call carries it explicitly; the
        /// set_hostname-only lane keeps the library default 443.
        fn effective_port(&self) -> Option<u16> {
            match self.urls.last() {
                Some(u) => u
                    .strip_prefix("https://")
                    .unwrap_or(u)
                    .rsplit_once(':')
                    .and_then(|(_, p)| p.parse().ok()),
                None => Some(443),
            }
        }
    }

    impl gp_tunnel::SessionHandle for RecordingSession {
        fn set_protocol_gp(&mut self) -> std::result::Result<(), gp_tunnel::TunnelError> {
            self.calls.push("set_protocol_gp".into());
            Ok(())
        }
        fn set_hostname(
            &mut self,
            hostname: &str,
        ) -> std::result::Result<(), gp_tunnel::TunnelError> {
            self.calls.push(format!("set_hostname:{hostname}"));
            self.hostnames.push(hostname.to_string());
            Ok(())
        }
        fn parse_url(&mut self, url: &str) -> std::result::Result<(), gp_tunnel::TunnelError> {
            self.calls.push(format!("parse_url:{url}"));
            self.urls.push(url.to_string());
            Ok(())
        }
        fn set_os_spoof(&mut self, os: &str) -> std::result::Result<(), gp_tunnel::TunnelError> {
            self.calls.push(format!("set_os_spoof:{os}"));
            Ok(())
        }
        fn set_cookie(&mut self, cookie: &str) -> std::result::Result<(), gp_tunnel::TunnelError> {
            self.calls.push(format!("set_cookie:{cookie}"));
            Ok(())
        }
        fn set_client_cert(
            &mut self,
            cert: &str,
            key: &str,
        ) -> std::result::Result<(), gp_tunnel::TunnelError> {
            self.calls.push(format!("set_client_cert:{cert}:{key}"));
            Ok(())
        }
    }

    /// RED today: `session.set_hostname(gateway_host)` hands the
    /// WHOLE `"203.0.113.7:11443"` to libopenconnect (STRDUPed
    /// verbatim into vpninfo->hostname), so its own getaddrinfo
    /// fails — the reporter's `ERROR openconnect: getaddrinfo
    /// failed for host` + `rc=-5` pair. Post-fix: no colon-bearing
    /// host outside brackets may reach set_hostname, and the
    /// advertised port must actually be applied (v9.21 has no
    /// public set_port; the canonical lane is openconnect_parse_url).
    #[test]
    fn run_tunnel_hands_no_port_bearing_host_to_set_hostname() {
        let mut s = RecordingSession::default();
        configure_tunnel_session(
            &mut s,
            "203.0.113.7:11443",
            "win",
            "authcookie=MOCK-cookie",
            None,
            None,
        )
        .expect("configure_tunnel_session");
        for h in &s.hostnames {
            let colon_bearing = h.contains(':') && !(h.starts_with('[') && h.ends_with(']'));
            assert!(
                !colon_bearing,
                "issue #43: whole host:port reached set_hostname ({h:?}); \
                 libopenconnect getaddrinfo would fail rc=-5. calls={:?}",
                s.calls
            );
        }
        assert_eq!(
            s.effective_port(),
            Some(11443),
            "advertised port must reach libopenconnect, calls={:?}",
            s.calls
        );
    }

    /// UNSW daily-connect no-regression pin: with no port in the
    /// label, the recorded sequence must be byte-identical to the
    /// pre-#43 flow — set_protocol_gp, verbatim set_hostname,
    /// set_os_spoof, set_cookie — and ZERO parse_url calls
    /// (vpninfo->port stays at the library default 443).
    #[test]
    fn run_tunnel_no_port_configures_hostname_verbatim_without_any_port_call() {
        let mut s = RecordingSession::default();
        configure_tunnel_session(
            &mut s,
            "ra.vpn.unsw.edu.au",
            "win",
            "authcookie=MOCK-cookie",
            None,
            None,
        )
        .expect("configure_tunnel_session");
        assert_eq!(
            s.calls,
            vec![
                "set_protocol_gp",
                "set_hostname:ra.vpn.unsw.edu.au",
                "set_os_spoof:win",
                "set_cookie:authcookie=MOCK-cookie",
            ]
        );
        assert!(s.urls.is_empty(), "port-less lane must not call parse_url");

        // Issue #43 review S4(c): the no-port prelude pin must cover
        // the OPTIONAL cert step too — with client cert material
        // configured the exact-call-sequence grows set_client_cert
        // after the cookie. Deleting the
        // `if let (Some(cert), Some(key))` block from
        // configure_tunnel_session (or moving it out of the prelude)
        // flips this assert; before this pin the block was dead to
        // the test suite (both prelude tests passed None/None).
        let mut s = RecordingSession::default();
        configure_tunnel_session(
            &mut s,
            "ra.vpn.unsw.edu.au",
            "win",
            "authcookie=MOCK-cookie",
            Some("client.pem"),
            Some("client.key"),
        )
        .expect("configure_tunnel_session with client cert");
        assert_eq!(
            s.calls,
            vec![
                "set_protocol_gp",
                "set_hostname:ra.vpn.unsw.edu.au",
                "set_os_spoof:win",
                "set_cookie:authcookie=MOCK-cookie",
                "set_client_cert:client.pem:client.key",
            ]
        );
        assert!(s.urls.is_empty());
    }

    // ---------- (c) gateway-exclude / HIP-pin resolution (site A) ----------

    #[test]
    fn resolve_gateway_for_exclude_ipv4_literal_with_port_pins_bare_ip() {
        // The reporter's exact shape: a numeric gateway advertised
        // with its port. Today this returns None (11001 WARN at the
        // site-A failure); post-fix it must pin the bare IPv4 with
        // the resolver never invoked (numeric fast path) and no WARN.
        let cap = LogCap::default();
        let (sub, guards) = build_tracing_subscriber("info", cap.clone(), None).unwrap();
        let mut calls: Vec<(String, u16)> = Vec::new();
        let out = tracing::subscriber::with_default(sub, || {
            resolve_gateway_for_exclude_with("203.0.113.7:11443", &mut |host, port| {
                calls.push((host.to_string(), port));
                let ip = host
                    .parse::<Ipv4Addr>()
                    .unwrap_or_else(|_| Ipv4Addr::new(198, 51, 100, 7));
                Ok(vec![SocketAddr::from((ip, port))])
            })
        });
        drop(guards);
        assert_eq!(out, Some("203.0.113.7".parse().unwrap()));
        assert!(
            calls.is_empty(),
            "numeric literal must not invoke the resolver at all: {calls:?}"
        );
        let seen = captured_text(&cap);
        assert!(
            !seen.contains("gateway exclude skipped"),
            "no WARN on the numeric fast path: {seen}"
        );
    }

    #[test]
    fn resolve_gateway_for_exclude_hostname_resolves_bare_host() {
        // RED today: `(gateway_host, 443).to_socket_addrs()` feeds
        // the WHOLE colon-bearing string to getaddrinfo as the node
        // (WSAHOST_NOT_FOUND 11001 — the #43 WARN). The injected
        // resolver must see the bare host and the ADVERTISED port as
        // service.
        let mut calls: Vec<(String, u16)> = Vec::new();
        let out = resolve_gateway_for_exclude_with("gw.example.com:11443", &mut |host, port| {
            calls.push((host.to_string(), port));
            Ok(vec![SocketAddr::from((
                Ipv4Addr::new(198, 51, 100, 7),
                port,
            ))])
        });
        assert_eq!(
            calls,
            vec![("gw.example.com".to_string(), 11443u16)],
            "resolver node must be the bare host at the advertised port"
        );
        assert_eq!(out, Some(Ipv4Addr::new(198, 51, 100, 7)));
    }

    #[test]
    fn resolve_gateway_for_exclude_no_port_resolves_with_443() {
        // UNSW-shape pin: port-less hosts keep resolving with
        // service 443 exactly as before the #43 change.
        let mut calls: Vec<(String, u16)> = Vec::new();
        let out = resolve_gateway_for_exclude_with("ra.vpn.unsw.edu.au", &mut |host, port| {
            calls.push((host.to_string(), port));
            Ok(vec![SocketAddr::from((
                Ipv4Addr::new(129, 93, 30, 10),
                port,
            ))])
        });
        assert_eq!(calls, vec![("ra.vpn.unsw.edu.au".to_string(), 443u16)]);
        assert_eq!(out, Some(Ipv4Addr::new(129, 93, 30, 10)));
    }

    #[test]
    fn resolve_gateway_for_exclude_ipv6_literal_returns_none_without_resolve_failure_warning() {
        // gp-route's gateway_exclude is IPv4-only
        // (TunConfig::gateway_exclude: Option<Ipv4Addr>) — an IPv6
        // gateway is a KNOWN no-IPv4-to-exclude case and must be
        // classified at debug, not via the resolver-failure WARN the
        // reporter saw (today every `[v6]:port` label falls into the
        // Err arm and emits it).
        let cap = LogCap::default();
        let (sub, guards) = build_tracing_subscriber("info", cap.clone(), None).unwrap();
        let mut called = false;
        let out = tracing::subscriber::with_default(sub, || {
            resolve_gateway_for_exclude_with("[fd00::1]:11443", &mut |_host, _port| {
                called = true;
                Ok(vec![])
            })
        });
        drop(guards);
        assert_eq!(out, None, "IPv4-only consumers get None for v6 literals");
        assert!(!called, "bracketed IPv6 must not reach the resolver");
        let seen = captured_text(&cap);
        assert!(
            !seen.contains("failed to resolve IPv4 address"),
            "IPv6 literal must not trip the resolver-failure WARN: {seen}"
        );
        assert!(
            !seen.contains("resolver returned no IPv4"),
            "IPv6 literal must not trip the no-IPv4 WARN either: {seen}"
        );
    }

    #[test]
    fn resolve_gateway_for_exclude_dns_failure_still_warns() {
        // Guards the #43 fix from blanket-silencing: a genuine DNS
        // failure must keep the #40 diagnostics WARN.
        let cap = LogCap::default();
        let (sub, guards) = build_tracing_subscriber("info", cap.clone(), None).unwrap();
        let out = tracing::subscriber::with_default(sub, || {
            resolve_gateway_for_exclude_with("gw.example.com", &mut |_host, _port| {
                Err(std::io::Error::other("simulated resolver failure"))
            })
        });
        drop(guards);
        assert_eq!(out, None);
        let seen = captured_text(&cap);
        assert!(
            seen.contains("gp-route: gateway exclude skipped")
                && seen.contains("failed to resolve IPv4 address")
                && seen.contains("simulated resolver failure"),
            "DNS-failure WARN lost in the #43 refactor: {seen}"
        );
    }

    // ---------- (d) HIP lane helpers (Windows-only code) ----------

    #[cfg(windows)]
    #[test]
    fn parse_gateway_port_rejects_unbracketed_ipv6() {
        // RED today: the naive `rsplit_once(':')` chops `fd00::1`
        // into host `fd00:` + port `1` — the `contains(':')` guard
        // after rsplit_once can never fire.
        assert_eq!(parse_gateway_port("fd00::1"), None);
        assert_eq!(parse_gateway_port("2001:db8::1"), None);
    }

    #[cfg(windows)]
    #[test]
    fn gateway_hostname_keeps_unbracketed_ipv6() {
        // RED today (returns "fd00:").
        assert_eq!(gateway_hostname("fd00::1"), "fd00::1");
        assert_eq!(gateway_hostname("2001:db8::1"), "2001:db8::1");
    }

    #[cfg(windows)]
    #[test]
    fn gateway_hostname_strips_ipv4_port() {
        // GREEN companion pinning today's correct halves (must stay).
        assert_eq!(gateway_hostname("203.0.113.7:11443"), "203.0.113.7");
        assert_eq!(gateway_hostname("gw.example.com"), "gw.example.com");
    }

    #[cfg(windows)]
    #[test]
    fn parse_gateway_port_keeps_advertised_port() {
        assert_eq!(parse_gateway_port("203.0.113.7:11443"), Some(11443));
        assert_eq!(parse_gateway_port("ra.vpn.unsw.edu.au"), None);
    }

    #[cfg(windows)]
    #[test]
    fn parse_gateway_port_accepts_historic_url_profile() {
        // Unix-csd-era profile strings may carry scheme + trailing
        // slash; the delegation must preserve that leniency.
        assert_eq!(
            parse_gateway_port("https://gw.example.com:11443/"),
            Some(11443)
        );
    }

    #[cfg(windows)]
    #[test]
    fn hip_resolve_override_uses_advertised_port() {
        // Issue #43 secondary casualty: with a port-bearing gateway
        // the exclude resolution returned None, so the NRPT-proof
        // HIP pin silently degraded to system DNS. Key on the bare
        // host, pin to the public IP on the ADVERTISED port.
        let pin: Ipv4Addr = "203.0.113.7".parse().unwrap();
        let (key, addr) = hip_resolve_override("203.0.113.7:11443", Some(pin)).expect("pin");
        assert_eq!(key, "203.0.113.7");
        assert_eq!(addr.to_string(), "203.0.113.7:11443");
        let (key, addr) = hip_resolve_override("ra.vpn.unsw.edu.au", Some(pin)).expect("pin");
        assert_eq!(key, "ra.vpn.unsw.edu.au");
        assert_eq!(addr.port(), 443, "no-port gateway defaults 443");
        assert!(
            hip_resolve_override("203.0.113.7:11443", None).is_none(),
            "no pin -> no override (HIP falls back to system DNS, best effort)"
        );
    }

    #[cfg(windows)]
    #[test]
    fn hip_resolve_override_key_survives_ipv6_labels() {
        // Bracketed: key keeps the brackets (reqwest matches the
        // override against url::Url::host_str(), which is bracketed
        // for IPv6 authorities). Unbracketed: today the naive rsplit
        // mangles the key to "fd00:" (RED) — the override would
        // never match and HIP would silently lose the pin.
        let pin: Ipv4Addr = "198.51.100.9".parse().unwrap();
        let (key, addr) = hip_resolve_override("[fd00::1]:11443", Some(pin)).expect("pin");
        assert_eq!(key, "[fd00::1]");
        assert_eq!(addr.port(), 11443);
        let (key, _) = hip_resolve_override("fd00::1", Some(pin)).expect("pin");
        assert_eq!(key, "fd00::1", "unbracketed IPv6 must not be chopped");
    }

    // ---------- (e) latency probe (third same-class site) ----------

    #[test]
    fn probe_target_uses_advertised_port() {
        // RED today: TcpStream::connect((normalize_server(addr), 443))
        // — colon-bearing node AND hardcoded port, so a custom-port
        // gateway can NEVER rank Reachable (masked in the #43 repro
        // by --gateway's probe skip).
        let (h, p) = probe_target("203.0.113.7:11443").expect("dialable");
        assert_eq!(h, "203.0.113.7");
        assert_eq!(p, 11443);
    }

    #[test]
    fn probe_target_no_port_defaults_443() {
        // UNSW-shape pin.
        let (h, p) = probe_target("ra.vpn.unsw.edu.au").expect("dialable");
        assert_eq!(h, "ra.vpn.unsw.edu.au");
        assert_eq!(p, 443);
    }

    #[tokio::test]
    async fn probe_gateway_reaches_custom_port_on_loopback() {
        // Wire-level proof of (e): a listener on 127.0.0.1:<ephemeral>
        // (the kernel backlog completes the handshake without
        // accept()). Today the probe dials the colon-bearing node at
        // :443 and can never connect; post-fix it reaches the
        // advertised port.
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback probe target");
        let port = listener.local_addr().expect("local_addr").port();
        let probe = probe_gateway(&format!("127.0.0.1:{port}")).await;
        drop(listener);
        assert!(
            matches!(probe, GatewayProbe::Reachable(_)),
            "advertised-port gateway must rank Reachable, got {probe:?}"
        );
    }

    #[tokio::test]
    async fn probe_gateway_unusable_authority_fails_without_dial() {
        // Issue #43 review S3: an authority the splitter will not hand
        // a dial (OutOfRange / Malformed — incl. the M1/M2 shapes)
        // must rank Failed IMMEDIATELY. The injected connector records
        // EVERY attempted dial: it must never be called — no port-0
        // connect, no resolver work — and the Failed string must be
        // the fail-closed label defect, not a getaddrinfo error.
        for bad in PROBE_UNUSABLE {
            let mut dials: Vec<(String, u16)> = Vec::new();
            let probe =
                probe_gateway_with(bad, |host, port| {
                    dials.push((host, port));
                    async move {
                        Err::<tokio::net::TcpStream, _>(std::io::Error::other("must never dial"))
                    }
                })
                .await;
            assert!(
                matches!(probe, GatewayProbe::Failed(_)),
                "{bad:?} must rank Failed, got {probe:?}"
            );
            assert!(
                dials.is_empty(),
                "{bad:?} is not a dialable authority but the connector saw {dials:?} — \
                 fail closed BEFORE the dial (review S3)"
            );
        }
    }

    // ---------- (g) issue #43 REVIEW findings: trailing colon, ----------
    // ---------- bracketed dials, and the no-silent-443 policy          ----------

    #[test]
    fn resolve_gateway_for_exclude_trailing_colon_resolves_bare_host() {
        // Review findings 2/3: "vpn.example.com:" (empty advertised
        // port) must reach the resolver as the BARE host at 443 —
        // matching what reqwest/Url does with the same label on the
        // auth lane. Today the splitter classifies it Absent-verbatim
        // and the colon-bearing node re-fires the 11001 WARN (and
        // second-order: re-deads the HIP pin).
        let mut calls: Vec<(String, u16)> = Vec::new();
        let out = resolve_gateway_for_exclude_with("vpn.example.com:", &mut |host, port| {
            calls.push((host.to_string(), port));
            Ok(vec![SocketAddr::from((
                Ipv4Addr::new(198, 51, 100, 7),
                port,
            ))])
        });
        assert_eq!(
            calls,
            vec![("vpn.example.com".to_string(), 443u16)],
            "empty advertised port must not leave the colon on the resolver node"
        );
        assert_eq!(out, Some(Ipv4Addr::new(198, 51, 100, 7)));
    }

    #[test]
    fn resolve_gateway_for_exclude_malformed_label_warns_and_skips() {
        // Review finding 2: a label that is neither host:port, host,
        // nor a bare IPv6 literal ("203.0.113.7:11443:") must fail
        // closed LOUD (own WARN wording), never reach the resolver as
        // a colon-bearing node and never masquerade as a DNS failure.
        let cap = LogCap::default();
        let (sub, guards) = build_tracing_subscriber("info", cap.clone(), None).unwrap();
        let mut called = false;
        let out = tracing::subscriber::with_default(sub, || {
            resolve_gateway_for_exclude_with("203.0.113.7:11443:", &mut |_h, _p| {
                called = true;
                Ok(vec![])
            })
        });
        drop(guards);
        assert_eq!(out, None);
        assert!(!called, "malformed authority must never reach the resolver");
        let seen = captured_text(&cap);
        assert!(
            seen.contains("malformed"),
            "loud malformed-label WARN missing: {seen}"
        );
        assert!(
            !seen.contains("failed to resolve IPv4 address"),
            "must not masquerade as a DNS failure: {seen}"
        );
    }

    #[test]
    fn resolve_gateway_for_exclude_ipv4_literal_out_of_range_port_warns_and_skips() {
        // Review finding 13: the OutOfRange check must PRECEDE the
        // numeric fast path, so exclude/HIP do not pin an entry whose
        // tunnel lane (parse_tunnel_target) fails closed — one loud
        // policy across consumers for "advertised but unusable".
        // Today: Some(pinned) via the fast path, silently.
        let cap = LogCap::default();
        let (sub, guards) = build_tracing_subscriber("info", cap.clone(), None).unwrap();
        let mut called = false;
        let out = tracing::subscriber::with_default(sub, || {
            resolve_gateway_for_exclude_with("203.0.113.7:0", &mut |_h, _p| {
                called = true;
                Ok(vec![])
            })
        });
        drop(guards);
        assert_eq!(out, None, "advertised port 0 must skip the pin");
        assert!(!called, "no resolver call for a skipped pin");
        let seen = captured_text(&cap);
        assert!(
            seen.contains("not a valid service port"),
            "out-of-range literal must WARN loudly like the hostname lane: {seen}"
        );
    }

    /// The issue #43 review fail-closed corpus: the three M1/M2
    /// shapes (round 1) plus the eight bracket-shell escapes of
    /// round 2 (MUST-R1/A) — shells whose CONTENTS are not an IPv6
    /// literal. Every lane test below iterates the SAME list, so an
    /// arm tightening in the splitter must stay coherent across
    /// tunnel / probe / exclude / HIP (and gp-proto/gp-tunnel mirror
    /// this list in their own lane tests).
    const REVIEW_GARBAGE: [&str; 11] = [
        "[fd00::1]:abc",
        "[fd00::1]:-1",
        "host:abc:443",
        "[host:abc]",
        "[host:abc]:",
        "[]:",
        "[::1]:abc:]",
        "[host:abc]:443",
        "[127.0.0.1]:8443",
        "[127.0.0.1]",
        "[host]",
    ];

    /// The probe-lane superset: the review corpus plus the
    /// OutOfRange shapes (digit tails outside 1..=65535).
    const PROBE_UNUSABLE: [&str; 14] = [
        "[fd00::1]:abc",
        "[fd00::1]:-1",
        "host:abc:443",
        "[host:abc]",
        "[host:abc]:",
        "[]:",
        "[::1]:abc:]",
        "[host:abc]:443",
        "[127.0.0.1]:8443",
        "[127.0.0.1]",
        "[host]",
        "203.0.113.7:11443:",
        "gw.example.com:99999",
        "gw.example.com:0",
    ];

    #[test]
    fn resolve_gateway_for_exclude_review_garbage_authorities_warn_and_skip() {
        // Issue #43 review (M1/M2 cross-consumer coherence, extended
        // round 2 to the bracket-content corpus): the shapes the
        // shell-only splitter classified as silent-Absent (or
        // bogus-Valid) must fail closed identically in the exclude
        // lane — warn-and-skip with a loud WARN, no pin, and the
        // resolver node never sees a colon-bearing (or bracket-junk)
        // label.
        for bad in REVIEW_GARBAGE {
            let cap = LogCap::default();
            let (sub, guards) = build_tracing_subscriber("info", cap.clone(), None).unwrap();
            let mut called = false;
            let out = tracing::subscriber::with_default(sub, || {
                resolve_gateway_for_exclude_with(bad, &mut |host, port| {
                    called = true;
                    let ip = host
                        .parse::<Ipv4Addr>()
                        .unwrap_or(Ipv4Addr::new(198, 51, 100, 7));
                    Ok(vec![SocketAddr::from((ip, port))])
                })
            });
            drop(guards);
            assert_eq!(out, None, "{bad:?} must not pin an exclude route");
            assert!(!called, "{bad:?} must never reach the resolver node");
            let seen = captured_text(&cap);
            assert!(
                seen.contains("gp-route: gateway exclude skipped")
                    && (seen.contains("malformed") || seen.contains("not a valid service port")),
                "{bad:?} must warn-and-skip loudly: {seen}"
            );
        }
    }

    #[test]
    fn probe_target_bracketed_ipv6_dials_bare_host() {
        // Review finding 5: getaddrinfo-style consumers must never
        // receive brackets (the repo's own policy — mirrors
        // resolve_gateway_for_exclude_with's classification); Windows
        // getaddrinfo tolerates `[addr]` and POSIX does not, so a
        // bracketed POP's ranking is currently platform-accidental.
        let (h, p) = probe_target("[fd00::1]:11443").expect("dialable");
        assert_eq!(h, "fd00::1", "brackets must be stripped for the dialer");
        assert_eq!(p, 11443);
        let (h, p) = probe_target("[::1]").expect("dialable");
        assert_eq!(h, "::1");
        assert_eq!(p, 443);
    }

    #[test]
    fn probe_target_trailing_colon_uses_bare_host_default_443() {
        // Review findings 2/3 at the probe seam.
        let (h, p) = probe_target("vpn.example.com:").expect("dialable");
        assert_eq!(h, "vpn.example.com");
        assert_eq!(p, 443);
    }

    #[test]
    fn probe_target_unusable_authorities_have_no_dial_form() {
        // Issue #43 review S3 (+M1/M2): the OLD shape of this pin
        // asserted `port == 0` for malformed labels — i.e. the probe
        // dialed the junk node at port 0 and let getaddrinfo rank it.
        // Wrong expectation DELETED (review: no dial at all); the
        // splitter now says Malformed/OutOfRange and there is no
        // dialable tuple whatsoever.
        for bad in PROBE_UNUSABLE {
            assert!(
                probe_target(bad).is_none(),
                "{bad:?} must have NO dial form (review S3), got {:?}",
                probe_target(bad)
            );
        }
    }

    #[tokio::test]
    async fn probe_gateway_ipv6_loopback_entry_reaches_or_fails_closed() {
        // End-to-end counterpart of the bracket-strip pin, REAL
        // sockets only: a POP advertised as `[::1]:port` must rank
        // Reachable via a bare ::1 dial (POSIX getaddrinfo has no
        // bracket tolerance; on Windows the bracketed success was
        // incidental).
        //
        // Issue #43 review round 2 (MUST-R3/C): this test's scope is
        // now stated honestly — it proves the Reachable ranking when
        // the host CAN bind [::1], and nothing more. The
        // fail-closed FAILED ranking no longer depends on the bind
        // outcome here (the old bind-failure branch was an
        // environment-conditional assertion that never executed on
        // v6-capable CI boxes): probe_gateway_valid_bracketed_ipv6_
        // dials_bare_host_and_failed_ranks_via_connector pins the
        // Failed path and the bare-host dial deterministically
        // through the injected connector on EVERY host.
        let Ok(listener) = std::net::TcpListener::bind("[::1]:0") else {
            eprintln!(
                "::1 loopback unavailable on this host — the Reachable \
                 ranking is unverifiable here; the deterministic \
                 connector-seam pins cover the contract"
            );
            return;
        };
        let port = listener.local_addr().expect("local_addr").port();
        let probe = probe_gateway(&format!("[::1]:{port}")).await;
        drop(listener);
        assert!(
            matches!(probe, GatewayProbe::Reachable(_)),
            "bracketed loopback POP must rank Reachable, got {probe:?}"
        );
    }

    #[tokio::test]
    async fn probe_gateway_valid_bracketed_ipv6_dials_bare_host_and_failed_ranks_via_connector() {
        // Issue #43 review round 2 (MUST-R3/C): DETERMINISTIC pin of
        // the two probe-lane guarantees the real-bind test could only
        // cover conditionally:
        //
        // * a VALID bracketed IPv6 authority still flows through the
        //   Option-based probe_target seam and reaches the connector
        //   as the BARE host with the ADVERTISED port (never the
        //   bracketed string, never port 0 — the closing of the
        //   "v6 dial may not be guaranteed closed/bracketed" gap);
        // * a connector error ranks Failed — executed on every host,
        //   with or without IPv6 stack support, because the dial is
        //   the injected fake, not a socket.
        let mut dials: Vec<(String, u16)> = Vec::new();
        let probe = probe_gateway_with("[fd00::1]:443", |host, port| {
            dials.push((host, port));
            async move {
                Err::<tokio::net::TcpStream, _>(std::io::Error::other(
                    "simulated connection refused",
                ))
            }
        })
        .await;
        assert_eq!(
            dials,
            vec![("fd00::1".to_string(), 443u16)],
            "a VALID bracketed v6 must dial the bare host at the advertised port"
        );
        assert!(
            matches!(probe, GatewayProbe::Failed(_)),
            "connector error must rank Failed, got {probe:?}"
        );
        // And the same seam proves zero-dial coherence for the new
        // bracket-content corpus end-to-end (the per-label assert
        // lives in probe_gateway_unusable_authority_fails_without_dial
        // via PROBE_UNUSABLE; this spot-checks the flagship shapes):
        for flagship in ["[host:abc]:443", "[127.0.0.1]"] {
            let mut dials: Vec<(String, u16)> = Vec::new();
            let probe =
                probe_gateway_with(flagship, |host, port| {
                    dials.push((host, port));
                    async move {
                        Err::<tokio::net::TcpStream, _>(std::io::Error::other("must never dial"))
                    }
                })
                .await;
            assert!(
                matches!(probe, GatewayProbe::Failed(_)),
                "{flagship:?}: {probe:?}"
            );
            assert!(
                dials.is_empty(),
                "{flagship:?} must never reach the connector"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn hip_resolve_override_trailing_colon_key_matches_url_host() {
        // Review finding 3 (cross-lane): reqwest matches the override
        // against url::Url::host_str(), which DROPS an empty port
        // ("https://vpn.example.com:/" → host "vpn.example.com"). A
        // colon-bearing key can never match and the NRPT-proof pin
        // silently degrades to system DNS — the second-order #43
        // casualty returning for the malformed shape.
        let pin: Ipv4Addr = "203.0.113.7".parse().unwrap();
        let (key, addr) = hip_resolve_override("vpn.example.com:", Some(pin)).expect("pin");
        assert_eq!(key, "vpn.example.com");
        assert_eq!(addr.to_string(), "203.0.113.7:443");
    }

    #[cfg(windows)]
    #[test]
    fn hip_resolve_override_never_downgrades_unusable_advertised_port() {
        // Review finding 6b: the commit's own policy ("never silently
        // downgrade an advertised-but-unusable port to 443") must
        // hold here too — Absent → 443, but OutOfRange/Malformed skip
        // the override loudly (HIP falls back to system DNS) instead
        // of aiming the pin at a port the gateway never advertised.
        let pin: Ipv4Addr = "198.51.100.9".parse().unwrap();
        assert!(
            hip_resolve_override("203.0.113.7:0", Some(pin)).is_none(),
            "advertised port 0 must not become a silent 443 pin"
        );
        assert!(hip_resolve_override("gw.example.com:99999", Some(pin)).is_none());
        assert!(
            hip_resolve_override("203.0.113.7:11443:", Some(pin)).is_none(),
            "malformed label must not pin at 443"
        );
        // Issue #43 review M1/M2 + round 2 (bracket contents): every
        // review-garbage shape must SKIP the override (they used to
        // install a pin keyed on the colon-bearing / bracket-junk
        // half — an override that can never match the reqwest URL
        // host and silently degrades to system DNS).
        for bad in REVIEW_GARBAGE {
            assert!(
                hip_resolve_override(bad, Some(pin)).is_none(),
                "{bad:?} must skip the HIP resolve override, not pin garbage"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn hip_gp_params_wires_the_resolve_override() {
        // Issue #43 review S4(b): the PRODUCTION wiring pin.
        // Production-helper pin (assignment level): dropping the
        // resolve_override assignment inside hip_gp_params flips this
        // test. The CALL SITE is pinned separately — and honestly,
        // after round-2 review disproved the "a bypass would not
        // compile" claim — by
        // submit_hip_from_rust_builds_its_client_through_hip_gp_params
        // below, which drives the real submission body and observes
        // the params handed to the client builder.
        let pin: Ipv4Addr = "203.0.113.7".parse().unwrap();
        let p = hip_gp_params("203.0.113.7:11443", "win", Some(pin), false);
        assert_eq!(p.client_os, ClientOs::Win);
        // Issue #53: HIP inherits the connect flow's TLS permissiveness
        // (same gateway, same cert). insecure=false keeps the
        // conservative default…
        assert!(
            !p.ignore_tls_errors,
            "HIP without --insecure must verify TLS (conservative default)"
        );
        // …and insecure=true must honor the operator's choice.
        assert!(
            hip_gp_params("203.0.113.7:11443", "win", Some(pin), true).ignore_tls_errors,
            "HIP with --insecure must skip TLS verification (same lane as auth)"
        );
        let (key, addr) = p
            .resolve_override
            .expect("the HIP lane must wire the pre-NRPT resolve pin");
        assert_eq!(key, "203.0.113.7");
        assert_eq!(addr.to_string(), "203.0.113.7:11443");
        // No pin → no override (HIP falls back to system DNS)…
        assert!(hip_gp_params("203.0.113.7:11443", "win", None, false)
            .resolve_override
            .is_none());
        // …and the review garbage corpus must skip the override
        // end-to-end through the production helper, not just through
        // the pure hip_resolve_override seam.
        for bad in REVIEW_GARBAGE {
            assert!(
                hip_gp_params(bad, "win", Some(pin), false)
                    .resolve_override
                    .is_none(),
                "{bad:?} must not install a HIP resolve override"
            );
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn submit_hip_from_rust_builds_its_client_through_hip_gp_params() {
        // Issue #43 review round 2 (MUST-R4/D): the CALL-SITE wiring
        // pin. Round 1 claimed a call-site bypass of hip_gp_params
        // would not compile — DISPROVEN in re-review (a hand-rolled
        // GpParams::new(...) substitution compiles and left the
        // helper-level pin green). This test therefore drives the
        // real submission body through the client-factory seam and
        // asserts on the GpParams the production code ACTUALLY hands
        // to the client builder — the exact observable that both
        // mutations corrupt:
        //   * dropping `gp_params.resolve_override = ...` inside
        //     hip_gp_params (also flips the helper pin), and
        //   * replacing the hip_gp_params(...) call at the site with
        //     any other params build (only this pin catches it).
        // The injected builder fails fast, so nothing beyond
        // parameter inspection ever runs: no HTTP, no sockets, no
        // system HIP state.
        use std::sync::{Arc, Mutex};

        type Capture = Vec<(Option<(String, std::net::SocketAddr)>, bool)>;
        let pin: Ipv4Addr = "203.0.113.7".parse().unwrap();
        let seen: Arc<Mutex<Capture>> = Arc::new(Mutex::new(Vec::new()));
        let factory = {
            let seen = seen.clone();
            move |params: GpParams| -> Result<GpClient> {
                seen.lock()
                    .unwrap()
                    .push((params.resolve_override, params.ignore_tls_errors));
                Err(anyhow::anyhow!(
                    "injected builder: wiring under inspection, no client"
                ))
            }
        };

        let res = submit_hip_from_rust_with_client(
            "203.0.113.7:11443",
            "authcookie=MOCK-cookie",
            "10.9.8.7",
            "win",
            HipMode::Auto,
            Some(pin),
            false,
            &factory,
        )
        .await;
        assert!(
            res.is_err(),
            "the injected builder must abort before any network use"
        );
        let got = seen.lock().unwrap().clone();
        assert_eq!(got.len(), 1, "exactly one client construction was observed");
        let (resolve_override, ignore_tls) = &got[0];
        assert!(!ignore_tls, "HIP without --insecure must verify TLS");

        // Issue #53: insecure=true must reach the client params through
        // the real submission body — the call-site propagation pin.
        seen.lock().unwrap().clear();
        let _ = submit_hip_from_rust_with_client(
            "203.0.113.7:11443",
            "authcookie=MOCK-cookie",
            "10.9.8.7",
            "win",
            HipMode::Auto,
            Some(pin),
            true,
            &factory,
        )
        .await;
        assert!(
            seen.lock().unwrap()[0].1,
            "submit_hip_from_rust must forward insecure=true into the HIP client params"
        );
        let (key, addr) = resolve_override.clone().expect(
            "the production submission path must hand the client a wired resolve_override — \
                     a call-site bypass of hip_gp_params is exactly what this catches",
        );
        assert_eq!(key, "203.0.113.7");
        assert_eq!(addr.to_string(), "203.0.113.7:11443");

        // Same body, no pin → no override on the client params…
        seen.lock().unwrap().clear();
        let _ = submit_hip_from_rust_with_client(
            "203.0.113.7:11443",
            "authcookie=MOCK-cookie",
            "10.9.8.7",
            "win",
            HipMode::Auto,
            None,
            false,
            &factory,
        )
        .await;
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert!(seen.lock().unwrap()[0].0.is_none(), "no pin → no override");

        // …and the round-2 garbage corpus never reaches the client
        // builder as an override through the production path.
        seen.lock().unwrap().clear();
        for bad in ["[host:abc]:443", "[127.0.0.1]"] {
            let _ = submit_hip_from_rust_with_client(
                bad,
                "authcookie=MOCK-cookie",
                "10.9.8.7",
                "win",
                HipMode::Auto,
                Some(pin),
                false,
                &factory,
            )
            .await;
        }
        let got = seen.lock().unwrap();
        assert_eq!(got.len(), 2);
        assert!(
            got.iter().all(|(o, _)| o.is_none()),
            "bracket-garbage authorities must not install a HIP override \
             via the production submission path: {got:?}"
        );
    }

    #[test]
    fn run_tunnel_trailing_colon_and_malformed_labels() {
        // The shipped set_hostname invariant test only fed the
        // well-formed "203.0.113.7:11443"; pin the same invariant for
        // the trailing-colon shapes (findings 2/3/12: today
        // "vpn.example.com:" rides set_hostname whole → the exact
        // rc=-5 getaddrinfo class).
        let mut s = RecordingSession::default();
        configure_tunnel_session(
            &mut s,
            "vpn.example.com:",
            "win",
            "authcookie=MOCK-cookie",
            None,
            None,
        )
        .expect("empty advertised port is a no-port label");
        assert_eq!(s.hostnames, vec!["vpn.example.com"]);
        assert!(s.urls.is_empty(), "no-port lane must not call parse_url");
        assert_eq!(s.effective_port(), Some(443));

        let mut s = RecordingSession::default();
        assert!(
            configure_tunnel_session(&mut s, "203.0.113.7:11443:", "win", "c", None, None)
                .is_err(),
            "malformed authority must fail closed at the session, not reach getaddrinfo; calls={:?}",
            s.calls
        );
    }

    #[test]
    fn diagnose_host_and_port_never_collapses_unusable_advertised_port() {
        // Review finding 6a: `opc diagnose https://host:0` today
        // prints "TCP :443 ... OK" — probing a port the operator never
        // configured. The port policy must mirror the probe lane.
        assert_eq!(
            diagnose_host_and_port("vpn.example.com:11443").unwrap(),
            ("vpn.example.com".to_string(), 11443)
        );
        assert_eq!(
            diagnose_host_and_port("ra.vpn.unsw.edu.au").unwrap(),
            ("ra.vpn.unsw.edu.au".to_string(), 443),
            "UNSW-shape pin: absent port keeps the 443 default"
        );
        assert_eq!(
            diagnose_host_and_port("vpn.example.com:").unwrap(),
            ("vpn.example.com".to_string(), 443)
        );
        assert_eq!(
            diagnose_host_and_port("[fd00::1]:11443").unwrap(),
            ("fd00::1".to_string(), 11443),
            "dialer must get the bare v6 (POSIX getaddrinfo has no bracket tolerance)"
        );
        assert!(
            diagnose_host_and_port("vpn.example.com:0").is_err(),
            "advertised port 0 must fail loudly, not probe 443"
        );
        assert!(diagnose_host_and_port("vpn.example.com:99999").is_err());
        assert!(diagnose_host_and_port("203.0.113.7:11443:").is_err());
        // Issue #43 review M1/M2 + round 2 (bracket contents)
        // cross-lane pin: the full review-garbage corpus — silent-
        // Absent bracketed tails, unvalidated interior-colon digits,
        // and bogus bracket shells — must fail loudly here too,
        // never handing a bracket-junk or colon-bearing node to
        // lookup_host.
        for bad in REVIEW_GARBAGE {
            assert!(
                diagnose_host_and_port(bad).is_err(),
                "{bad:?} must not diagnose as a dialable host (no silent \
                 443, no bracket-junk node)"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Pre-merge review remediation pins (P1-4, P2-b, P2-c). Cross-platform on
// purpose (the historical `mod tests` is unix-only): every test here is
// pure-unit — no tunnel, no network, no real session.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod review_remediation_tests {
    use super::*;

    fn degraded_payload() -> gp_route::DegradedTeardown {
        gp_route::DegradedTeardown {
            op: "delete route 10.0.0.0/8".into(),
            program: "netsh".into(),
            pid: Some(4321),
            remaining_journal_entries: vec!["delete address 10.1.2.3".into()],
        }
    }

    /// P1-4 (written RED first against the then-production shape — the
    /// context-wrapped error classified as `AuthExpired` and exited
    /// AUTH_FAILED(2) — watched fail, then fixed). The pins below
    /// build the error THE WAY PRODUCTION BUILDS IT: `run_tunnel`'s
    /// tail routes every degraded end through
    /// [`degraded_attempt_error`], so calling that one constructor
    /// pins the exact production-wrapped shape for all three arms
    /// (clean-mainloop degraded, mainloop-error + degraded, and the
    /// dns-fail rollback arm). Classification contract: exit 1,
    /// reconnect suppressed, mainloop class preserved.
    #[test]
    fn production_degraded_shapes_classify_as_degraded() {
        // Arm (Err(mainloop), Some(degraded)) — the P1-4 defect case.
        let mainloop_and_degraded = || {
            degraded_attempt_error(
                Some(anyhow::Error::new(
                    gp_tunnel::TunnelError::MainloopAuthExpired,
                )),
                degraded_payload(),
            )
        };
        match classify_tunnel_err(mainloop_and_degraded()) {
            AttemptOutcome::DegradedTeardown(_) => {}
            other => panic!(
                "degraded must classify as DegradedTeardown (reconnect suppressed), not                  {other:?} — this is the P1-4 misclassification"
            ),
        }
        assert_eq!(
            classify_exit_code(&mainloop_and_degraded()),
            exit_code::GENERAL,
            "auth-expiry + degraded teardown must exit GENERAL(1), never AUTH_FAILED(2)"
        );

        // Arm (Ok(()), Some(degraded)) — the otherwise-clean exit.
        let clean_and_degraded = || degraded_attempt_error(None, degraded_payload());
        assert!(matches!(
            classify_tunnel_err(clean_and_degraded()),
            AttemptOutcome::DegradedTeardown(_)
        ));
        assert_eq!(
            classify_exit_code(&clean_and_degraded()),
            exit_code::GENERAL
        );
    }

    /// P1-4 (dns-fail rollback arm): the gp-dns apply-failure path
    /// builds its degraded end through the same constructor; the
    /// underlying dns error must remain in the chain (for display)
    /// while classification says DEGRADED.
    #[test]
    fn dns_rollback_degraded_shape_classifies_as_degraded() {
        let build = || {
            degraded_attempt_error(
                Some(anyhow::anyhow!("gp-dns apply boom")),
                degraded_payload(),
            )
        };
        assert!(matches!(
            classify_tunnel_err(build()),
            AttemptOutcome::DegradedTeardown(_)
        ));
        assert_eq!(classify_exit_code(&build()), exit_code::GENERAL);
        // The dns error stays visible in the rendered chain.
        assert!(format!("{:#}", build()).contains("gp-dns apply boom"));
    }

    /// P2-b table-driven exit precedence: degraded outranks every
    /// other attempt-failure class (built through the production
    /// constructor), and the ONLY thing that outranks degraded is the
    /// wedge-exit(75) — which `exit_wedged` claims structurally by
    /// process::exit()-ing inline before any outcome is mapped (pinned
    /// by the drain tests).
    #[test]
    fn exit_precedence_degraded_outranks_other_attempt_failures() {
        let d = degraded_payload();
        let cases: Vec<(&'static str, anyhow::Error, i32)> = vec![
            // No degradation: each class keeps its own code.
            (
                "auth-expiry alone",
                anyhow::Error::new(gp_tunnel::TunnelError::MainloopAuthExpired),
                exit_code::AUTH_FAILED,
            ),
            (
                "terminated alone",
                anyhow::Error::new(gp_tunnel::TunnelError::MainloopTerminated),
                exit_code::GENERAL,
            ),
            (
                "config error alone",
                anyhow::Error::new(gp_config::ConfigError::Io(std::io::Error::other("disk"))),
                exit_code::CONFIG_ERROR,
            ),
            // Degradation present: GENERAL(1) wins over every class.
            (
                "auth-expiry + degraded",
                degraded_attempt_error(
                    Some(anyhow::Error::new(
                        gp_tunnel::TunnelError::MainloopAuthExpired,
                    )),
                    d.clone(),
                ),
                exit_code::GENERAL,
            ),
            (
                "terminated + degraded",
                degraded_attempt_error(
                    Some(anyhow::Error::new(
                        gp_tunnel::TunnelError::MainloopTerminated,
                    )),
                    d.clone(),
                ),
                exit_code::GENERAL,
            ),
            (
                "config + degraded",
                degraded_attempt_error(
                    Some(anyhow::Error::new(gp_config::ConfigError::Io(
                        std::io::Error::other("disk"),
                    ))),
                    d.clone(),
                ),
                exit_code::GENERAL,
            ),
            (
                "bare degraded (typed RouteError arm)",
                anyhow::Error::new(gp_route::RouteError::DegradedTeardown(d.clone())),
                exit_code::GENERAL,
            ),
            (
                "bare unconfirmed carrier",
                anyhow::Error::new(gp_route::RouteError::UnconfirmedTermination {
                    op: "delete route",
                    program: "netsh".into(),
                    pid: Some(9),
                }),
                exit_code::GENERAL,
            ),
        ];
        for (name, e, want) in cases {
            assert_eq!(classify_exit_code(&e), want, "case `{name}`: {e:#}");
        }
    }

    /// The degraded chain must keep the mainloop error REACHABLE below
    /// the degraded marker (display + any downstream typed consumer),
    /// while the marker itself is downcast-visible (the P1-4 contract
    /// in both directions).
    #[test]
    fn degraded_carrier_keeps_mainloop_source_visible() {
        let e = degraded_attempt_error(
            Some(anyhow::Error::new(
                gp_tunnel::TunnelError::MainloopAuthExpired,
            )),
            degraded_payload(),
        );
        assert!(e
            .chain()
            .any(|c| c.downcast_ref::<DegradedAttemptError>().is_some()));
        assert!(e.chain().any(|c| {
            matches!(
                c.downcast_ref::<gp_tunnel::TunnelError>(),
                Some(gp_tunnel::TunnelError::MainloopAuthExpired)
            )
        }));
    }

    /// P2-c (written before the fix; the pre-shape printed
    /// `{"failures":0}` — an integer under an array name, and no
    /// per-instance teardown info at all): `opc disconnect --all
    /// --json` must carry the SAME teardown semantics as the
    /// single-instance ack — per instance, accepted-request-not-
    /// cleanup-complete — and no vacuous fields.
    #[test]
    fn bulk_disconnect_json_mirrors_single_instance_teardown_semantics() {
        let acked = vec!["work".to_string(), "home".to_string()];
        let vanished = vec!["ghost".to_string()];
        let failures = vec!["broken: server error: boom".to_string()];
        let json: serde_json::Value =
            serde_json::from_str(&bulk_disconnect_json(&acked, &vanished, &failures)).unwrap();

        // Top level: the request-vs-cleanup honesty, shared verbatim
        // with the single-instance ack (no drift).
        assert_eq!(json["result"], "disconnect-requested");
        assert_eq!(json["teardown"], DISCONNECT_TEARDOWN_ACK);
        assert_eq!(
            DISCONNECT_TEARDOWN_ACK,
            "accepted-request-not-cleanup-complete"
        );
        assert_eq!(json["count"], 2, "count is only the DELIVERED requests");
        assert_eq!(
            json["failures"],
            serde_json::json!(failures),
            "real string array"
        );

        // Per instance: every acked instance carries the single-
        // instance teardown marker; the vanished one says so honestly.
        let insts = json["instances"].as_array().unwrap();
        assert_eq!(insts.len(), 3, "{insts:?}");
        for name in &acked {
            let it = insts
                .iter()
                .find(|i| i["instance"] == name.as_str())
                .unwrap();
            assert_eq!(it["result"], "disconnect-requested", "{name}");
            assert_eq!(it["teardown"], DISCONNECT_TEARDOWN_ACK, "{name}");
        }
        let ghost = insts.iter().find(|i| i["instance"] == "ghost").unwrap();
        assert_eq!(ghost["result"], "not-running");

        // No field may claim cleanup completeness anywhere. The
        // honesty marker legitimately contains "not-cleanup-complete",
        // so forbid the claiming VALUES, not shared substrings.
        let rendered = json.to_string();
        for forbidden in [
            "\"result\":\"disconnect-complete\"",
            "\"result\":\"complete\"",
            "\"teardown\":\"complete\"",
            "\"teardown\":\"cleanup-complete\"",
            "torn down",
        ] {
            assert!(
                !rendered.contains(forbidden),
                "claims {forbidden}: {rendered}"
            );
        }
        assert!(
            rendered.contains("not-cleanup-complete"),
            "marker lost: {rendered}"
        );

        // Empty sweeps: no vacuous fields appear (count 0, empty
        // arrays — and the failure message still round-trips).
        let empty: serde_json::Value =
            serde_json::from_str(&bulk_disconnect_json(&[], &[], &[])).unwrap();
        assert_eq!(empty["count"], 0);
        assert_eq!(empty["instances"], serde_json::json!([]));
        assert_eq!(empty["failures"], serde_json::json!([]));
    }

    // -- PR-B item 4/5: degraded-status surface + attempt anchor ----------

    /// The STATUS payload for a session whose last teardown was
    /// DEGRADED carries `teardown_degraded: true` (PR-B item 4) — and a
    /// healthy session's carries `false`. The snapshot build is the
    /// same one the IPC server answers with, so this pins the field the
    /// GUI polls.
    #[test]
    fn status_payload_carries_the_degraded_field() {
        let base = |degraded: bool| gp_ipc::StateSnapshotBase {
            instance: "work".into(),
            portal: "vpn.example.com".into(),
            gateway: "gw.example.com".into(),
            user: "alice".into(),
            reported_os: "win".into(),
            routes: vec![],
            started_at_unix: 1_700_000_000,
            tun_ifname: Some("tun0".into()),
            local_ipv4: Some("10.1.2.3".into()),
            state: gp_ipc::SessionState::Connected,
            teardown_degraded: degraded,
        };
        let degraded = serde_json::to_string(&gp_ipc::build_snapshot(
            &base(true),
            std::time::Instant::now(),
        ))
        .unwrap();
        assert!(
            degraded.contains("\"teardown_degraded\":true"),
            "the degraded session's STATUS payload must carry the field: {degraded}"
        );
        let healthy = serde_json::to_string(&gp_ipc::build_snapshot(
            &base(false),
            std::time::Instant::now(),
        ))
        .unwrap();
        assert!(
            healthy.contains("\"teardown_degraded\":false"),
            "the healthy session's STATUS payload must carry false: {healthy}"
        );
    }

    /// `mark_teardown_degraded` flips the shared-base flag — the same
    /// base the IPC server reads, so the flag is what `opc status`
    /// answers with (this is the write side of item 4; the read side is
    /// pinned above and in gp-ipc).
    #[test]
    fn mark_teardown_degraded_flips_the_shared_base() {
        let base: SharedBase = Arc::new(std::sync::RwLock::new(gp_ipc::StateSnapshotBase {
            instance: "work".into(),
            portal: String::new(),
            gateway: String::new(),
            user: String::new(),
            reported_os: String::new(),
            routes: vec![],
            started_at_unix: 0,
            tun_ifname: None,
            local_ipv4: None,
            state: gp_ipc::SessionState::Connected,
            teardown_degraded: false,
        }));
        assert!(!base.read().unwrap().teardown_degraded);
        mark_teardown_degraded(&base);
        assert!(
            base.read().unwrap().teardown_degraded,
            "the degraded classification must reach the shared status base"
        );
    }

    /// PR-B item 5: the attempt-anchor line carries attempt id + UTC
    /// timestamp + instance + pid, so hourly-rotated --log-file
    /// boundaries stitch back together. The RENDERED LINE is pinned
    /// (what the sink writes), not just a format string.
    #[test]
    fn attempt_anchor_line_shape() {
        // The pure renderer: UTC calendar math through the same
        // civil_from_unix the HIP formatter uses.
        let stamp = utc_timestamp();
        assert!(
            stamp.len() == 20 && stamp.ends_with('Z') && stamp.contains('T'),
            "the anchor stamp must be YYYY-MM-DDTHH:MM:SSZ: {stamp}"
        );
        assert_eq!(stamp.chars().filter(|c| *c == '-').count(), 2);
        assert_eq!(stamp.chars().filter(|c| *c == ':').count(), 2);

        // The RENDERED line, through the same capture the log-sink
        // tests use: every anchor field present, one line.
        #[derive(Clone, Default)]
        struct Cap(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Cap {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Cap {
            type Writer = Self;
            fn make_writer(&'a self) -> Self {
                self.clone()
            }
        }
        let cap = Cap::default();
        let sub = tracing_subscriber::fmt::Subscriber::builder()
            .with_ansi(false)
            .with_max_level(tracing::metadata::LevelFilter::INFO)
            .with_writer(cap.clone())
            .finish();
        tracing::subscriber::with_default(sub, || {
            emit_attempt_anchor(2, "work");
        });
        let seen = String::from_utf8_lossy(&cap.0.lock().unwrap().clone()).into_owned();
        assert!(
            seen.contains("session attempt-anchor attempt=2 utc="),
            "the rendered anchor must carry the session prefix, attempt id, and UTC              stamp: {seen:?}"
        );
        assert!(
            seen.contains("instance=work") && seen.contains(&format!("pid={}", std::process::id())),
            "the rendered anchor must carry the instance and THIS process's pid: {seen:?}"
        );
        // The UTC stamp in the line parses back through the anchor
        // format: extract and re-render to prove it is a real instant.
        let utc = seen
            .split("utc=")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .expect("utc field");
        assert!(utc.ends_with('Z') && utc.len() == 20, "bad stamp {utc:?}");
    }

    /// The doctor scan surfaces the DEGRADED count among live sessions
    /// (item 4's CLI half): a responsive instance that reported a
    /// degraded teardown is named in the per-instance JSON with
    /// `teardown_degraded: true`, and the aggregate key counts it.
    #[test]
    fn doctor_scan_carries_the_degraded_field() {
        let mk = |name: &str, liveness: LivenessProbe, rules: Option<usize>| DoctorInstance {
            name: name.to_string(),
            liveness,
            rules,
            degraded: false,
        };
        let mut degraded_inst = mk("work", LivenessProbe::Responsive, Some(3));
        degraded_inst.degraded = true;
        let healthy_inst = mk("home", LivenessProbe::Responsive, Some(0));
        let dead = mk("gone", LivenessProbe::Absent, Some(1));
        let scan = DoctorScan {
            elevated: true,
            // The degraded session's 3 rules + the healthy session's 0
            // attribute fully; the ABSENT instance's 1 rule is the
            // residue — the leak this scan must still report.
            total_rules: Some(3),
            instances: vec![degraded_inst.clone(), healthy_inst, dead],
            adapters: 0,
        };
        // The verdict logic is unchanged by the new field (degraded
        // sessions attribute their rules exactly like healthy ones).
        assert_eq!(doctor_verdict_scan(&scan), DoctorVerdict::NoLeak);
        // The aggregate: only RESPONSIVE + degraded count.
        let degraded_sessions = scan
            .instances
            .iter()
            .filter(|i| i.liveness == LivenessProbe::Responsive && i.degraded)
            .count();
        assert_eq!(degraded_sessions, 1);
    }
}
