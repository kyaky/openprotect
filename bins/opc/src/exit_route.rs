//! Read-only Windows exit-route checks. Tailscale owns both the route and
//! its filtering policy. Changing one independently can disconnect the host.
use gp_route::{RouteTableReader, WindowsIpHelperRouteTableReader};
use std::{net::Ipv4Addr, time::Duration};

const SCRIPT: &str = include_str!("exit_route.ps1");
const EXIT_HOP: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ExitRoute {
    Absent,
    Alive,
    Dead,
    Probe,
    Unknown,
}

impl ExitRoute {
    fn parse(output: &[u8]) -> Self {
        match String::from_utf8_lossy(output).trim() {
            "absent" => Self::Absent,
            "alive" => Self::Alive,
            "dead" => Self::Dead,
            "probe" => Self::Probe,
            _ => Self::Unknown,
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Absent => "not_detected",
            Self::Alive => "alive",
            Self::Dead => "dead",
            Self::Probe => "probe",
            Self::Unknown => "unknown",
        }
    }

    pub(super) fn advice(self) -> Option<&'static str> {
        match self {
            Self::Probe => Some(
                "Windows is probing the Tailscale IPv4 default route. Wait for it to recover or check the exit node in Tailscale. OPC left it unchanged.",
            ),
            Self::Dead => Some(
                "Windows reports the Tailscale IPv4 default route as Dead. A portal host route can still work while other apps are offline. Check the exit node in Tailscale before connecting. OPC left it unchanged.",
            ),
            Self::Alive => Some(
                "Tailscale IPv4 exit route detected. Exit nodes do not support a second VPN, even with --only. For split tunneling, deselect the exit node in Tailscale first.",
            ),
            Self::Unknown => Some(
                "Unable to verify Tailscale exit route state. Check the exit node if connectivity fails.",
            ),
            Self::Absent => None,
        }
    }
}

fn candidate(row: &gp_route::RouteTableEntry) -> bool {
    row.destination.is_unspecified() && row.netmask.is_unspecified() && row.gateway == EXIT_HOP
}

pub(super) async fn inspect() -> ExitRoute {
    // Avoid starting PowerShell on ordinary hosts. IP Helper doesn't expose
    // MSFT_NetRoute.State, so confirm adapter identity and state separately.
    match WindowsIpHelperRouteTableReader.read_ipv4_forward_table() {
        Ok(rows) if !rows.iter().any(candidate) => return ExitRoute::Absent,
        Ok(_) => {}
        Err(_) => return ExitRoute::Unknown,
    }
    let Some(root) = std::env::var_os("SystemRoot") else {
        return ExitRoute::Unknown;
    };
    let shell =
        std::path::PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut cmd = tokio::process::Command::new(shell);
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .creation_flags(0x08000000)
        .kill_on_drop(true);
    match tokio::time::timeout(Duration::from_secs(6), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => ExitRoute::parse(&out.stdout),
        _ => ExitRoute::Unknown,
    }
}

/// A transient Dead state can recover during a rebind. Give the owner one
/// chance to restore its own route. No credentials or DNS changes yet.
pub(super) async fn preflight() -> anyhow::Result<ExitRoute> {
    let mut state = inspect().await;
    if matches!(state, ExitRoute::Dead | ExitRoute::Probe) {
        tracing::warn!("Tailscale default route is {state:?}; waiting for Tailscale to recover");
        tokio::time::sleep(Duration::from_secs(2)).await;
        let second = inspect().await;
        if second != ExitRoute::Unknown {
            state = second;
        }
    }
    if let Some(advice) = state.advice() {
        if matches!(state, ExitRoute::Dead | ExitRoute::Probe) {
            return Err(UnavailableExitRoute(advice).into());
        }
        tracing::warn!("{advice}");
    }
    Ok(state)
}

#[derive(Debug)]
pub(super) struct UnavailableExitRoute(&'static str);
impl std::fmt::Display for UnavailableExitRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for UnavailableExitRoute {}

// Only retry connection establishment. Never retry a sent POST or MFA.
pub(super) async fn retry_prelogin<
    T,
    F: std::future::Future<Output = Result<T, gp_auth::AuthError>>,
>(
    mut prelogin: impl FnMut() -> F,
) -> Result<T, gp_auth::AuthError> {
    for delay in [1, 3] {
        match prelogin().await {
            Err(gp_auth::AuthError::Http(e)) if e.is_connect() && e.is_timeout() => {
                tracing::warn!(
                    "portal connection timed out with Tailscale exit route; retrying prelogin in {delay}s"
                );
                tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
            }
            result => return result,
        }
    }
    prelogin().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_rewrite_another_vpns_routes() {
        for verb in [
            "Remove-NetRoute",
            "New-NetRoute",
            "Set-NetRoute",
            "route.exe",
            "netsh",
        ] {
            assert!(!SCRIPT.contains(verb), "unexpected mutation: {verb}");
        }
    }

    #[tokio::test]
    async fn no_retry_after_http_response() {
        let mut calls = 0;
        let result = retry_prelogin(|| {
            calls += 1;
            std::future::ready(Err::<(), _>(gp_auth::AuthError::Server("HTTP 503".into())))
        })
        .await;
        assert!(matches!(result, Err(gp_auth::AuthError::Server(_))));
        assert_eq!(calls, 1);
    }

    #[tokio::test]
    async fn slow_exit_recovers_after_connect_timeout() {
        // TCP accepts the connection but the TLS handshake never completes.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(std::time::Duration::from_millis(150))
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .unwrap();
        let mut calls = 0;
        let result = retry_prelogin(|| {
            calls += 1;
            let first = calls == 1;
            let request = client.post(&url);
            async move {
                if first {
                    let error = request.send().await.unwrap_err();
                    assert!(error.is_connect() && error.is_timeout(), "{error:?}");
                    return Err(gp_auth::AuthError::Http(error));
                }
                Ok(())
            }
        })
        .await;
        result.unwrap();
        assert_eq!(calls, 2);
    }

    #[test]
    fn a_host_pin_is_not_an_exit_route() {
        let mut row = gp_route::RouteTableEntry {
            destination: Ipv4Addr::new(192, 0, 2, 1),
            netmask: Ipv4Addr::BROADCAST,
            gateway: EXIT_HOP,
            iface_addrs: vec![],
        };
        assert!(!candidate(&row));
        row.destination = Ipv4Addr::UNSPECIFIED;
        row.netmask = Ipv4Addr::UNSPECIFIED;
        assert!(candidate(&row));
        row.gateway = Ipv4Addr::new(192, 0, 2, 2);
        assert!(!candidate(&row));
    }

    #[test]
    fn read_only_probe_distinguishes_adapter_and_state() {
        for (description, state, expected) in [
            ("Tailscale Tunnel", "Dead", ExitRoute::Dead),
            ("Tailscale Tunnel", "Alive", ExitRoute::Alive),
            ("Tailscale Tunnel", "Probe", ExitRoute::Probe),
            ("Tailscale Tunnel", "Other", ExitRoute::Unknown),
            ("Ethernet", "Dead", ExitRoute::Absent),
        ] {
            let mocks = format!(
                r#"
function Get-NetAdapter {{ @{{ InterfaceDescription='{description}'; ifIndex=7 }} }}
function Get-NetRoute {{ @{{ InterfaceIndex=7; NextHop='100.100.100.100'; State='{state}' }} }}
"#
            );
            let output = std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &(mocks + SCRIPT),
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(ExitRoute::parse(&output.stdout), expected);
        }
        assert_eq!(ExitRoute::parse(b""), ExitRoute::Unknown);
        assert_eq!(
            super::super::classify_exit_code(&UnavailableExitRoute("dead").into()),
            super::super::exit_code::GATEWAY_UNREACHABLE
        );
    }
}
