# OpenProtect and Tailscale on Windows

## Supported configuration

Prefer ordinary tailnet connectivity with no exit node selected and narrow OPC
routes and DNS zones. Check for overlapping routes and resolver policies even
in that configuration. Tailscale's [VPN coexistence guidance][coexist] explicitly
excludes exit nodes from its split-tunnel workaround. An [exit node][exit]
routes public internet traffic, whereas a subnet router advertises selected
networks. A successful portal login cannot establish that two tunnels will
work together.

The implementation references below use the [public v1.104.7 tag][tag]
(`cbc74fe48ef1`). The reported Windows build identifies a different revision
(`fb3b9b2964ac`) whose source could not be verified. Treat these as design
evidence, not confirmation of the exact installed binary or of an incident's
cause.

## Why a route repair can affect unrelated applications

* Tailscale [requests its firewall kill switch][switch] when its **configured**
  routes include a default route. Its [firewall subprocess][child] installs
  [Windows Filtering Platform rules][wfp] permitting selected traffic,
  including the tunnel and DNS, with a catch-all block. It updates permitted
  local prefixes separately. A change in Windows route state alone does not
  tell us which filters are active.
* The Windows router [uses a synthetic next hop][next] and [sets interface
  metrics][metrics] for default routes. It [reconciles its own interface
  routes][sync] with desired state. Deleting/recreating the default or
  injecting a host route on that adapter can race this reconciliation. It
  also changes the path for other processes. Let Tailscale own that adapter.
* Tailscale [can rebind sockets after interface changes][rebind]. A rebind
  near Wintun startup or teardown alone does not show which component failed.
  [Winsock 10013][winsock] means access was denied. One possible explanation
  is that Windows selected an alternate route while outbound policy still
  required the original tunnel. Verify using the actual destination path
  and, when already audited, a matching [WFP event 5157][event]. Neither
  a `Dead` row nor a missing audit event identifies a blocking filter.

## OPC implementation guidance

1. Keep prelogin recovery read-only. Warn when an exit route is present,
   including a healthy one. Keep an unknown observation distinct from an
   absent exit node. Bound collector runtime and retry only transient
   connection establishment failures, before the POST is sent. Never replay
   credentials or MFA. Leave exit-node selection to the operator.
2. Review `install_gateway_exclude_windows` in [gp-route][route]. Selecting
   the cheapest default alone misses more specific paths. Before applying
   split routes, inspect the route to the actual connected gateway and
   preserve its interface and next hop. [Find-NetRoute][find] gives the
   destination-specific path. The native [GetBestRoute2][best] API supports
   interface-scoped verification. [Windows combines route and interface
   metrics][row]. Avoid adding a pin when no new route can capture the
   endpoint. If a pin is needed and a safe path cannot be verified, stop
   before installing the conflicting routes. Preserve foreign host routes
   and only undo changes attributable to the same OPC instance.
3. Tailscale [can set a root NRPT rule in primary mode or specific suffixes
   in split mode][dns]. Preserve the [OPC ownership checks][nrpt] and inspect
   [effective namespace policy][policy] before and after changes. Test an
   internal name and an unrelated name with [Resolve-DnsName][resolve].
   Direct queries to a chosen resolver skip normal policy selection.

## Validation plan

Use fixture data for blocked connections and dead routes. Do not manufacture a
host outage. For an operator-controlled integration test, collect
`opc network-log --interval 5 --count 120` in another terminal and compare
before connect, during the tunnel, and after disconnect.

| Case | Check |
| --- | --- |
| Ordinary Tailscale, no exit node | Intended OPC prefixes and zones work. Tailnet paths and unrelated traffic retain their previous behavior. |
| Exit route present, healthy or dead | Actionable warning. No OPC mutation of Tailscale routes, DNS, preferences or WFP. |
| Portal reachable through a host route | Independently verify a permitted unrelated destination and internal service. Check IPv4 and IPv6 separately. |
| Probe blocked, slow or incomplete | Bounded wait. Preserve the original connection error and report which observation failed. |
| Disconnect or failed apply | Compare pre/post routes by interface, prefix and next hop. Confirm pre-existing host routes and foreign NRPT rules survive. |

Network snapshots contain local addresses, adapter names and DNS namespaces.
Review them locally and redact before sharing.

[coexist]: https://tailscale.com/docs/reference/faq/other-vpns
[exit]: https://tailscale.com/docs/features/exit-nodes
[tag]: https://proxy.golang.org/tailscale.com/@v/v1.104.7.info
[switch]: https://github.com/tailscale/tailscale/blob/v1.104.7/wgengine/router/osrouter/router_windows.go#L168-L188
[child]: https://github.com/tailscale/tailscale/blob/v1.104.7/cmd/tailscaled/tailscaled_windows.go#L367-L406
[wfp]: https://github.com/tailscale/tailscale/blob/v1.104.7/wf/firewall.go#L145-L195
[next]: https://github.com/tailscale/tailscale/blob/v1.104.7/wgengine/router/osrouter/ifconfig_windows.go#L323-L352
[metrics]: https://github.com/tailscale/tailscale/blob/v1.104.7/wgengine/router/osrouter/ifconfig_windows.go#L458-L496
[sync]: https://github.com/tailscale/tailscale/blob/v1.104.7/wgengine/router/osrouter/ifconfig_windows.go#L763-L838
[rebind]: https://github.com/tailscale/tailscale/blob/v1.104.7/wgengine/userspace.go#L1155-L1228
[winsock]: https://learn.microsoft.com/en-us/windows/win32/winsock/windows-sockets-error-codes-2
[event]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5157
[route]: ../../crates/gp-route/src/lib.rs
[find]: https://learn.microsoft.com/en-us/powershell/module/nettcpip/find-netroute
[best]: https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getbestroute2
[row]: https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2
[dns]: https://github.com/tailscale/tailscale/blob/v1.104.7/net/dns/manager_windows.go#L404-L467
[nrpt]: ../../crates/gp-dns/src/windows_nrpt.rs
[policy]: https://learn.microsoft.com/en-us/powershell/module/dnsclient/get-dnsclientnrptpolicy
[resolve]: https://tailscale.com/docs/reference/dns-in-tailscale?tab=windows
