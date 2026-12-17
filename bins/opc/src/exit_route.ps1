$ErrorActionPreference = 'Stop'
$indices = @(Get-NetAdapter -IncludeHidden | Where-Object {
    $_.InterfaceDescription -match '^Tailscale Tunnel( #\d+)?$'
} | ForEach-Object { $_.ifIndex })
$routes = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -DestinationPrefix '0.0.0.0/0' |
    Where-Object { $_.InterfaceIndex -in $indices -and $_.NextHop -eq '100.100.100.100' })
if ($routes.Count -eq 0) { 'absent' }
elseif ($routes.Count -ne 1) { 'unknown' }
elseif ($routes[0].State -eq 'Dead') { 'dead' }
elseif ($routes[0].State -eq 'Probe') { 'probe' }
elseif ($routes[0].State -eq 'Alive') { 'alive' }
else { 'unknown' }
