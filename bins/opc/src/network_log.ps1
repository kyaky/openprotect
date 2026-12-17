# Only local configuration. Never read DNS caches, packet data or credentials.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$snapshot = [ordered]@{ utc = [DateTime]::UtcNow.ToString('o') }
function Collect($name, [scriptblock]$query) {
    try { $snapshot[$name] = @(& $query) }
    catch { $snapshot[$name + '_error'] = $_.Exception.GetType().Name }
}
Collect adapters {
    Get-NetAdapter | Select-Object ifIndex, Name, @{n='status';e={[string]$_.Status}}, LinkSpeed
}
Collect interfaces {
    Get-NetIPInterface | Select-Object InterfaceIndex, @{n='family';e={[string]$_.AddressFamily}},
        @{n='state';e={[string]$_.ConnectionState}}, InterfaceMetric, NlMtu
}
Collect addresses {
    Get-NetIPAddress | Select-Object InterfaceIndex, IPAddress, PrefixLength, @{n='state';e={[string]$_.AddressState}}
}
Collect routes {
    Get-NetRoute -PolicyStore ActiveStore | Where-Object { $_.NextHop -notin '0.0.0.0','::' -or
        $_.DestinationPrefix -in '0.0.0.0/0','::/0' -or $_.Protocol -ne 'Local' } |
        Select-Object InterfaceIndex, DestinationPrefix, NextHop, RouteMetric, @{n='state';e={[string]$_.State}}
}
Collect dns {
    Get-DnsClientServerAddress | Where-Object ServerAddresses | Select-Object InterfaceIndex, ServerAddresses
}
Collect nrpt {
    Get-DnsClientNrptPolicy -Effective | Select-Object Namespace, NameServers
}
$snapshot | ConvertTo-Json -Depth 5 -Compress
