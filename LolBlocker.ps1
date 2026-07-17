<#
.SYNOPSIS
    Blocks/unblocks League of Legends (and Valorant) network traffic via Windows Firewall.

.DESCRIPTION
    This script blocks traffic to Riot Games servers using two complementary layers:
      1. IP-based:   blocks outbound traffic to known Riot IP ranges (resolved live via DNS
                      plus static CIDR blocks).
      2. Port-based:  blocks outbound traffic on the specific ports Riot's official support
                      documentation lists for the League/Valorant client, PvP.Net, the
                      updater/Maestro, and spectator mode. This adds redundancy in case
                      Riot's IPs change but the ports stay the same.

    Intended as a simple digital self-control tool for people who want to keep themselves
    away from the game.

.PARAMETER Action
    Block   -> Enables the block (IP rule + port rules)
    Unblock -> Removes all block rules
    Status  -> Shows the current rule status

.EXAMPLE
    .\LolBlocker.ps1 -Action Block
    .\LolBlocker.ps1 -Action Unblock
    .\LolBlocker.ps1 -Action Status

.NOTES
    - Must be run as Administrator.
    - Intended only for blocking your own traffic on your own machine.
    - Port list is based on Riot Support's official documentation (client/PvP.Net/updater/
      spectator ports); IP ranges include both live-resolved domains and the ranges Riot
      Support lists for TR/EUW clients and servers.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Block", "Unblock", "Status")]
    [string]$Action,

    [string]$RuleName = "LolBlocker"
)

$IpRuleName   = "$RuleName`_IP"
$TcpRuleName  = "$RuleName`_TCP"
$UdpRuleName  = "$RuleName`_UDP"

# ------------------------------------------------------------------
# Admin check
# ------------------------------------------------------------------
function Test-IsAdmin {
    $currentUser = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent()
    )
    return $currentUser.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdmin)) {
    Write-Host "This script must be run as Administrator." -ForegroundColor Red
    Write-Host "Open PowerShell with 'Run as Administrator' and try again." -ForegroundColor Yellow
    exit 1
}

# ------------------------------------------------------------------
# Domains to block (can be extended per region)
# ------------------------------------------------------------------
$domains = @(
    "prod.tr.lol.riotgames.com",
    "prod.euw1.lol.riotgames.com",
    "tr.api.riotgames.com",
    "euw1.api.riotgames.com",
    "auth.riotgames.com",
    "leagueoflegends.com",
    "www.leagueoflegends.com",
    "riotgames.com"
)

# Known Riot IP ranges (CIDR blocks - may change over time).
# Includes the client / TR server / EUW server IPs listed by Riot Support
# (185.40.65.1, 162.249.79.1, 162.249.72.1) which fall within these ranges.
$staticRanges = @(
    "104.160.128.0/19",
    "162.249.72.0/21",   # covers 162.249.72.1 (EUW) and 162.249.79.1 (TR)
    "151.106.240.0/20",
    "185.40.64.0/21"     # covers 185.40.65.1 (client)
)

# ------------------------------------------------------------------
# Official Riot ports (per Riot Support documentation)
# ------------------------------------------------------------------
# TCP ports: updater/Maestro, PvP.Net, HTTP/HTTPS, spectator mode
$tcpPorts = @(
    "8393-8400",   # Updater and Maestro
    "2099",        # PvP.Net
    "5223",        # PvP.Net
    "5222",        # PvP.Net
    "80",          # HTTP
    "443",         # HTTPS
    "8088"         # Spectator mode (TCP)
)

# UDP ports: League of Legends / Valorant clients, spectator mode
$udpPorts = @(
    "5000-5500",   # League of Legends and Valorant clients
    "8088"         # Spectator mode (UDP)
)

# ------------------------------------------------------------------
# Helper functions
# ------------------------------------------------------------------
function Resolve-Domains {
    param([string[]]$DomainList)

    $ips = @()
    Write-Host "Resolving current IP addresses from domains..." -ForegroundColor Cyan

    foreach ($domain in $DomainList) {
        try {
            $resolved = [System.Net.Dns]::GetHostAddresses($domain) |
                Where-Object { $_.AddressFamily -eq 'InterNetwork' } # IPv4 only
            if ($resolved) {
                $ips += $resolved.IPAddressToString
                Write-Host "  [OK] $domain -> $($resolved.IPAddressToString -join ', ')" -ForegroundColor Green
            }
        } catch {
            Write-Host "  [FAILED] Could not resolve $domain : $($_.Exception.Message)" -ForegroundColor DarkYellow
        }
    }

    return $ips
}

function Enable-LolBlock {
    $resolvedIps = Resolve-Domains -DomainList $domains
    $allIps = @($resolvedIps + $staticRanges) | Select-Object -Unique

    if ($allIps.Count -eq 0) {
        Write-Host "No IP addresses could be resolved, aborting." -ForegroundColor Red
        return
    }

    # Clear any existing rules first, so everything is rebuilt fresh
    Remove-NetFirewallRule -DisplayName $IpRuleName  -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName $TcpRuleName -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName $UdpRuleName -ErrorAction SilentlyContinue

    # Layer 1: block by IP address (any port)
    New-NetFirewallRule -DisplayName $IpRuleName `
        -Direction Outbound `
        -Action Block `
        -RemoteAddress $allIps `
        -Profile Any `
        -Enabled True | Out-Null

    # Layer 2: block by official TCP ports (any address)
    New-NetFirewallRule -DisplayName $TcpRuleName `
        -Direction Outbound `
        -Action Block `
        -Protocol TCP `
        -RemotePort $tcpPorts `
        -Profile Any `
        -Enabled True | Out-Null

    # Layer 3: block by official UDP ports (any address)
    New-NetFirewallRule -DisplayName $UdpRuleName `
        -Direction Outbound `
        -Action Block `
        -Protocol UDP `
        -RemotePort $udpPorts `
        -Profile Any `
        -Enabled True | Out-Null

    Write-Host ""
    Write-Host "Block enabled:" -ForegroundColor Green
    Write-Host "  - $($allIps.Count) IP(s)/range(s) blocked (all ports)"
    Write-Host "  - TCP ports blocked: $($tcpPorts -join ', ')"
    Write-Host "  - UDP ports blocked: $($udpPorts -join ', ')"
    Write-Host "To remove it, run: .\LolBlocker.ps1 -Action Unblock" -ForegroundColor Gray
}

function Disable-LolBlock {
    $ruleNames = @($IpRuleName, $TcpRuleName, $UdpRuleName)
    $removedAny = $false

    foreach ($name in $ruleNames) {
        $existing = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
        if ($existing) {
            Remove-NetFirewallRule -DisplayName $name
            $removedAny = $true
        }
    }

    if ($removedAny) {
        Write-Host "Block removed. Enjoy your game (in moderation)." -ForegroundColor Green
    } else {
        Write-Host "No active block rules found." -ForegroundColor Yellow
    }
}

function Get-LolBlockStatus {
    $ipRule  = Get-NetFirewallRule -DisplayName $IpRuleName  -ErrorAction SilentlyContinue
    $tcpRule = Get-NetFirewallRule -DisplayName $TcpRuleName -ErrorAction SilentlyContinue
    $udpRule = Get-NetFirewallRule -DisplayName $UdpRuleName -ErrorAction SilentlyContinue

    if (-not $ipRule -and -not $tcpRule -and -not $udpRule) {
        Write-Host "Status: No block in place, LoL access is open." -ForegroundColor Green
        return
    }

    Write-Host "Status: BLOCK ACTIVE" -ForegroundColor Red

    if ($ipRule) {
        $filters = $ipRule | Get-NetFirewallAddressFilter
        Write-Host "  IP rule:  active ($($filters.RemoteAddress.Count) address/range entries)"
    } else {
        Write-Host "  IP rule:  not active" -ForegroundColor Yellow
    }

    if ($tcpRule) {
        Write-Host "  TCP rule: active (ports: $($tcpPorts -join ', '))"
    } else {
        Write-Host "  TCP rule: not active" -ForegroundColor Yellow
    }

    if ($udpRule) {
        Write-Host "  UDP rule: active (ports: $($udpPorts -join ', '))"
    } else {
        Write-Host "  UDP rule: not active" -ForegroundColor Yellow
    }
}

# ------------------------------------------------------------------
# Main flow
# ------------------------------------------------------------------
switch ($Action) {
    "Block"   { Enable-LolBlock }
    "Unblock" { Disable-LolBlock }
    "Status"  { Get-LolBlockStatus }
}
