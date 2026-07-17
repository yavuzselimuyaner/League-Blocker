# LolBlocker

A PowerShell tool that blocks League of Legends (and Valorant) network traffic using the Windows Firewall.

A small digital self-control tool for exam periods, focus sessions at work, or any day you've decided not to play.

## Features

- **Two-layer blocking:**
  1. IP-based — resolves Riot domains live via DNS and combines them with known static IP ranges
  2. Port-based — blocks the official ports Riot Support documents for the client, PvP.Net, the updater, and spectator mode
- Block / unblock / check status with a single command
- Checks for Administrator privileges before running

## Installation

Clone the repo or download `LolBlocker.ps1` directly:

```powershell
git clone https://github.com/<your-username>/LolBlocker.git
cd LolBlocker
```

## Usage

Open PowerShell as **Administrator**, then run:

```powershell
# Enable the block
.\LolBlocker.ps1 -Action Block

# Remove the block
.\LolBlocker.ps1 -Action Unblock

# Check current status
.\LolBlocker.ps1 -Action Status
```

> If you get an execution policy error on first run since the script is unsigned:
> ```powershell
> Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
> ```

## How It Works

The script creates three separate firewall rules for defense in depth:

**1. IP rule** — blocks all outbound traffic to Riot's known addresses:

| IP / Range | Description |
|---|---|
| `185.40.64.0/21` | Client (covers `185.40.65.1`) |
| `162.249.72.0/21` | TR and EUW servers (covers `162.249.72.1` and `162.249.79.1`) |
| `104.160.128.0/19` | Additional Riot range |
| `151.106.240.0/20` | Additional Riot range |

Domains (`leagueoflegends.com`, `auth.riotgames.com`, etc.) are also resolved live via DNS and added to this list each time you run `Block`, so it stays current even if Riot's IPs shift.

**2. TCP port rule** — blocks outbound TCP on Riot's official ports:

| Port(s) | Purpose |
|---|---|
| 8393–8400 | Updater and Maestro |
| 2099, 5222, 5223 | PvP.Net |
| 80 | HTTP |
| 443 | HTTPS |
| 8088 | Spectator mode |

**3. UDP port rule** — blocks outbound UDP on Riot's official ports:

| Port(s) | Purpose |
|---|---|
| 5000–5500 | League of Legends and Valorant clients |
| 8088 | Spectator mode |

Running `Unblock` removes all three rules, leaving no permanent trace on your system.

## Notes / Limitations

- Riot's IP addresses can change over time, so the script re-resolves DNS every time you run `Block`.
- This tool is meant only for blocking **your own traffic on your own machine**; it should not be used on another device or network.
- If you use a VPN, the block may be bypassed since traffic could route through a different IP.
- The port-based rules block those ports for *any* destination, not just Riot — if another application on your machine happens to use the same ports, it will be affected too.
- 100% blocking is not guaranteed, since the Riot Client can also connect through various CDNs.

## License

MIT — use, modify, and share freely.
# League-Blocker
