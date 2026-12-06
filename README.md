# Starship Prompt Customization

This project is for configuring and personalizing the [Starship prompt](https://starship.rs) for various development environments. The goal is to improve shell productivity, add dynamic status segments, and ensure the prompt works seamlessly across multiple shells like Bash, Zsh, and Fish.

## Overview

![Starship Prompt](warp-screenshot.png)

The primary goal of this project is to create a customized Starship prompt that is both aesthetically pleasing and functional. This includes:

*   **Improving shell productivity:** By providing essential information at a glance.
*   **Adding dynamic status segments:** To display relevant context-aware information.
*   **Ensuring cross-shell compatibility:** For a consistent experience across different shells.

## Tech Stack

![Bash](https://img.shields.io/badge/Shell-Bash-blue)
![Zsh](https://img.shields.io/badge/Shell-Zsh-blue)
![Fish](https://img.shields.io/badge/Shell-Fish-blue)
![Starship](https://img.shields.io/badge/Prompt%20Engine-Starship-red)
![Python](https://img.shields.io/badge/Language-Python-yellow)
![Rust](https://img.shields.io/badge/Language-Rust-orange)
![Node.js](https://img.shields.io/badge/Language-Node.js-green)

## Project Structure

*   `starship.toml`: The main configuration file for the prompt.
*   `starship_manager.py`: Orchestration and display. Reads the cache and prints the status strip (`prompt`); fetches fresh data (`update_cache`).
*   `starship_constants.py`: Default configuration, status icons/text, IP service list, validation rules.
*   `starship_network.py`: IP information fetching (`IPFetcher`), AbuseIPDB client, network security checks.
*   `starship_platform.py`: Platform-specific (macOS/Linux) security status checks.
*   `starship_security.py`: `SecureSubprocess` allowlist runner and `SecurityChecker` — every subprocess call in the project goes through here.
*   `ip_config.example.json`: Example local configuration. Copy it to `ip_config.json` (gitignored) and adjust.
*   `tests/`: pytest suite for the parsers, IP masking, config validation and the egress classifier.
*   `.github/workflows/ci.yml`: CI — ruff (syntax/pyflakes rules) and pytest on every push.

## Features

The `starship_manager.py` script provides comprehensive security and system monitoring with the following features:

### 🌐 **Network & Location**
*   **Public IP Information:** Fetches public IP information from multiple services (ipinfo.io, ip-api.com, ipify, ifconfig.co).
*   **IP Reputation:** Fetches abuse score for an IP from AbuseIPDB.com with risk assessment.
*   **Location Display:** Shows only the egress **country name as plain text** — no flag, no city, no background, no animation. The name comes from the geolocation service when it returns one (ip-api.com, ifconfig.co), with a built-in code→name table as fallback. When several services return a location, the winner is chosen by a fixed priority (ip-api.com → ipinfo.io → ifconfig.co) rather than by response speed, so the displayed country cannot flip between refreshes when services disagree about a VPN provider's IP range.
*   **IP Masking:** Masks the last octet of the IP address for privacy (IPv4 and IPv6 supported).
*   **Egress Classification:** Instead of only asking "is a VPN app running on this machine?", the prompt classifies how traffic actually leaves the network — local VPN app (`VPN+`), gateway VPN tunnel (`GW+`), direct ISP connection (`DIR`), or a **leak** (`LEAK`, red): at home, where a gateway tunnel exit is expected, but the public IP is the home ISP. See *Egress Configuration* below.

### 🔒 **Security Status Indicators**
*   **Firewall Status:** 
    - Little Snitch detection (macOS)
    - pfctl status (macOS) 
    - UFW status (Linux)
*   **VPN Status:** 
    - NordVPN CLI detection (`nordvpn status`)
    - NordVPN GUI process detection
    - VPN tunnel interface detection (utun, tun, tap)
    - All checks run through the `SecureSubprocess` allowlist (`starship_security.py`)
*   **Antivirus Status (three states):** 
    - `AV+` — a full antivirus is present (Intego or ClamAV)
    - `AV△` — OS built-in protection only (XProtect on macOS), no full antivirus
    - `AV-` — no antivirus protection detected
*   **System Integrity:** System Integrity Protection (SIP) status
*   **Network Security:** VPN tunnel detection and network monitoring
*   **Privacy Controls:** Camera/microphone access restrictions monitoring
*   **SSH Agent:** SSH key status monitoring
*   **Password Manager:** Bitwarden CLI status (locked/unlocked)
*   **Cloud Services:** AWS profile/vault status

### 🎨 **Display Modes & Customization**
*   **Dual Display Modes:** 
    - **Icons Mode:** Visual emoji indicators — one distinct icon per indicator, no repeats (🛡️ 🛰️ 💉 📡 🔏)
    - **Text Mode:** Abbreviated text indicators (FW+ VPN- AV+ NET+ SIP+)
*   **Color Support:** Each status indicator can have custom colors in text mode
*   **Status Indicators:** 
    - `+` = Active/Enabled/Connected/Unlocked
    - `-` = Inactive/Disabled/Disconnected/Locked
*   **Configuration Validation:** Automatic validation of configuration values with sensible defaults

### ⚡ **Performance & Reliability**
*   **Cache-only prompt:** The `prompt` command never touches the network. It renders the last cache written by `update_cache`; if the cache is stale it still renders, with a `STALE` marker, rather than blocking the prompt on a fetch.
*   **Caching:** Background cache updates avoid rate limiting and keep the prompt fast.
*   **Concurrent Processing:** Multiple API calls run in parallel during `update_cache`.
*   **Retry Logic:** Exponential backoff with jitter for network resilience.
*   **Schema Versioning:** Cache invalidation on configuration changes.
*   **Timeout Management:** `command_timeout = 1000` in `starship.toml` — a slow status script renders nothing instead of stalling the prompt.
*   **Smart Detection:** Multi-tier detection for VPN and security tools (CLI + GUI + process detection).
*   **Optimized Display:** Eliminates duplicate information for cleaner output.

## Key Commands

*   `starship init bash|zsh|fish`: Initializes Starship for the specified shell.
*   `cp ./starship.toml ~/.config/starship.toml`: Applies your custom configuration (re-run after editing the repo copy — or symlink it once: `ln -sf ~/.config/starship/starship.toml ~/.config/starship.toml`).
*   `python3 starship_manager.py update_cache`: Refresh the cached IP/reputation data (run in the background, see Usage).
*   `starship timings`: Check how long each prompt module takes.

## Customization Conventions

*   **Style:** Keep the prompt minimal and fast.
*   **Segment Order:** Prioritize directory, git status/branch, and language version.
*   **Unicode and Color:** Use Unicode symbols and distinctive colors for better visibility.
*   **Layout:** Two lines — the powerline on line 1 with the security status strip pushed to its right edge by `$fill`, and the input on line 2. There is no `right_format`; that is what keeps the strip on the powerline line in every terminal (including Warp).
*   **Cross-shell:** Verify all configurations on the targeted shells.

## Installation

1.  **Install Starship:**
    ```bash
    curl -sS https://starship.rs/install.sh | sh
    ```
2.  **Clone the repository:**
    ```bash
    git clone https://github.com/azniosman/starship.git ~/.config/starship
    ```
3.  **Initialize Starship for your shell:**
    *   **Bash:** Add the following to the end of your `~/.bashrc`:
        ```bash
        eval "$(starship init bash)"
        ```
    *   **Zsh:** Add the following to the end of your `~/.zshrc`:
        ```bash
        eval "$(starship init zsh)"
        ```
    *   **Fish:** Add the following to the end of your `~/.config/fish/config.fish`:
        ```fish
        starship init fish | source
        ```
4.  **Apply the configuration:**
    ```bash
    cp ~/.config/starship/starship.toml ~/.config/starship.toml
    ```
    The repo copy of `starship.toml` is **not** the live config until copied (or symlink it once — see Key Commands). The Python scripts, on the other hand, run directly from the repo clone at `~/.config/starship/`.
5.  **Create your local configuration (optional):**
    ```bash
    cp ~/.config/starship/ip_config.example.json ~/.config/starship/ip_config.json
    ```
    Then edit `ip_config.json` — display mode, colours, and the egress block (below). It is gitignored and stays local.
6.  **Seed the cache:**
    ```bash
    python3 ~/.config/starship/starship_manager.py update_cache
    ```

## Configuration

### 🔑 **API Keys**

To use the AbuseIPDB integration, you need to set the `ABUSEIPDB_API_KEY` environment variable to your AbuseIPDB API key.

Add the following to your shell's configuration file (e.g., `~/.bashrc`, `~/.zshrc`):

```bash
export ABUSEIPDB_API_KEY="your_api_key"
```

### ⚙️ **Display Modes**

Configure display mode in `ip_config.json`:

```json
{
  "display_mode": "icons"  // or "text"
}
```

**Icons Mode Example:**
```
🛡️ 🛰️ 🩹 🔑 📡 🔏 🇰🇷 Seoul ✅ 0
```

**Text Mode Example:**
```
FW+ GW+ AV△ SSH+ SIP+ REP0 🇰🇷 Seoul
```

(`GW+` appears when egress classification is configured and traffic exits via a gateway tunnel; without an `egress` block the strip shows the classic `VPN+`/`VPN-` from the local app check. `AV△` means XProtect only — see the indicators table.)

### 🎨 **Color Customization**

Customize colors for text mode indicators:

```json
{
  "display_mode": "text",
  "text_colors": {
    "firewall": "green",
    "vpn": "blue",
    "egress": "blue",
    "egress_leak": "red",
    "antivirus": "yellow",
    "antivirus_absent": "red",
    "network_security": "cyan",
    "system_integrity": "magenta",
    "bitwarden": "red",
    "ssh": "white",
    "aws": "orange",
    "privacy": "purple",
    "abuse": "bright_green"
  }
}
```

**Available Colors:** `black`, `red`, `green`, `yellow`, `blue`, `magenta`, `cyan`, `white`, `bright_black`, `bright_red`, `bright_green`, `bright_yellow`, `bright_blue`, `bright_magenta`, `bright_cyan`, `bright_white`, `orange`, `purple`

### 📋 **Complete Configuration Options**

```json
{
  "display_mode": "icons",
  "cache_expiry": 300,
  "timeout": 3,
  "max_retries": 3,
  "abuseipdb_enabled": true,
  "egress": {
    "home_country": "SG",
    "home_isp_keywords": ["ViewQwest"],
    "expected_exit_country": "KR",
    "home_gateway_ips": ["10.0.0.1"]
  },
  "text_colors": {
    "firewall": "green",
    "vpn": "blue",
    "egress": "blue",
    "egress_leak": "red",
    "antivirus": "yellow",
    "antivirus_absent": "red",
    "network_security": "cyan",
    "system_integrity": "magenta",
    "bitwarden": "red",
    "ssh": "white",
    "aws": "orange",
    "privacy": "purple",
    "abuse": "bright_green"
  },
  "logging": {
    "enabled": true,
    "level": "INFO",
    "log_file": "~/.cache/starship/ip_location.log"
  }
}
```

A ready-to-edit copy of this is in `ip_config.example.json`.

### 🛰️ **Egress Configuration**

The `egress` block turns the VPN indicator into an egress classifier. It compares the cached public IP (country + ISP/ASN) against what you expect:

| Key | Meaning |
|---|---|
| `home_country` | Your home country code (e.g. `SG`) |
| `home_isp_keywords` | Substrings matched against the ISP/ASN name of your home connection (e.g. `ViewQwest`) |
| `expected_exit_country` | Country your traffic should exit in when the gateway VPN tunnel is up (e.g. `KR`) |
| `home_gateway_ips` | Your home gateway's IP(s); if the default route points at one of these, you are "at home" and a home-ISP exit is a **leak** |

Resulting states: `VPN+` (VPN app on this machine), `GW+` (gateway tunnel exit), `DIR` (direct, as expected away from home), `LEAK` (at home but exiting via the home ISP — the tunnel is down). Leave the whole block out to keep the legacy local-VPN-only indicator.

## Usage

Once installed, your prompt will be customized according to the `starship.toml` file. You can further customize the prompt by editing this file.

### `starship_manager.py` Usage

The `starship_manager.py` script provides comprehensive security and system monitoring. It has two main commands:

*   `prompt`: Displays the status strip. **Cache-only** — it reads `~/.cache/starship/prompt_data.json` and never fetches from the network, so the prompt can never stall on a slow connection. Stale cache data is shown with a `STALE` marker.
*   `update_cache`: Fetches the latest IP and reputation data and writes the cache. This is the only command that touches the network.

The script is wired into `starship.toml` as a custom module that sits on the powerline line (see the Layout convention above):

```toml
command_timeout = 1000

[custom.prompt]
command = "python3 ~/.config/starship/starship_manager.py prompt"
when = true
format = "[$output]($style) "
style = "bold #83a598"
```

### 🔄 **Background Cache Updates**

Run the cache update command periodically to keep data fresh:

```bash
python ~/.config/starship/starship_manager.py update_cache
```

**Recommended:** Add to your shell startup (e.g., `~/.zshrc`):
```bash
python ~/.config/starship/starship_manager.py update_cache &|
```

### 📊 **Status Indicators Reference**

| **Indicator** | **Icon** | **Text** | **Description** |
|---------------|----------|----------|-----------------|
| Firewall (active) | `🛡️` | `FW+` | Little Snitch/pfctl/UFW active |
| Firewall (inactive) | `🚫` | `FW-` | Firewall disabled |
| Egress — VPN app | `🔒` | `VPN+` | VPN app/tunnel active on this machine |
| Egress — gateway tunnel | `🛰️` | `GW+` | Traffic exits via the gateway VPN tunnel (egress config) |
| Egress — direct | `🏠` | `DIR` | Direct ISP exit, as expected (egress config) |
| Egress — leak | `🚨` | `LEAK` | At home but exiting via the home ISP — gateway tunnel down (egress config, red) |
| VPN (disconnected, no egress config) | `🔓` | `VPN-` | No local VPN detected |
| Antivirus (full) | `💉` | `AV+` | Intego or ClamAV present |
| Antivirus (OS only) | `🩹` | `AV△` | XProtect only — no full antivirus |
| Antivirus (none) | `🦠` | `AV-` | No antivirus protection detected |
| Network Security | `📡` | `NET+` | VPN routes detected |
| System Integrity (enabled) | `🔏` | `SIP+` | SIP enabled |
| System Integrity (disabled) | `⚠️` | `SIP-` | SIP disabled |
| Bitwarden (unlocked) | `🗝️` | `BW+` | Bitwarden unlocked |
| Bitwarden (locked) | `🔐` | `BW-` | Bitwarden locked |
| SSH Agent | `🔑` | `SSH+` | SSH keys loaded |
| AWS | `☁️` | `AWS+` | AWS profile active |
| Privacy | `🙈` | `PRIV+` | Privacy controls active |
| IP Reputation | `✅` | `REP0` | Clean abuse score |
| Stale cache | `⏳` | `STALE` | Shown data is older than `cache_expiry` |

## Performance

*   **Concurrent lookups:** Public IP is fetched from multiple services in parallel.
*   **Retries with backoff:** Transient network errors are retried with exponential backoff and jitter.
*   **Aggressive timeouts:** Short per-call timeouts prevent prompt stalls.
*   **Cache schema:** Local cache includes `schema_version` for safe invalidation on upgrades.

## Privacy

*   **IP masking:** IPv4/IPv6 are masked in the prompt output (last segment replaced).
*   **Redacted logs:** Logs avoid writing raw IPs in error messages.
*   **Optional AbuseIPDB:** You can disable checks by setting `"abuseipdb_enabled": false` in `ip_config.json`.

## Troubleshooting

### 🔧 **Common Issues**

*   **Firewall Detection:** 
    - Little Snitch: Ensure the application is running
    - pfctl: May require permissions on macOS
    - UFW: Ensure firewall is installed on Linux
*   **VPN Status:** 
    - CLI not available: Will fallback to GUI process detection
    - GUI not running: VPN segment will show as disconnected
    - Tunnel interfaces: Checks for utun, tun, tap interfaces
*   **Antivirus Detection:** 
    - Intego: Ensure the application is running
    - ClamAV: Install `clamav` package
    - XProtect: Built-in macOS protection
*   **Bitwarden CLI:** Install `bw` CLI tool and ensure you're logged in
*   **SSH Agent:** Ensure `SSH_AUTH_SOCK` environment variable is set
*   **API Keys:** Verify `ABUSEIPDB_API_KEY` environment variable is set correctly

### 🐛 **Technical Issues**

*   **Python Path:** Ensure the `command` path in `starship.toml` is correct and executable
*   **Stale Cache:** Delete `~/.cache/starship/prompt_data.json` if data seems outdated; it will be recreated
*   **Color Display:** Ensure your terminal supports ANSI color codes for text mode colors
*   **Permissions:** Some system checks may require elevated permissions
*   **Network Issues:** Check internet connectivity for IP and abuse score fetching

### 📝 **Debugging**

Enable logging in `ip_config.json`:

```json
{
  "logging": {
    "enabled": true,
    "level": "DEBUG",
    "log_file": "~/.cache/starship/ip_location.log"
  }
}
```

Check the log file for detailed error information.

## Contributing

Contributions are welcome! Please feel free to submit a pull request or open an issue.

## License

This project is licensed under the MIT License.

## Development

Run the test suite and the same lint rules CI enforces:

```bash
pip install pytest ruff
pytest -q
ruff check --select E9,F .
```

Tests cover the IP service parsers, IP masking, flag conversion, config validation/merging, the egress classifier (table-driven), the plain country-name location segment, and the deterministic geo-service priority. CI (`.github/workflows/ci.yml`) runs both on every push and pull request.

## Changelog

### December 2026

- **Location segment:** the country name only, as plain text — no globe, flag, city, background or animation. (Earlier iterations the same day had a rotating globe, a blinking name and a coloured badge; all replaced at the owner's request.) Country names are carried through from ip-api.com / ifconfig.co responses, with a fallback table for code-only services. Geo-service selection is now deterministic (fixed priority instead of first-response-wins) and the default cache expiry is 300 s with a 2-minute background refresh, so a VPN country switch shows up within a couple of minutes instead of up to ten.
- **XProtect detection:** fixed the SecureSubprocess xattr validator, which compared the `-l` flag against the allowed paths instead of the path itself — the XProtect check could never pass, so AV△ was unreachable.
- **Icons mode:** every indicator now has a unique icon (previously 🛡️, 🔒, 🔐 and 🚫 each meant two or three different things). Antivirus: 💉 full / 🩹 OS-only / 🦠 none; network security 📡; SIP 🔏; Bitwarden 🗝️/🔐; privacy 🙈; high abuse score 🔴.

- **Layout:** the status strip now sits on the powerline line, right-aligned via `$fill`; `right_format` removed (it rendered on the input line in Warp). `cmd_duration` and `battery` now actually appear; configuration blocks for modules that were never in the format string (`memory_usage`, `jobs`, `git_commit`, `git_state`, `package`, built-in `aws`) were removed.
- **Egress classification:** new optional `egress` config block — `VPN+` / `GW+` / `DIR` / `LEAK` instead of a purely app-based VPN check, so a dropped gateway tunnel is visible in the prompt.
- **Antivirus:** three honest states — `AV+` (full AV), `AV△` (XProtect only), `AV-` (none detected).
- **De-duplication:** the manager's NordVPN/SSH/Bitwarden checks now go through `SecurityChecker`/`SecureSubprocess` like every other check; fixed a missing `import sys` in `starship_network.py` that silently disabled the network-security (`NET+`) check.
- **Prompt path:** `prompt` is cache-only and never fetches; stale data is marked `STALE`. `ignore_timeout` replaced by a global `command_timeout = 1000`.
- **Housekeeping:** `ip_config.example.json` added; `ip_location.log` untracked and log/cache files gitignored; pytest suite (20 tests) and GitHub Actions CI added; this README corrected to match the actual repository.
