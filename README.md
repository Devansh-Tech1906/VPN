# Multi-Hop VPN & Tor Transparent Proxy Suite

A lightweight, zero-dependency Linux toolkit and web admin dashboard for managing and monitoring:

1. **Tor 3-Hop Relay (SOCKS5 & System-Wide Transparent Proxy)** — routes traffic across Tor's 3-hop network (`Entry Guard → Middle Relay → Exit Node`) with live circuit telemetry, exit country pinning, hop rotation (`SIGNAL NEWNYM`), and optional `iptables`/`ip6tables` transparent system-wide routing.
2. **WireGuard 3-Hop Multi-Hop Lab** — a local 5-namespace Linux network lab (`client → entry → relay → exit → target`) using real kernel WireGuard interfaces and policy routing (`ip rule add iif wg0 table 100`), plus config generators for deploying to 3 real VPS servers.
3. **Standalone Tor Test Script** — quick CLI verification of direct IP vs. Tor 3-hop exit IP.

---

## Architecture

```text
dashboard/
├── server.py               # Zero-dependency Python HTTP + SSE admin server (:8090)
├── start_dashboard.sh      # Launcher script
└── static/index.html       # Web UI (controls, live 3-hop monitor, activity feed)

wireguard-multihop/
├── generate_configs.sh     # Generates keys & configs for client/entry/relay/exit
├── test_lab.sh             # Local 5-namespace WireGuard 3-hop test lab
└── README.md               # WireGuard deployment guide

tor-test/
├── torrc                   # Standalone Tor config (SOCKS5 :9055)
└── test_tor.sh             # Quick CLI test comparing direct vs. Tor exit IP
```

### How System-Wide Tor Transparent Proxy Works

When enabled from the dashboard (requires `sudo`):

```text
Regular apps (TCP / DNS)
  └──> iptables / ip6tables (dedicated VPN_TOR_* chains)
         ├── DNS (port 53) ──> Tor DNSPort (:9053)
         └── TCP traffic   ──> Tor TransPort (:9040)
                                 └──> Entry Guard ──> Middle Relay ──> Exit Node ──> Internet
```

- Tor runs as `debian-tor` with its config/data in `/var/lib/vpn-dashboard-tor/`, so `iptables --uid-owner` exempts **only** Tor's own traffic (preventing loops while still routing regular apps).
- Local/LAN ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are bypassed so your LAN and the dashboard (`http://127.0.0.1:8090`) keep working.
- Non-DNS UDP, ICMP (`ping`), and outbound IPv6 are dropped while active to prevent IP leaks.
- Uses dedicated `VPN_TOR_NAT`, `VPN_TOR_FILTER`, and `VPN_TOR_V6` chains so toggling OFF (or stopping the server with `Ctrl+C`) restores normal routing without touching unrelated firewall rules.

---

## Prerequisites & Installation

Tested on **Kali Linux / Debian / Ubuntu**.

```bash
# 1. Install dependencies
sudo apt update
sudo apt install -y python3 tor wireguard-tools iptables iproute2 curl git

# 2. Clone the repository
git clone https://github.com/Devansh-Tech1906/VPN.git
cd VPN

# 3. Ensure scripts are executable
chmod +x dashboard/start_dashboard.sh tor-test/test_tor.sh \
         wireguard-multihop/generate_configs.sh wireguard-multihop/test_lab.sh

# 4. (Optional) Generate WireGuard configs for the 3-hop lab
#    Configs are gitignored because they contain private keys.
cd wireguard-multihop
./generate_configs.sh
cd ..
```

> **Note:** On Debian/Kali, the `tor` package creates the `debian-tor` user automatically. The dashboard uses it when running under `sudo` for system-wide transparent proxy mode.

---

## How to Start & Use

### 1. Web Admin Dashboard (Recommended)

**For System-Wide Tor Transparent Proxy + WireGuard Lab control (requires `sudo`):**
```bash
cd dashboard
sudo ./start_dashboard.sh
```

**For SOCKS5-only Tor control & monitoring (no root needed):**
```bash
cd dashboard
./start_dashboard.sh
```

Then open **http://127.0.0.1:8090** in your browser.

From the dashboard you can:
- **Turn ON / OFF** the Tor daemon (`SOCKS5 127.0.0.1:9055`, `ControlPort 127.0.0.1:9056`).
- **Enable / Disable System-Wide Proxy** (`TransPort :9040`, `DNSPort :9053`, `iptables`/`ip6tables` rules auto-activate at 100% bootstrap).
- **Pin an Exit Country** (`DE`, `NL`, `CH`, `US`, `GB`, `JP`, or `Auto`).
- **Rotate Hops** (`SIGNAL NEWNYM`) to build a fresh 3-hop circuit.
- **Check Public IPs** to compare your System IP vs. Tor SOCKS5 IP (`IsTor=true/false`).
- **Toggle the WireGuard 3-Hop Namespace Lab** (when running with `sudo`).
- **Monitor Live 3-Hop Circuits & Activity Feed** in real time via Server-Sent Events (`/api/stream`).

### 2. WireGuard 3-Hop Local Namespace Lab (Standalone)

```bash
cd wireguard-multihop
sudo ./test_lab.sh up     # Start 5 isolated namespaces (client, entry, relay, exit, target)
sudo ./test_lab.sh test   # Ping through all 3 hops & print exit IP + wg handshakes
sudo ./test_lab.sh down   # Tear down the lab
```

For real cloud VPS deployment instructions, see [`wireguard-multihop/README.md`](wireguard-multihop/README.md).

### 3. Standalone Tor Circuit Test (CLI)

```bash
cd tor-test
./test_tor.sh
```

Compares your direct IP with your Tor 3-hop exit IP over `127.0.0.1:9055` and stops Tor when finished.

---

## Limitations & Important Notes

- **TCP and DNS only (in Tor transparent mode):** Tor does not carry arbitrary UDP (e.g., HTTP/3 QUIC, gaming, voice/video calls, torrents) or ICMP (`ping`). Non-DNS UDP and IPv6 are blocked while transparent mode is active.
- **Services blocking Tor exits:** Some services (Google APIs, banking, CDNs/WAFs like Cloudflare) frequently block, rate-limit, or challenge shared Tor exit IPs with `403`s or CAPTCHAs. Turn **Disable** on when you need normal access to those services.
- **Not a Tor Browser replacement:** Transparent proxy hides your IP and DNS from sites and your ISP, but regular browsers can still expose identity via cookies, logins, or fingerprinting. Avoid running Tor Browser while system-wide transparent proxy is active (Tor-over-Tor adds latency and is not recommended).
- **Security & Git hygiene:** Never commit `wireguard-multihop/configs/` (private keys) or Tor runtime directories (`dashboard/tor-runtime/`, `tor-test/tor-data/`). All are already excluded in [`.gitignore`](.gitignore).
- **Authorized use only:** This project is intended for privacy, learning, networking research, and authorized security testing.

---

## License

For educational, privacy, and authorized testing use.
