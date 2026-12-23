# Multi-Hop VPN Admin Dashboard

A lightweight, zero-dependency web admin panel and live hop monitor for your **Tor 3-hop relay** and **WireGuard 3-hop namespace lab**.

## Features
- **Admin On/Off Controls:** Start/stop Tor (`127.0.0.1:9055`) or the WireGuard 3-hop namespace lab.
- **System-Wide Tor Transparent Proxy (sudo):** Routes all outbound TCP & DNS through Tor (`TransPort :9040`, `DNSPort :9053`) using dedicated `iptables`/`ip6tables` chains (`VPN_TOR_*`), blocking non-DNS UDP and IPv6 leaks. Runs Tor as `debian-tor` under `/var/lib/vpn-dashboard-tor/`.
- **Exit Country Selector & Hop Rotation:** Pin a Tor exit country (e.g. `DE`, `NL`, `CH`, `US`, `GB`, `JP`) or click **Rotate Hops** (`SIGNAL NEWNYM`) to build a fresh 3-hop circuit.
- **Live 3-Hop Path Monitor:** Queries Tor's ControlPort (`127.0.0.1:9056`) in real time to display the active `Entry Guard -> Middle Relay -> Exit Node` (nickname, IP, country) and RX/TX traffic.
- **Live Updating Feed:** Real-time Server-Sent Events (`/api/stream`) stream bootstrap progress, circuit changes, IP checks, and admin actions.

## Run

For **Tor control & monitoring** (no root needed):
```bash
cd /home/kali/Documents/VPN/dashboard
./start_dashboard.sh
```

To also **toggle the WireGuard namespace lab** from the web UI:
```bash
sudo ./start_dashboard.sh
```

Then open **http://127.0.0.1:8090** in your browser.
