# 3-Hop WireGuard Multi-Hop VPN

Routes traffic across three independent WireGuard hops:

```text
client (10.10.1.2)
  └──[wg0]──> entry (10.10.1.1 / 10.10.2.1)
                └──[wg1]──> relay (10.10.2.2 / 10.10.3.1)
                              └──[wg1]──> exit (10.10.3.2) ──> Internet
```

Each intermediate hop (`entry`, `relay`) uses **Linux policy routing** (`ip rule add iif wg0 table 100`) so only traffic arriving from the previous tunnel is forwarded into the next tunnel—keeping host management/SSH traffic untouched.

---

## 1. Generate Keys & Configs

For local testing (default lab IPs):

```bash
./generate_configs.sh
```

For real cloud VPS deployment (3 servers in different countries):

```bash
ENTRY_IP=1.2.3.4 RELAY_IP=5.6.7.8 EXIT_IP=9.10.11.12 EXIT_IFACE=eth0 ./generate_configs.sh
```

Configs are written to `configs/{client,entry,relay,exit}/`.

---

## 2. Test Locally (100% Free, No VPS Required)

`test_lab.sh` spins up 5 isolated Linux network namespaces (`wg_client`, `wg_entry`, `wg_relay`, `wg_exit`, `wg_target`) with real kernel WireGuard interfaces:

```bash
sudo ./test_lab.sh up
sudo ./test_lab.sh test
sudo ./test_lab.sh down
```

`test` pings `198.51.100.10` through all 3 encrypted hops, checks the source IP seen by `wg_target` (which will be `198.51.100.1`, the exit node), and prints `wg show` handshakes/byte counters on every node.

---

## 3. Deploy to Real Servers

1. Copy `configs/exit/wg0.conf` to `/etc/wireguard/wg0.conf` on the Exit server, open UDP port `51822`, and run:
   ```bash
   sudo wg-quick up wg0
   ```
2. Copy `configs/relay/wg0.conf` and `wg1.conf` to `/etc/wireguard/` on the Relay server, open UDP port `51821`, and run:
   ```bash
   sudo wg-quick up wg0 && sudo wg-quick up wg1
   ```
3. Copy `configs/entry/wg0.conf` and `wg1.conf` to `/etc/wireguard/` on the Entry server, open UDP port `51820`, and run:
   ```bash
   sudo wg-quick up wg0 && sudo wg-quick up wg1
   ```
4. Copy `configs/client/wg0.conf` to `/etc/wireguard/wg0.conf` on your local machine and run:
   ```bash
   sudo wg-quick up wg0
   ```
