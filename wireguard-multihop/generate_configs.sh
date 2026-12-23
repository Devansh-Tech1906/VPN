#!/usr/bin/env bash
set -euo pipefail

# Generates keys and WireGuard configs for a 3-hop chain:
#   client -> entry -> relay -> exit -> Internet
#
# Override endpoints for real VPS deployment, e.g.:
#   ENTRY_IP=1.2.3.4 RELAY_IP=5.6.7.8 EXIT_IP=9.10.11.12 EXIT_IFACE=eth0 ./generate_configs.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/configs"

ENTRY_IP="${ENTRY_IP:-10.0.1.1}"
RELAY_IP="${RELAY_IP:-10.0.2.1}"
EXIT_IP="${EXIT_IP:-10.0.3.1}"
EXIT_IFACE="${EXIT_IFACE:-eth0}"

ENTRY_PORT="${ENTRY_PORT:-51820}"
RELAY_PORT="${RELAY_PORT:-51821}"
EXIT_PORT="${EXIT_PORT:-51822}"

if ! command -v wg >/dev/null 2>&1; then
  echo "Error: 'wg' command not found. Install wireguard-tools first." >&2
  exit 1
fi

umask 077
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"/{client,entry,relay,exit}

gen_keypair() {
  local priv pub
  priv="$(wg genkey)"
  pub="$(printf '%s' "${priv}" | wg pubkey)"
  printf '%s\n%s\n' "${priv}" "${pub}"
}

read -r CLIENT_PRIV CLIENT_PUB < <(gen_keypair | paste -sd ' ')
read -r ENTRY_IN_PRIV ENTRY_IN_PUB < <(gen_keypair | paste -sd ' ')
read -r ENTRY_OUT_PRIV ENTRY_OUT_PUB < <(gen_keypair | paste -sd ' ')
read -r RELAY_IN_PRIV RELAY_IN_PUB < <(gen_keypair | paste -sd ' ')
read -r RELAY_OUT_PRIV RELAY_OUT_PUB < <(gen_keypair | paste -sd ' ')
read -r EXIT_PRIV EXIT_PUB < <(gen_keypair | paste -sd ' ')

# 1. Client (wg0)
cat > "${OUT_DIR}/client/wg0.conf" <<EOF
[Interface]
PrivateKey = ${CLIENT_PRIV}
Address = 10.10.1.2/24
DNS = 1.1.1.1

[Peer]
PublicKey = ${ENTRY_IN_PUB}
Endpoint = ${ENTRY_IP}:${ENTRY_PORT}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF

# 2. Entry Node: wg0 (from client) + wg1 (to relay)
cat > "${OUT_DIR}/entry/wg0.conf" <<EOF
[Interface]
PrivateKey = ${ENTRY_IN_PRIV}
Address = 10.10.1.1/24
ListenPort = ${ENTRY_PORT}

[Peer]
PublicKey = ${CLIENT_PUB}
AllowedIPs = 10.10.1.2/32
EOF

cat > "${OUT_DIR}/entry/wg1.conf" <<EOF
[Interface]
PrivateKey = ${ENTRY_OUT_PRIV}
Address = 10.10.2.1/24
Table = off

# Route only traffic arriving from wg0 into wg1, and NAT it to entry's wg1 IP
PostUp = sysctl -w net.ipv4.ip_forward=1 >/dev/null
PostUp = ip rule add iif wg0 table 100
PostUp = ip route add default dev wg1 table 100
PostUp = iptables -t nat -A POSTROUTING -o wg1 -j MASQUERADE

PostDown = iptables -t nat -D POSTROUTING -o wg1 -j MASQUERADE || true
PostDown = ip route del default dev wg1 table 100 || true
PostDown = ip rule del iif wg0 table 100 || true

[Peer]
PublicKey = ${RELAY_IN_PUB}
Endpoint = ${RELAY_IP}:${RELAY_PORT}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF

# 3. Relay Node: wg0 (from entry) + wg1 (to exit)
cat > "${OUT_DIR}/relay/wg0.conf" <<EOF
[Interface]
PrivateKey = ${RELAY_IN_PRIV}
Address = 10.10.2.2/24
ListenPort = ${RELAY_PORT}

[Peer]
PublicKey = ${ENTRY_OUT_PUB}
AllowedIPs = 10.10.2.1/32
EOF

cat > "${OUT_DIR}/relay/wg1.conf" <<EOF
[Interface]
PrivateKey = ${RELAY_OUT_PRIV}
Address = 10.10.3.1/24
Table = off

# Route only traffic arriving from wg0 into wg1, and NAT it to relay's wg1 IP
PostUp = sysctl -w net.ipv4.ip_forward=1 >/dev/null
PostUp = ip rule add iif wg0 table 100
PostUp = ip route add default dev wg1 table 100
PostUp = iptables -t nat -A POSTROUTING -o wg1 -j MASQUERADE

PostDown = iptables -t nat -D POSTROUTING -o wg1 -j MASQUERADE || true
PostDown = ip route del default dev wg1 table 100 || true
PostDown = ip rule del iif wg0 table 100 || true

[Peer]
PublicKey = ${EXIT_PUB}
Endpoint = ${EXIT_IP}:${EXIT_PORT}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF

# 4. Exit Node: wg0 (from relay) -> Internet
cat > "${OUT_DIR}/exit/wg0.conf" <<EOF
[Interface]
PrivateKey = ${EXIT_PRIV}
Address = 10.10.3.2/24
ListenPort = ${EXIT_PORT}

PostUp = sysctl -w net.ipv4.ip_forward=1 >/dev/null
PostUp = iptables -t nat -A POSTROUTING -o ${EXIT_IFACE} -j MASQUERADE

PostDown = iptables -t nat -D POSTROUTING -o ${EXIT_IFACE} -j MASQUERADE || true

[Peer]
PublicKey = ${RELAY_OUT_PUB}
AllowedIPs = 10.10.3.1/32
EOF

echo "Generated 3-hop WireGuard configs in: ${OUT_DIR}"
echo "  ENTRY_IP=${ENTRY_IP}:${ENTRY_PORT}"
echo "  RELAY_IP=${RELAY_IP}:${RELAY_PORT}"
echo "  EXIT_IP=${EXIT_IP}:${EXIT_PORT} (egress iface: ${EXIT_IFACE})"
