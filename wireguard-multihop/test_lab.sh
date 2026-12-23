#!/usr/bin/env bash
set -euo pipefail

# Local 3-hop WireGuard test lab using Linux network namespaces (no cloud VPS needed).
# Topology:
#   wg_client -> wg_entry -> wg_relay -> wg_exit -> wg_target (198.51.100.10)
#
# Usage:
#   sudo ./test_lab.sh up
#   sudo ./test_lab.sh test
#   sudo ./test_lab.sh status
#   sudo ./test_lab.sh down

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF_DIR="${SCRIPT_DIR}/configs"

NAMESPACES=(wg_client wg_entry wg_relay wg_exit wg_target)

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "Please run as root (e.g. sudo $0 $*)" >&2
    exit 1
  fi
}

cleanup() {
  for ns in "${NAMESPACES[@]}"; do
    if ip netns list | grep -qw "${ns}"; then
      ip netns del "${ns}" || true
    fi
  done
}

ns_exec() {
  local ns="$1"
  shift
  ip netns exec "${ns}" "$@"
}

setup_wg_iface() {
  local ns="$1"
  local iface="$2"
  local conf="$3"
  local addr="$4"

  ns_exec "${ns}" ip link add dev "${iface}" type wireguard
  ns_exec "${ns}" ip addr add "${addr}" dev "${iface}"
  wg-quick strip "${conf}" | ns_exec "${ns}" wg setconf "${iface}" /dev/stdin
  ns_exec "${ns}" ip link set up dev "${iface}"
}

cmd_up() {
  require_root
  if [[ ! -f "${CONF_DIR}/client/wg0.conf" ]]; then
    echo "Configs not found. Generating default local lab configs..."
    "${SCRIPT_DIR}/generate_configs.sh"
  fi

  cleanup

  for ns in "${NAMESPACES[@]}"; do
    ip netns add "${ns}"
    ns_exec "${ns}" ip link set lo up
  done

  # Underlay veth pairs
  # 1. client <-> entry (10.0.1.0/24)
  ip link add veth_ce_c type veth peer name veth_ce_e
  ip link set veth_ce_c netns wg_client
  ip link set veth_ce_e netns wg_entry
  ns_exec wg_client ip addr add 10.0.1.2/24 dev veth_ce_c
  ns_exec wg_entry  ip addr add 10.0.1.1/24 dev veth_ce_e
  ns_exec wg_client ip link set veth_ce_c up
  ns_exec wg_entry  ip link set veth_ce_e up

  # 2. entry <-> relay (10.0.2.0/24)
  ip link add veth_er_e type veth peer name veth_er_r
  ip link set veth_er_e netns wg_entry
  ip link set veth_er_r netns wg_relay
  ns_exec wg_entry ip addr add 10.0.2.2/24 dev veth_er_e
  ns_exec wg_relay ip addr add 10.0.2.1/24 dev veth_er_r
  ns_exec wg_entry ip link set veth_er_e up
  ns_exec wg_relay ip link set veth_er_r up

  # 3. relay <-> exit (10.0.3.0/24)
  ip link add veth_rx_r type veth peer name veth_rx_x
  ip link set veth_rx_r netns wg_relay
  ip link set veth_rx_x netns wg_exit
  ns_exec wg_relay ip addr add 10.0.3.2/24 dev veth_rx_r
  ns_exec wg_exit  ip addr add 10.0.3.1/24 dev veth_rx_x
  ns_exec wg_relay ip link set veth_rx_r up
  ns_exec wg_exit  ip link set veth_rx_x up

  # 4. exit <-> target (198.51.100.0/24 - simulated Internet)
  ip link add veth_xt_x type veth peer name veth_xt_t
  ip link set veth_xt_x netns wg_exit
  ip link set veth_xt_t netns wg_target
  ns_exec wg_exit   ip addr add 198.51.100.1/24 dev veth_xt_x
  ns_exec wg_target ip addr add 198.51.100.10/24 dev veth_xt_t
  ns_exec wg_exit   ip link set veth_xt_x up
  ns_exec wg_target ip link set veth_xt_t up
  ns_exec wg_target ip route add default via 198.51.100.1

  # Enable IP forwarding on router hops
  for ns in wg_entry wg_relay wg_exit; do
    ns_exec "${ns}" sysctl -w net.ipv4.ip_forward=1 >/dev/null
  done

  # Bring up WireGuard interfaces using generated configs
  setup_wg_iface wg_client wg0 "${CONF_DIR}/client/wg0.conf" "10.10.1.2/24"
  setup_wg_iface wg_entry  wg0 "${CONF_DIR}/entry/wg0.conf"  "10.10.1.1/24"
  setup_wg_iface wg_entry  wg1 "${CONF_DIR}/entry/wg1.conf"  "10.10.2.1/24"
  setup_wg_iface wg_relay  wg0 "${CONF_DIR}/relay/wg0.conf"  "10.10.2.2/24"
  setup_wg_iface wg_relay  wg1 "${CONF_DIR}/relay/wg1.conf"  "10.10.3.1/24"
  setup_wg_iface wg_exit   wg0 "${CONF_DIR}/exit/wg0.conf"   "10.10.3.2/24"

  # Client routes: send target traffic through wg0, keep underlay to entry via veth
  ns_exec wg_client ip route add 10.0.1.1/32 dev veth_ce_c
  ns_exec wg_client ip route add 198.51.100.0/24 dev wg0

  # Entry policy routing: wg0 -> wg1 + NAT
  ns_exec wg_entry ip rule add iif wg0 table 100
  ns_exec wg_entry ip route add default dev wg1 table 100
  ns_exec wg_entry iptables -t nat -A POSTROUTING -o wg1 -j MASQUERADE

  # Relay policy routing: wg0 -> wg1 + NAT
  ns_exec wg_relay ip rule add iif wg0 table 100
  ns_exec wg_relay ip route add default dev wg1 table 100
  ns_exec wg_relay iptables -t nat -A POSTROUTING -o wg1 -j MASQUERADE

  # Exit NAT out to simulated Internet (veth_xt_x)
  ns_exec wg_exit iptables -t nat -A POSTROUTING -o veth_xt_x -j MASQUERADE

  echo "3-hop WireGuard lab is UP."
  echo "Run 'sudo $0 test' to verify end-to-end encrypted routing."
}

cmd_test() {
  require_root
  echo "[1/3] Pinging simulated target (198.51.100.10) from wg_client through 3 hops..."
  ns_exec wg_client ping -c 3 -W 2 198.51.100.10

  echo
  echo "[2/3] Checking HTTP source IP seen by target..."
  ns_exec wg_target python3 -c '
import http.server, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(f"Target saw client IP: {self.client_address[0]}\n".encode())
    def log_message(self, *args): pass
s = http.server.HTTPServer(("198.51.100.10", 18080), H)
s.handle_request()
' &
  local srv_pid=$!
  sleep 0.4
  ns_exec wg_client curl -sS --max-time 3 http://198.51.100.10:18080/ || true
  wait "${srv_pid}" 2>/dev/null || true

  echo
  echo "[3/3] WireGuard tunnel stats across all hops:"
  cmd_status
}

cmd_status() {
  require_root
  for ns in wg_client wg_entry wg_relay wg_exit; do
    echo "=== ${ns} ==="
    ns_exec "${ns}" wg show
  done
}

cmd_down() {
  require_root
  cleanup
  echo "3-hop WireGuard lab torn down."
}

case "${1:-}" in
  up)     cmd_up ;;
  test)   cmd_test ;;
  status) cmd_status ;;
  down)   cmd_down ;;
  *)
    echo "Usage: $0 {up|test|status|down}" >&2
    exit 1
    ;;
esac
