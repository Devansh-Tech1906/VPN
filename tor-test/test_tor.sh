#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

mkdir -p tor-data
chmod 700 tor-data
rm -f tor-data/tor.log

echo "[1/3] Checking your direct IP..."
DIRECT_IP="$(curl -sS --max-time 5 https://ifconfig.me || echo "unavailable")"
echo "  Direct IP: ${DIRECT_IP}"

echo "[2/3] Starting Tor on 127.0.0.1:9055 (waiting for 100% bootstrap)..."
tor -f "${SCRIPT_DIR}/torrc" >/dev/null 2>&1 &
TOR_PID=$!

cleanup() {
  if kill -0 "${TOR_PID}" 2>/dev/null; then
    kill "${TOR_PID}"
    wait "${TOR_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

for _ in $(seq 1 45); do
  if [[ -f tor-data/tor.log ]] && grep -q "Bootstrapped 100%" tor-data/tor.log; then
    break
  fi
  sleep 1
done

if ! grep -q "Bootstrapped 100%" tor-data/tor.log 2>/dev/null; then
  echo "Tor failed to bootstrap in time. Check ${SCRIPT_DIR}/tor-data/tor.log" >&2
  exit 1
fi

echo "[3/3] Checking IP through Tor 3-hop circuit..."
TOR_RESP="$(curl -sS --max-time 15 --socks5-hostname 127.0.0.1:9055 https://check.torproject.org/api/ip)"
echo "  Tor check response: ${TOR_RESP}"
