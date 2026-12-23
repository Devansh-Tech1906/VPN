#!/usr/bin/env python3
"""Multi-Hop VPN Admin & Live Hop Monitor Server (zero external dependencies)."""

from __future__ import annotations

import collections
import datetime as dt
import http.server
import json
import os
import pwd
import queue
import re
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
VPN_ROOT = BASE_DIR.parent
STATIC_DIR = BASE_DIR / "static"
TOR_RUNTIME = BASE_DIR / "tor-runtime"
TOR_DATA_USER = TOR_RUNTIME / "data"
TORRC_USER = TOR_RUNTIME / "torrc"
TOR_SYS_DIR = Path("/var/lib/vpn-dashboard-tor")
TOR_DATA_TRANS = TOR_SYS_DIR / "data"
TORRC_TRANS = TOR_SYS_DIR / "torrc"
TORRC_PATH = TORRC_USER
WG_LAB_SCRIPT = VPN_ROOT / "wireguard-multihop" / "test_lab.sh"

SOCKS_PORT = 9055
CONTROL_PORT = 9056
TRANS_PORT = 9040
DNS_PORT = 9053
TOR_NAT_CHAIN = "VPN_TOR_NAT"
TOR_FILTER_CHAIN = "VPN_TOR_FILTER"
TOR_V6_CHAIN = "VPN_TOR_V6"
HOST = os.environ.get("DASHBOARD_HOST", "127.0.0.1")
PORT = int(os.environ.get("DASHBOARD_PORT", "8090"))


class FeedBus:
    """Thread-safe event log and SSE subscriber broadcaster."""

    def __init__(self, maxlen: int = 120) -> None:
        self._lock = threading.Lock()
        self._history: collections.deque[dict[str, Any]] = collections.deque(maxlen=maxlen)
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []

    def emit(self, level: str, source: str, message: str) -> None:
        entry = {
            "ts": dt.datetime.now().strftime("%H:%M:%S"),
            "level": level,
            "source": source,
            "message": message,
        }
        with self._lock:
            self._history.append(entry)
            dead: list[queue.Queue[dict[str, Any]]] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(entry)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._subscribers.remove(q)

    def history(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=200)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)


FEED = FeedBus()


class TorController:
    """Manages standalone Tor process, optional system-wide transparent proxy, and ControlPort."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self.exit_country: str = "auto"
        self._last_log_line = 0
        self._last_circuit_sig = ""
        self._tor_data = TOR_DATA_USER
        self._tor_log = TOR_DATA_USER / "tor.log"
        self._torrc_path = TORRC_USER
        self._tor_uid: int | None = None
        self._tor_gid: int | None = None
        self._tor_user: str = "current"
        self._transparent_requested = False
        self._transparent_active = False

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _can_transparent(self) -> bool:
        if os.geteuid() == 0:
            return True
        res = subprocess.run(["sudo", "-n", "true"], capture_output=True, text=True)
        return res.returncode == 0

    def _resolve_tor_identity(self) -> tuple[Path, int | None, int | None, str]:
        """Pick data directory and UID/GID so Tor never fails on root vs user ownership."""
        if os.geteuid() == 0:
            # Prefer debian-tor so iptables --uid-owner exempts ONLY Tor, not the user's apps.
            for candidate in ("debian-tor", "tor"):
                try:
                    pw = pwd.getpwnam(candidate)
                    return TOR_DATA_TRANS, pw.pw_uid, pw.pw_gid, candidate
                except KeyError:
                    continue
            return TOR_DATA_TRANS, 0, 0, "root"
        return TOR_DATA_USER, None, None, os.environ.get("USER", "current")

    def _prepare_data_dir(self, data_dir: Path, uid: int | None, gid: int | None) -> None:
        data_dir.parent.mkdir(parents=True, exist_ok=True)
        if os.geteuid() == 0:
            os.chmod(data_dir.parent, 0o755)
            if uid is not None and gid is not None:
                os.chown(data_dir.parent, uid, gid)
        data_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(data_dir, 0o700)
        if os.geteuid() == 0 and uid is not None and gid is not None:
            for root, dirs, files in os.walk(data_dir):
                os.chown(root, uid, gid)
                for d in dirs:
                    os.chown(os.path.join(root, d), uid, gid)
                for f in files:
                    os.chown(os.path.join(root, f), uid, gid)
            os.chown(data_dir, uid, gid)

    def _write_torrc(self, torrc_path: Path, exit_country: str, data_dir: Path, log_path: Path, transparent: bool) -> None:
        lines = [
            f"SocksPort 127.0.0.1:{SOCKS_PORT}",
            f"ControlPort 127.0.0.1:{CONTROL_PORT}",
            "CookieAuthentication 1",
            f"DataDirectory {data_dir}",
            f"Log notice file {log_path}",
        ]
        if transparent:
            lines.extend([
                "VirtualAddrNetworkIPv4 10.192.0.0/10",
                "AutomapHostsOnResolve 1",
                f"TransPort 127.0.0.1:{TRANS_PORT}",
                f"DNSPort 127.0.0.1:{DNS_PORT}",
            ])
        if exit_country and exit_country != "auto":
            cc = re.sub(r"[^a-zA-Z]", "", exit_country).lower()[:2]
            if cc:
                lines.append(f"ExitNodes {{{cc}}}")
                lines.append("StrictNodes 1")
        torrc_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        if os.geteuid() == 0:
            os.chmod(torrc_path, 0o644)

    def _run_ipt(self, cmd: list[str], check: bool = False) -> subprocess.CompletedProcess[str]:
        if os.geteuid() != 0:
            cmd = ["sudo", "-n"] + cmd
        return subprocess.run(cmd, capture_output=True, text=True, check=check)

    def _remove_firewall_rules(self) -> None:
        # Unhook and remove only our dedicated chains so system firewall rules stay untouched.
        for tool, table, chain in [
            ("iptables", "nat", TOR_NAT_CHAIN),
            ("iptables", "filter", TOR_FILTER_CHAIN),
            ("ip6tables", "filter", TOR_V6_CHAIN),
        ]:
            while self._run_ipt([tool, "-t", table, "-D", "OUTPUT", "-j", chain]).returncode == 0:
                pass
            self._run_ipt([tool, "-t", table, "-F", chain])
            self._run_ipt([tool, "-t", table, "-X", chain])
        self._transparent_active = False

    def _apply_firewall_rules(self) -> tuple[bool, str]:
        if self._tor_uid is None:
            return False, "Cannot determine Tor UID for iptables exemption."
        tor_uid = str(self._tor_uid)
        self._remove_firewall_rules()
        try:
            # IPv4 NAT chain: redirect DNS + TCP to Tor, skipping Tor itself and local/LAN ranges.
            self._run_ipt(["iptables", "-t", "nat", "-N", TOR_NAT_CHAIN], check=True)
            nat_rules = [
                ["-d", "10.192.0.0/10", "-p", "tcp", "-m", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", str(TRANS_PORT)],
                ["-m", "owner", "--uid-owner", tor_uid, "-j", "RETURN"],
                ["-d", "127.0.0.0/8", "-j", "RETURN"],
                ["-d", "10.0.0.0/8", "-j", "RETURN"],
                ["-d", "172.16.0.0/12", "-j", "RETURN"],
                ["-d", "192.168.0.0/16", "-j", "RETURN"],
                ["-d", "169.254.0.0/16", "-j", "RETURN"],
                ["-d", "0.0.0.0/8", "-j", "RETURN"],
                ["-d", "100.64.0.0/10", "-j", "RETURN"],
                ["-d", "224.0.0.0/4", "-j", "RETURN"],
                ["-d", "240.0.0.0/4", "-j", "RETURN"],
                ["-p", "udp", "-m", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", str(DNS_PORT)],
                ["-p", "tcp", "-m", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", str(TRANS_PORT)],
                ["-p", "tcp", "-m", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", str(TRANS_PORT)],
            ]
            for r in nat_rules:
                self._run_ipt(["iptables", "-t", "nat", "-A", TOR_NAT_CHAIN] + r, check=True)
            self._run_ipt(["iptables", "-t", "nat", "-I", "OUTPUT", "1", "-j", TOR_NAT_CHAIN], check=True)

            # IPv4 filter chain: block non-DNS UDP / ICMP leaks outside Tor.
            self._run_ipt(["iptables", "-t", "filter", "-N", TOR_FILTER_CHAIN], check=True)
            filter_rules = [
                ["-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
                ["-o", "lo", "-j", "ACCEPT"],
                ["-m", "owner", "--uid-owner", tor_uid, "-j", "ACCEPT"],
                ["-d", "127.0.0.0/8", "-j", "ACCEPT"],
                ["-d", "10.0.0.0/8", "-j", "ACCEPT"],
                ["-d", "172.16.0.0/12", "-j", "ACCEPT"],
                ["-d", "192.168.0.0/16", "-j", "ACCEPT"],
                ["-d", "169.254.0.0/16", "-j", "ACCEPT"],
                ["-j", "DROP"],
            ]
            for r in filter_rules:
                self._run_ipt(["iptables", "-t", "filter", "-A", TOR_FILTER_CHAIN] + r, check=True)
            self._run_ipt(["iptables", "-t", "filter", "-I", "OUTPUT", "1", "-j", TOR_FILTER_CHAIN], check=True)

            # IPv6 filter chain: block IPv6 outbound leaks while transparent Tor is active.
            self._run_ipt(["ip6tables", "-t", "filter", "-N", TOR_V6_CHAIN], check=True)
            for r in [
                ["-o", "lo", "-j", "ACCEPT"],
                ["-m", "owner", "--uid-owner", tor_uid, "-j", "ACCEPT"],
                ["-j", "DROP"],
            ]:
                self._run_ipt(["ip6tables", "-t", "filter", "-A", TOR_V6_CHAIN] + r, check=True)
            self._run_ipt(["ip6tables", "-t", "filter", "-I", "OUTPUT", "1", "-j", TOR_V6_CHAIN], check=True)
        except subprocess.CalledProcessError as exc:
            self._remove_firewall_rules()
            err = (exc.stderr or exc.stdout or str(exc)).strip()
            return False, f"Failed to apply iptables rules: {err}"

        self._transparent_active = True
        return True, "System-wide transparent proxy active."

    def start(self, exit_country: str = "auto", transparent: bool = False) -> tuple[bool, str]:
        with self._lock:
            if transparent and not self._can_transparent():
                msg = "Root required for system-wide iptables rules. Launch with: sudo ./start_dashboard.sh"
                FEED.emit("err", "tor", msg)
                return False, msg
            if self.is_running():
                if transparent and not self._transparent_requested:
                    self._transparent_requested = True
                    FEED.emit("info", "tor", "Restarting Tor with TransPort/DNSPort for system-wide mode...")
                    self._stop_locked(keep_transparent_flag=True)
                else:
                    return True, "Tor is already running."

            self.exit_country = exit_country or "auto"
            self._transparent_requested = bool(transparent)
            data_dir, uid, gid, user_name = self._resolve_tor_identity()
            self._tor_data = data_dir
            self._tor_log = data_dir / "tor.log"
            self._torrc_path = TORRC_TRANS if os.geteuid() == 0 else TORRC_USER
            self._tor_uid = uid if uid is not None else os.geteuid()
            self._tor_gid = gid if gid is not None else os.getegid()
            self._tor_user = user_name
            self._prepare_data_dir(data_dir, uid, gid)
            self._write_torrc(self._torrc_path, self.exit_country, data_dir, self._tor_log, self._transparent_requested)

            if self._tor_log.exists():
                self._tor_log.unlink()
            self._last_log_line = 0
            self._last_circuit_sig = ""

            popen_kwargs: dict[str, Any] = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "text": True,
            }
            if os.geteuid() == 0 and uid is not None and uid != 0:
                popen_kwargs["user"] = uid
                popen_kwargs["group"] = gid

            try:
                self._proc = subprocess.Popen(["tor", "-f", str(self._torrc_path)], **popen_kwargs)
            except FileNotFoundError:
                self._transparent_requested = False
                return False, "'tor' binary not found on PATH."

            # Catch immediate startup errors (ownership, port conflict, bad config).
            time.sleep(0.5)
            if self._proc.poll() is not None:
                stdout_out, stderr_out = self._proc.communicate(timeout=2)
                self._proc = None
                self._transparent_requested = False
                combined = "\n".join(filter(None, [stderr_out, stdout_out]))
                if self._tor_log.exists():
                    try:
                        combined += "\n" + self._tor_log.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        pass
                err_lines = [l.strip() for l in combined.splitlines() if l.strip()]
                warn_lines = [l for l in err_lines if "[warn]" in l or "[err]" in l]
                shown = warn_lines if warn_lines else err_lines[-3:]
                detail = " | ".join(shown) if shown else "Tor exited immediately."
                FEED.emit("err", "tor", f"Tor failed to start: {detail}")
                return False, detail

            mode = "system-wide" if self._transparent_requested else f"SOCKS5 :{SOCKS_PORT}"
            FEED.emit("info", "tor", f"Started Tor as {self._tor_user} ({mode}, Exit={self.exit_country})")
            return True, "Tor starting..."

    def _stop_locked(self, keep_transparent_flag: bool = False) -> None:
        if self._transparent_active or (not keep_transparent_flag and self._can_transparent()):
            if self._transparent_active:
                self._remove_firewall_rules()
                FEED.emit("warn", "tor", "Removed system-wide iptables rules (direct routing restored).")
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None
        self._last_circuit_sig = ""
        if not keep_transparent_flag:
            self._transparent_requested = False

    def stop(self) -> tuple[bool, str]:
        with self._lock:
            was_running = self.is_running()
            was_trans = self._transparent_active
            self._stop_locked(keep_transparent_flag=False)
            if not was_running and not was_trans:
                return True, "Tor is already stopped."
            FEED.emit("warn", "tor", "Stopped Tor daemon.")
            return True, "Tor stopped."

    def enable_transparent(self, exit_country: str = "auto") -> tuple[bool, str]:
        if not self._can_transparent():
            msg = "Root required for system-wide iptables rules. Launch with: sudo ./start_dashboard.sh"
            FEED.emit("err", "tor", msg)
            return False, msg
        ok, msg = self.start(exit_country=exit_country, transparent=True)
        if not ok:
            return False, msg
        # Rules activate automatically once bootstrap reaches 100% (inside status()).
        if self._read_bootstrap() >= 100 and not self._transparent_active:
            with self._lock:
                ok_fw, msg_fw = self._apply_firewall_rules()
                if ok_fw:
                    FEED.emit("ok", "tor", f"System-wide transparent proxy ENABLED (TransPort :{TRANS_PORT}, DNSPort :{DNS_PORT}).")
                else:
                    FEED.emit("err", "tor", msg_fw)
                return ok_fw, msg_fw
        FEED.emit("info", "tor", "System-wide proxy armed — will enable iptables rules at 100% bootstrap.")
        return True, "Waiting for Tor bootstrap to activate iptables rules."

    def disable_transparent(self) -> tuple[bool, str]:
        with self._lock:
            self._transparent_requested = False
            if self._transparent_active:
                self._remove_firewall_rules()
                FEED.emit("warn", "tor", "System-wide transparent proxy DISABLED (direct routing restored).")
                return True, "System-wide proxy disabled."
            return True, "System-wide proxy was not active."

    def _control_cmd(self, commands: list[str]) -> list[str]:
        cookie_path = self._tor_data / "control_auth_cookie"
        if not cookie_path.exists():
            return []
        cookie_hex = cookie_path.read_bytes().hex()
        with socket.create_connection(("127.0.0.1", CONTROL_PORT), timeout=2.0) as sock:
            f = sock.makefile("rw", encoding="utf-8", errors="replace", newline="\r\n")

            def send_and_read(cmd: str) -> list[str]:
                f.write(cmd + "\r\n")
                f.flush()
                out: list[str] = []
                while True:
                    line = f.readline()
                    if not line:
                        break
                    line = line.rstrip("\r\n")
                    out.append(line)
                    if len(line) >= 4 and line[:3].isdigit() and line[3] == " ":
                        break
                return out

            auth_resp = send_and_read(f"AUTHENTICATE {cookie_hex}")
            if not auth_resp or not auth_resp[0].startswith("250"):
                return []
            results: list[str] = []
            for cmd in commands:
                results.extend(send_and_read(cmd))
            send_and_read("QUIT")
            return results

    def new_circuit(self) -> tuple[bool, str]:
        if not self.is_running():
            return False, "Tor is not running."
        resp = self._control_cmd(["SIGNAL NEWNYM"])
        if any(line.startswith("250") for line in resp):
            FEED.emit("info", "tor", "Requested new 3-hop circuit (SIGNAL NEWNYM).")
            return True, "New circuit requested."
        return False, "ControlPort not ready yet (still bootstrapping)."

    def _read_bootstrap(self) -> int:
        if not self._tor_log.exists():
            return 0
        try:
            matches = re.findall(r"Bootstrapped (\d+)%", self._tor_log.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            return 0
        return int(matches[-1]) if matches else 0

    def poll_logs(self) -> None:
        if not self.is_running() or not self._tor_log.exists():
            return
        try:
            lines = self._tor_log.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        if len(lines) <= self._last_log_line:
            return
        for line in lines[self._last_log_line :]:
            if "Bootstrapped " in line:
                m = re.search(r"Bootstrapped \d+%.*", line)
                if m:
                    FEED.emit("info", "tor", m.group(0))
        self._last_log_line = len(lines)

    def _relay_details(self, fp: str, nick: str) -> dict[str, str]:
        info = {"fingerprint": fp, "nickname": nick or fp[:8], "ip": "unknown", "country": "??"}
        ns_lines = self._control_cmd([f"GETINFO ns/id/{fp}"])
        for line in ns_lines:
            if line.startswith("r "):
                parts = line.split()
                if len(parts) >= 7:
                    info["ip"] = parts[6]
                    break
        if info["ip"] != "unknown":
            cc_lines = self._control_cmd([f"GETINFO ip-to-country/{info['ip']}"])
            for line in cc_lines:
                if line.startswith("ip-to-country/"):
                    info["country"] = line.split("=", 1)[1].strip().upper()
                    break
        return info

    def status(self) -> dict[str, Any]:
        self.poll_logs()
        running = self.is_running()
        bootstrap = self._read_bootstrap() if running else 0

        if running and self._transparent_requested and not self._transparent_active and bootstrap >= 100:
            with self._lock:
                if self._transparent_requested and not self._transparent_active:
                    ok_fw, msg_fw = self._apply_firewall_rules()
                    if ok_fw:
                        FEED.emit("ok", "tor", f"System-wide transparent proxy ENABLED (TransPort :{TRANS_PORT}, DNSPort :{DNS_PORT}).")
                    else:
                        self._transparent_requested = False
                        FEED.emit("err", "tor", msg_fw)

        hops: list[dict[str, str]] = []
        traffic = {"read_bytes": 0, "written_bytes": 0}
        circuit_id = None

        if running and bootstrap >= 80:
            lines = self._control_cmd(
                ["GETINFO circuit-status", "GETINFO traffic/read", "GETINFO traffic/written"]
            )
            for line in lines:
                if line.startswith("traffic/read="):
                    traffic["read_bytes"] = int(line.split("=", 1)[1] or 0)
                elif line.startswith("traffic/written="):
                    traffic["written_bytes"] = int(line.split("=", 1)[1] or 0)

            for line in lines:
                # Example: 5 BUILT $FP1~Nick1,$FP2~Nick2,$FP3~Nick3 BUILD_FLAGS=... PURPOSE=GENERAL
                if " BUILT " in line and "PURPOSE=GENERAL" in line:
                    parts = line.split()
                    if len(parts) >= 3:
                        raw_hops = parts[2].split(",")
                        if len(raw_hops) >= 3:
                            circuit_id = parts[0]
                            for idx, raw in enumerate(raw_hops[:3]):
                                fp_nick = raw.lstrip("$")
                                if "~" in fp_nick:
                                    fp, nick = fp_nick.split("~", 1)
                                elif "=" in fp_nick:
                                    fp, nick = fp_nick.split("=", 1)
                                else:
                                    fp, nick = fp_nick, fp_nick[:8]
                                detail = self._relay_details(fp, nick)
                                detail["role"] = ["Entry Guard", "Middle Relay", "Exit Node"][idx]
                                hops.append(detail)
                            break

            if hops:
                sig = "->".join(f"{h['nickname']}({h['ip']})" for h in hops)
                if sig != self._last_circuit_sig:
                    self._last_circuit_sig = sig
                    FEED.emit("ok", "circuit", f"Active 3-hop path: {sig}")

        return {
            "running": running,
            "bootstrap": bootstrap,
            "exit_country": self.exit_country,
            "socks_port": SOCKS_PORT,
            "trans_port": TRANS_PORT,
            "dns_port": DNS_PORT,
            "transparent_requested": self._transparent_requested,
            "transparent_active": self._transparent_active,
            "can_transparent": self._can_transparent(),
            "tor_user": self._tor_user,
            "circuit_id": circuit_id,
            "hops": hops,
            "traffic": traffic,
        }


class WireGuardController:
    """Controls and inspects the local 3-hop WireGuard namespace lab."""

    def _can_sudo(self) -> bool:
        if os.geteuid() == 0:
            return True
        res = subprocess.run(["sudo", "-n", "true"], capture_output=True, text=True)
        return res.returncode == 0

    def _run_lab(self, action: str) -> tuple[bool, str]:
        if not WG_LAB_SCRIPT.exists():
            return False, f"Lab script missing: {WG_LAB_SCRIPT}"
        cmd = [str(WG_LAB_SCRIPT), action]
        if os.geteuid() != 0:
            if not self._can_sudo():
                return False, "Root required for network namespaces. Launch dashboard with sudo."
            cmd = ["sudo", "-n"] + cmd
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if res.returncode != 0:
            msg = (res.stderr or res.stdout or "Unknown error").strip()
            return False, msg
        return True, (res.stdout or "OK").strip()

    def start(self) -> tuple[bool, str]:
        ok, msg = self._run_lab("up")
        FEED.emit("ok" if ok else "err", "wireguard", f"Lab UP: {msg.splitlines()[0] if msg else ok}")
        return ok, msg

    def stop(self) -> tuple[bool, str]:
        ok, msg = self._run_lab("down")
        FEED.emit("warn" if ok else "err", "wireguard", f"Lab DOWN: {msg}")
        return ok, msg

    def status(self) -> dict[str, Any]:
        ns_list = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True)
        active_ns = [n.split()[0] for n in ns_list.stdout.splitlines() if n.strip()]
        running = "wg_client" in active_ns and "wg_exit" in active_ns
        hops: list[dict[str, str]] = []
        if running and self._can_sudo():
            prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
            for ns, role in [
                ("wg_client", "Client (10.10.1.2)"),
                ("wg_entry", "Entry Hop (10.10.1.1 -> 10.10.2.1)"),
                ("wg_relay", "Relay Hop (10.10.2.2 -> 10.10.3.1)"),
                ("wg_exit", "Exit Hop (10.10.3.2)"),
            ]:
                out = subprocess.run(prefix + ["ip", "netns", "exec", ns, "wg", "show"], capture_output=True, text=True)
                rx_tx = re.findall(r"transfer:\s*(.+)", out.stdout)
                hops.append({"role": role, "ns": ns, "transfer": rx_tx[0] if rx_tx else "idle"})
        return {
            "running": running,
            "can_control": self._can_sudo(),
            "hops": hops,
        }


TOR = TorController()
WG = WireGuardController()


def check_ips() -> dict[str, Any]:
    direct = "unavailable"
    direct_is_tor = False
    tor_ip = None
    is_tor = False

    r1 = subprocess.run(
        ["curl", "-sS", "--max-time", "8", "https://check.torproject.org/api/ip"],
        capture_output=True,
        text=True,
    )
    if r1.returncode == 0 and r1.stdout.strip():
        try:
            parsed = json.loads(r1.stdout)
            direct = parsed.get("IP") or direct
            direct_is_tor = bool(parsed.get("IsTor"))
        except json.JSONDecodeError:
            direct = r1.stdout.strip()
    else:
        r_fb = subprocess.run(["curl", "-sS", "--max-time", "5", "https://ifconfig.me"], capture_output=True, text=True)
        if r_fb.returncode == 0 and r_fb.stdout.strip():
            direct = r_fb.stdout.strip()

    if TOR.is_running():
        r2 = subprocess.run(
            ["curl", "-sS", "--max-time", "12", "--socks5-hostname", f"127.0.0.1:{SOCKS_PORT}", "https://check.torproject.org/api/ip"],
            capture_output=True,
            text=True,
        )
        if r2.returncode == 0 and r2.stdout.strip():
            try:
                parsed = json.loads(r2.stdout)
                tor_ip = parsed.get("IP")
                is_tor = bool(parsed.get("IsTor"))
            except json.JSONDecodeError:
                pass

    FEED.emit(
        "info",
        "ip-check",
        f"System={direct} (IsTor={direct_is_tor}) | SOCKS5={tor_ip or 'offline'} (IsTor={is_tor})",
    )
    return {
        "direct_ip": direct,
        "direct_is_tor": direct_is_tor,
        "tor_ip": tor_ip,
        "is_tor": is_tor,
    }


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return  # Keep terminal clean

    def _send_json(self, code: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        if self.path == "/" or self.path == "/index.html":
            index_file = STATIC_DIR / "index.html"
            data = index_file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if self.path == "/api/status":
            self._send_json(200, {"tor": TOR.status(), "wireguard": WG.status(), "feed": FEED.history()})
            return

        if self.path == "/api/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            q = FEED.subscribe()
            try:
                while True:
                    # Drain any queued feed events
                    events: list[dict[str, Any]] = []
                    while not q.empty():
                        events.append(q.get_nowait())
                    snapshot = {
                        "tor": TOR.status(),
                        "wireguard": WG.status(),
                        "events": events,
                    }
                    msg = f"data: {json.dumps(snapshot)}\n\n".encode("utf-8")
                    self.wfile.write(msg)
                    self.wfile.flush()
                    time.sleep(1.5)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                FEED.unsubscribe(q)
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        body = self._read_json()

        if self.path == "/api/tor/start":
            ok, msg = TOR.start(str(body.get("exit_country", "auto")))
            self._send_json(200 if ok else 500, {"ok": ok, "message": msg})
            return

        if self.path == "/api/tor/stop":
            ok, msg = TOR.stop()
            self._send_json(200 if ok else 500, {"ok": ok, "message": msg})
            return

        if self.path == "/api/tor/newnym":
            ok, msg = TOR.new_circuit()
            self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
            return

        if self.path == "/api/tor/transparent/enable":
            ok, msg = TOR.enable_transparent(str(body.get("exit_country", "auto")))
            self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
            return

        if self.path == "/api/tor/transparent/disable":
            ok, msg = TOR.disable_transparent()
            self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
            return

        if self.path == "/api/wg/start":
            ok, msg = WG.start()
            self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
            return

        if self.path == "/api/wg/stop":
            ok, msg = WG.stop()
            self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
            return

        if self.path == "/api/ip-check":
            self._send_json(200, check_ips())
            return

        self._send_json(404, {"error": "Not found"})


def main() -> None:
    FEED.emit("info", "system", f"Dashboard ready at http://{HOST}:{PORT}")
    server = http.server.ThreadingHTTPServer((HOST, PORT), Handler)

    def shutdown_handler(*_: Any) -> None:
        TOR.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)

    print(f"Multi-Hop VPN Admin Dashboard running at http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    finally:
        TOR.stop()


if __name__ == "__main__":
    main()
