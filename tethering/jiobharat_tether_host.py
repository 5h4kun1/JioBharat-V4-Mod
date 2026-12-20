#!/usr/bin/env python3
"""Host companion CLI for JioBharat V4 (JBV191M2) USB RNDIS tethering (##696**).

Connects a Windows or Linux PC to the phone's native USB RNDIS Ethernet
interface enumerated by firmware USB_StartService(2):

  - USB VID:     0x1782 (UNISOC)
  - USB PID:     0x000B (Composite RNDIS + 4x UCOM)
                 0x000C (Composite RNDIS + 2x UCOM)
  - Gateway:     192.168.40.1/24 (DHCP pool starts at 192.168.40.2)
  - Dual-stack:  IPv4 (DHCP + NAT) and IPv6 (when fixed firmware active)

Uses Python 3 standard library only plus native OS tools (PowerShell/ipconfig/
ping on Windows; sysfs/ip/dhclient/ping on Linux). Never modifies unrelated
Wi-Fi or Ethernet adapters.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

USB_VID = "1782"
RNDIS_PIDS = ("000B", "000C")
OTHER_KNOWN_PIDS = {
    "4D00": "UNISOC Diag/AT/UCOM",
    "4D01": "UDISK Mass Storage",
    "4D03": "UNISOC Composite",
    "000A": "UNISOC USB Composite",
}
GATEWAY_IP = "192.168.40.1"
SUBNET_PREFIX = "192.168.40."
POOL_START_IP = "192.168.40.2"
TOGGLE_CODE = "##696**"
DNS_TEST_HOSTS = ("one.one.one.one", "dns.google")


@dataclass
class UsbDeviceInfo:
    name: str
    instance_id: str
    vid: str
    pid: str
    device_class: str = ""
    status: str = ""
    com_port: str = ""
    is_rndis_pid: bool = False


@dataclass
class NetworkAdapterInfo:
    name: str
    description: str
    status: str
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    gateways: list[str] = field(default_factory=list)
    pnp_id: str = ""
    driver: str = ""
    matched_by: str = ""


@dataclass
class CheckResult:
    os_name: str
    usb_devices: list[UsbDeviceInfo] = field(default_factory=list)
    com_ports: list[UsbDeviceInfo] = field(default_factory=list)
    rndis_adapters: list[NetworkAdapterInfo] = field(default_factory=list)
    gateway_reachable: bool = False
    gateway_detail: str = ""
    dns_reachable: bool = False
    dns_detail: str = ""


def _run_cmd(cmd: list[str], timeout: int = 12) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, returncode=127, stdout="", stderr="command not found")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, returncode=124, stdout="", stderr="command timed out")


def _parse_vid_pid(text: str) -> tuple[str, str]:
    vid_m = re.search(r"VID[_:=]?([0-9A-Fa-f]{4})", text)
    pid_m = re.search(r"PID[_:=]?([0-9A-Fa-f]{4})", text)
    vid = vid_m.group(1).upper() if vid_m else ""
    pid = pid_m.group(1).upper() if pid_m else ""
    return vid, pid


def _parse_com_port(name: str) -> str:
    m = re.search(r"\((COM\d+)\)", name, re.IGNORECASE)
    return m.group(1).upper() if m else ""


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _run_powershell_json(script: str, timeout: int = 15) -> list[dict[str, Any]]:
    proc = _run_cmd(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        timeout=timeout,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    items = _as_list(parsed)
    return [item for item in items if isinstance(item, dict)]


# ---------------------------------------------------------------------------
# Windows detection
# ---------------------------------------------------------------------------

def _detect_windows() -> tuple[list[UsbDeviceInfo], list[UsbDeviceInfo], list[NetworkAdapterInfo]]:
    pnp_script = (
        "Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | "
        "Where-Object { $_.InstanceId -match 'VID_1782' } | "
        "Select-Object FriendlyName, InstanceId, Class, Status | "
        "ConvertTo-Json -Compress"
    )
    usb_devices: list[UsbDeviceInfo] = []
    com_ports: list[UsbDeviceInfo] = []

    for row in _run_powershell_json(pnp_script):
        instance_id = str(row.get("InstanceId") or "")
        name = str(row.get("FriendlyName") or "Unknown UNISOC Device")
        dev_class = str(row.get("Class") or "")
        status = str(row.get("Status") or "")
        vid, pid = _parse_vid_pid(instance_id)
        com = _parse_com_port(name)
        info = UsbDeviceInfo(
            name=name,
            instance_id=instance_id,
            vid=vid or USB_VID,
            pid=pid,
            device_class=dev_class,
            status=status,
            com_port=com,
            is_rndis_pid=pid in RNDIS_PIDS,
        )
        usb_devices.append(info)
        if dev_class.lower() == "ports" or com:
            com_ports.append(info)

    net_script = (
        "$adapters = Get-NetAdapter -ErrorAction SilentlyContinue; "
        "$out = foreach ($a in $adapters) { "
        "  $ips = Get-NetIPAddress -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue; "
        "  $cfg = Get-NetIPConfiguration -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue; "
        "  [PSCustomObject]@{ "
        "    Name = $a.Name; "
        "    Description = $a.InterfaceDescription; "
        "    Status = [string]$a.Status; "
        "    PnPDeviceID = [string]$a.PnPDeviceID; "
        "    IPv4 = @($ips | Where-Object { $_.AddressFamily -eq 'IPv4' } | Select-Object -ExpandProperty IPAddress); "
        "    IPv6 = @($ips | Where-Object { $_.AddressFamily -eq 'IPv6' } | Select-Object -ExpandProperty IPAddress); "
        "    Gateways = @($cfg.IPv4DefaultGateway | Where-Object { $_ } | Select-Object -ExpandProperty NextHop); "
        "  } "
        "}; "
        "$out | ConvertTo-Json -Compress -Depth 4"
    )
    rndis_adapters: list[NetworkAdapterInfo] = []
    for row in _run_powershell_json(net_script):
        name = str(row.get("Name") or "")
        desc = str(row.get("Description") or "")
        status = str(row.get("Status") or "")
        pnp_id = str(row.get("PnPDeviceID") or "")
        ipv4 = [str(x) for x in _as_list(row.get("IPv4")) if x]
        ipv6 = [str(x) for x in _as_list(row.get("IPv6")) if x]
        gateways = [str(x) for x in _as_list(row.get("Gateways")) if x]

        reasons: list[str] = []
        if re.search(r"VID_1782", pnp_id, re.IGNORECASE):
            reasons.append("VID_1782")
        if re.search(r"remote\s*ndis|\brndis\b", desc, re.IGNORECASE):
            reasons.append("RNDIS")
        if any(ip.startswith(SUBNET_PREFIX) for ip in ipv4) or GATEWAY_IP in gateways:
            reasons.append("192.168.40.x")

        if reasons:
            rndis_adapters.append(
                NetworkAdapterInfo(
                    name=name,
                    description=desc,
                    status=status,
                    ipv4=ipv4,
                    ipv6=ipv6,
                    gateways=gateways,
                    pnp_id=pnp_id,
                    matched_by=", ".join(reasons),
                )
            )

    return usb_devices, com_ports, rndis_adapters


# ---------------------------------------------------------------------------
# Linux detection
# ---------------------------------------------------------------------------

def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return ""


def _find_usb_ancestor(path: Path) -> Path | None:
    cur = path.resolve()
    for candidate in (cur, *cur.parents):
        if (candidate / "idVendor").is_file() and (candidate / "idProduct").is_file():
            return candidate
    return None


def _detect_linux() -> tuple[list[UsbDeviceInfo], list[UsbDeviceInfo], list[NetworkAdapterInfo]]:
    usb_devices: list[UsbDeviceInfo] = []
    com_ports: list[UsbDeviceInfo] = []
    rndis_adapters: list[NetworkAdapterInfo] = []
    seen_usb: set[str] = set()

    usb_root = Path("/sys/bus/usb/devices")
    if usb_root.is_dir():
        for dev in sorted(usb_root.iterdir()):
            vid = _read_text(dev / "idVendor").upper()
            pid = _read_text(dev / "idProduct").upper()
            if vid != USB_VID:
                continue
            key = f"{dev.name}:{vid}:{pid}"
            if key in seen_usb:
                continue
            seen_usb.add(key)
            product = _read_text(dev / "product") or OTHER_KNOWN_PIDS.get(pid, "UNISOC USB Device")
            usb_devices.append(
                UsbDeviceInfo(
                    name=product,
                    instance_id=dev.name,
                    vid=vid,
                    pid=pid,
                    device_class="USB",
                    status="OK",
                    is_rndis_pid=pid in RNDIS_PIDS,
                )
            )

    tty_root = Path("/sys/class/tty")
    if tty_root.is_dir():
        for tty in sorted(tty_root.iterdir()):
            if not (tty.name.startswith("ttyUSB") or tty.name.startswith("ttyACM")):
                continue
            dev_link = tty / "device"
            if not dev_link.exists():
                continue
            anc = _find_usb_ancestor(dev_link)
            if not anc:
                continue
            vid = _read_text(anc / "idVendor").upper()
            pid = _read_text(anc / "idProduct").upper()
            if vid != USB_VID:
                continue
            com_ports.append(
                UsbDeviceInfo(
                    name=f"/dev/{tty.name}",
                    instance_id=str(anc.name),
                    vid=vid,
                    pid=pid,
                    device_class="Ports",
                    status="OK",
                    com_port=f"/dev/{tty.name}",
                    is_rndis_pid=pid in RNDIS_PIDS,
                )
            )

    net_root = Path("/sys/class/net")
    if net_root.is_dir():
        for iface_dir in sorted(net_root.iterdir()):
            iface = iface_dir.name
            if iface == "lo":
                continue
            dev_link = iface_dir / "device"
            vid = pid = driver = ""
            if dev_link.exists():
                driver_link = dev_link / "driver"
                if driver_link.is_symlink():
                    driver = driver_link.resolve().name
                anc = _find_usb_ancestor(dev_link)
                if anc:
                    vid = _read_text(anc / "idVendor").upper()
                    pid = _read_text(anc / "idProduct").upper()

            ipv4: list[str] = []
            ipv6: list[str] = []
            gateways: list[str] = []
            addr_proc = _run_cmd(["ip", "-j", "addr", "show", "dev", iface], timeout=5)
            if addr_proc.returncode == 0 and addr_proc.stdout.strip():
                try:
                    data = json.loads(addr_proc.stdout)
                    for entry in _as_list(data):
                        for addr in _as_list(entry.get("addr_info")):
                            local = str(addr.get("local") or "")
                            if not local:
                                continue
                            if addr.get("family") == "inet":
                                ipv4.append(local)
                            elif addr.get("family") == "inet6":
                                ipv6.append(local)
                except json.JSONDecodeError:
                    pass

            route_proc = _run_cmd(["ip", "route", "show", "default", "dev", iface], timeout=5)
            if route_proc.returncode == 0:
                for m in re.finditer(r"default via (\S+)", route_proc.stdout):
                    gateways.append(m.group(1))

            reasons: list[str] = []
            if vid == USB_VID:
                reasons.append(f"VID_{USB_VID}")
            if driver == "rndis_host":
                reasons.append("rndis_host")
            if any(ip.startswith(SUBNET_PREFIX) for ip in ipv4) or GATEWAY_IP in gateways:
                reasons.append("192.168.40.x")

            if reasons:
                operstate = _read_text(iface_dir / "operstate") or "unknown"
                rndis_adapters.append(
                    NetworkAdapterInfo(
                        name=iface,
                        description=f"{driver or 'network'} ({vid}:{pid})" if vid else (driver or iface),
                        status=operstate,
                        ipv4=ipv4,
                        ipv6=ipv6,
                        gateways=gateways,
                        pnp_id=f"VID_{vid}&PID_{pid}" if vid else "",
                        driver=driver,
                        matched_by=", ".join(reasons),
                    )
                )

    return usb_devices, com_ports, rndis_adapters


# ---------------------------------------------------------------------------
# Reachability checks
# ---------------------------------------------------------------------------

def _ping_host(host: str, timeout_s: int = 2) -> tuple[bool, str]:
    is_win = platform.system().lower() == "windows"
    if is_win:
        cmd = ["ping", "-n", "1", "-w", str(timeout_s * 1000), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(timeout_s), host]
    proc = _run_cmd(cmd, timeout=timeout_s + 3)
    if proc.returncode == 0:
        rtt_m = re.search(r"time[=<]\s*([\d.]+\s*ms)", proc.stdout, re.IGNORECASE)
        detail = f"reachable ({rtt_m.group(1)})" if rtt_m else "reachable"
        return True, detail
    return False, "unreachable"


def _check_dns() -> tuple[bool, str]:
    for host in DNS_TEST_HOSTS:
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            if infos:
                ip = infos[0][4][0]
                return True, f"{host} -> {ip}"
        except OSError:
            continue
    return False, "resolution failed"


def run_check() -> CheckResult:
    os_name = platform.system()
    if os_name.lower() == "windows":
        usb_devices, com_ports, adapters = _detect_windows()
    elif os_name.lower() == "linux":
        usb_devices, com_ports, adapters = _detect_linux()
    else:
        usb_devices, com_ports, adapters = [], [], []

    gw_ok, gw_detail = _ping_host(GATEWAY_IP, timeout_s=2)
    dns_ok, dns_detail = _check_dns()

    return CheckResult(
        os_name=os_name,
        usb_devices=usb_devices,
        com_ports=com_ports,
        rndis_adapters=adapters,
        gateway_reachable=gw_ok,
        gateway_detail=gw_detail,
        dns_reachable=dns_ok,
        dns_detail=dns_detail,
    )


# ---------------------------------------------------------------------------
# Output & Actions
# ---------------------------------------------------------------------------

def _print_driver_help(os_name: str) -> None:
    print("\nTroubleshooting / Setup Steps:")
    print(f"  1. On the JioBharat V4, dial {TOGGLE_CODE} -> confirm 'Internet Sharing: ON'.")
    print("  2. Connect the phone using a USB data cable (not charge-only).")
    if os_name.lower() == "windows":
        print("  3. If Windows shows 'Unknown Device' or no RNDIS adapter appears:")
        print("     - Open Device Manager -> right-click the VID_1782 device -> Update driver")
        print("     - Browse my computer -> Let me pick from a list of available drivers")
        print("     - Network adapters -> Microsoft -> Remote NDIS Compatible Device")
        print(f"  4. Expected subnet: IP {POOL_START_IP}+, Gateway {GATEWAY_IP}/24.")
    else:
        print("  3. Check kernel driver & interface:")
        print("     - ip link show | grep -E 'usb|enx|rndis'")
        print("     - sudo modprobe rndis_host")
        print(f"  4. Request DHCP lease on that interface only: sudo dhclient usb0")


def _print_check_report(res: CheckResult) -> None:
    print("=== JioBharat V4 USB RNDIS Tethering Check ===")
    print(f"OS:              {res.os_name}")
    print(f"Target USB IDs:  VID 0x{USB_VID}, PID 0x{RNDIS_PIDS[0]} / 0x{RNDIS_PIDS[1]}")
    print(f"Target Gateway:  {GATEWAY_IP}/24 (DHCP pool {POOL_START_IP}+)")

    print("\n[USB Devices matching VID_1782]")
    if res.usb_devices:
        for dev in res.usb_devices:
            tag = "RNDIS+UCOM" if dev.is_rndis_pid else OTHER_KNOWN_PIDS.get(dev.pid, "other")
            print(
                f"  - {dev.name} | VID={dev.vid} PID={dev.pid} ({tag}) "
                f"| class={dev.device_class or '-'} status={dev.status or '-'}"
            )
    else:
        print("  (none detected)")

    print("\n[VID_1782 Serial / COM Ports]")
    if res.com_ports:
        for port in res.com_ports:
            print(f"  - {port.com_port or port.name} | {port.name} | PID={port.pid} status={port.status or '-'}")
    else:
        print("  (none detected)")

    print("\n[USB RNDIS Network Adapters]")
    if res.rndis_adapters:
        for ad in res.rndis_adapters:
            v4 = ", ".join(ad.ipv4) or "(no IPv4)"
            v6 = ", ".join(ad.ipv6) or "(no IPv6)"
            gw = ", ".join(ad.gateways) or "(no gateway)"
            print(f"  - {ad.name} [{ad.status}] ({ad.description})")
            print(f"      matched: {ad.matched_by}")
            print(f"      IPv4:    {v4} | GW: {gw}")
            print(f"      IPv6:    {v6}")
    else:
        print("  (none detected)")

    print("\n[Connectivity]")
    print(f"  Gateway {GATEWAY_IP}: {'OK' if res.gateway_reachable else 'FAIL'} ({res.gateway_detail})")
    print(f"  DNS lookup:           {'OK' if res.dns_reachable else 'FAIL'} ({res.dns_detail})")

    if not res.rndis_adapters:
        _print_driver_help(res.os_name)


def _select_rndis_adapter(adapters: list[NetworkAdapterInfo]) -> NetworkAdapterInfo | None:
    if not adapters:
        return None
    for ad in adapters:
        if any(ip.startswith(SUBNET_PREFIX) for ip in ad.ipv4) or GATEWAY_IP in ad.gateways:
            return ad
    for ad in adapters:
        if "VID_1782" in ad.matched_by or "RNDIS" in ad.matched_by or "rndis_host" in ad.matched_by:
            return ad
    return adapters[0]


def cmd_connect() -> int:
    res = run_check()
    _print_check_report(res)

    adapter = _select_rndis_adapter(res.rndis_adapters)
    if adapter is None:
        print("\n[connect] No JioBharat V4 RNDIS adapter found; did not touch any other adapter.")
        return 1

    print(f"\n[connect] Renewing DHCP lease ONLY on RNDIS adapter '{adapter.name}'...")
    os_name = res.os_name.lower()
    if os_name == "windows":
        proc = _run_cmd(["ipconfig", "/renew", adapter.name], timeout=30)
        if proc.returncode != 0:
            print(f"[connect] ipconfig /renew returned {proc.returncode}:")
            if proc.stdout.strip():
                print(proc.stdout.strip())
            if proc.stderr.strip():
                print(proc.stderr.strip())
            _print_driver_help(res.os_name)
    elif os_name == "linux":
        if shutil.which("dhclient"):
            proc = _run_cmd(["dhclient", "-v", adapter.name], timeout=30)
            if proc.returncode != 0:
                print(f"[connect] dhclient returned {proc.returncode} (try with sudo):")
                print((proc.stderr or proc.stdout).strip())
        elif shutil.which("nmcli"):
            proc = _run_cmd(["nmcli", "device", "connect", adapter.name], timeout=30)
            if proc.returncode != 0:
                print(f"[connect] nmcli returned {proc.returncode}: {(proc.stderr or proc.stdout).strip()}")
        else:
            print(f"[connect] Run manually: sudo dhclient {adapter.name}")
    else:
        print(f"[connect] Unsupported OS '{res.os_name}' for automatic DHCP renewal.")

    print("\n[connect] Re-checking gateway and DNS reachability...")
    gw_ok, gw_detail = _ping_host(GATEWAY_IP, timeout_s=2)
    dns_ok, dns_detail = _check_dns()
    print(f"  Gateway {GATEWAY_IP}: {'OK' if gw_ok else 'FAIL'} ({gw_detail})")
    print(f"  DNS lookup:           {'OK' if dns_ok else 'FAIL'} ({dns_detail})")
    if gw_ok and dns_ok:
        print("\n[connect] Ready: JioBharat V4 USB RNDIS internet is up.")
        return 0
    if not gw_ok:
        print(
            f"\n[connect] Gateway {GATEWAY_IP} is not reachable yet. Confirm {TOGGLE_CODE} is ON "
            "and the phone has active 4G data."
        )
    return 1


def cmd_disconnect() -> int:
    res = run_check()
    adapter = _select_rndis_adapter(res.rndis_adapters)
    os_name = res.os_name.lower()

    print("=== JioBharat V4 USB RNDIS Disconnect ===")
    if adapter is None:
        print("No active JioBharat V4 RNDIS adapter detected (no other adapters touched).")
    else:
        print(f"Releasing DHCP lease ONLY on RNDIS adapter '{adapter.name}'...")
        if os_name == "windows":
            proc = _run_cmd(["ipconfig", "/release", adapter.name], timeout=20)
            if proc.returncode == 0:
                print(f"Released lease on '{adapter.name}'.")
            else:
                print(f"ipconfig /release returned {proc.returncode}: {(proc.stderr or proc.stdout).strip()}")
        elif os_name == "linux":
            if shutil.which("dhclient"):
                proc = _run_cmd(["dhclient", "-r", adapter.name], timeout=20)
                if proc.returncode == 0:
                    print(f"Released lease on '{adapter.name}'.")
                else:
                    print(f"dhclient -r returned {proc.returncode} (try: sudo dhclient -r {adapter.name})")
            elif shutil.which("nmcli"):
                proc = _run_cmd(["nmcli", "device", "disconnect", adapter.name], timeout=20)
                if proc.returncode == 0:
                    print(f"Disconnected '{adapter.name}' via nmcli.")
                else:
                    print(f"nmcli disconnect returned {proc.returncode}: {(proc.stderr or proc.stdout).strip()}")
            else:
                print(f"Run manually if needed: sudo dhclient -r {adapter.name}")
        else:
            print(f"Unsupported OS '{res.os_name}' for automatic lease release.")

    print(f"\nFinal step: dial {TOGGLE_CODE} on the JioBharat V4 to turn 'Internet Sharing: OFF',")
    print("then unplug the USB cable when done.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Companion CLI for JioBharat V4 native USB RNDIS tethering (##696**)."
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--check",
        action="store_true",
        help="Detect VID_1782 RNDIS adapter / COM ports and check 192.168.40.1 & DNS (default).",
    )
    group.add_argument(
        "--connect",
        action="store_true",
        help="Renew DHCP strictly on the RNDIS adapter and verify gateway + DNS reachability.",
    )
    group.add_argument(
        "--disconnect",
        action="store_true",
        help="Safely release the RNDIS DHCP lease and show ##696** shutoff instructions.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output --check results as JSON.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.connect:
        return cmd_connect()
    if args.disconnect:
        return cmd_disconnect()

    res = run_check()
    if args.json:
        print(json.dumps(asdict(res), indent=2))
    else:
        _print_check_report(res)
    return 0


if __name__ == "__main__":
    sys.exit(main())
