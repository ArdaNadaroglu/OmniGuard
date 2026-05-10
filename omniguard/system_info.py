from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import platform
import socket
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from .utils import UNKNOWN, first_non_empty, format_bytes, percent_text, run_command

PROGRAM_STARTED_AT = dt.datetime.now().astimezone()

try:
    import psutil
except ImportError:  # pragma: no cover - exercised on systems without psutil
    psutil = None


@dataclass(frozen=True)
class InfoItem:
    label: str
    value: str


@dataclass(frozen=True)
class DiskInfo:
    name: str
    total: str
    free: str
    used_percent: str
    disk_type: str


@dataclass(frozen=True)
class SystemSnapshot:
    sections: dict[str, list[InfoItem]]
    disks: list[DiskInfo]


def collect_snapshot(screen_resolution: str | None = None) -> SystemSnapshot:
    network = _network_info()
    system = _system_info()
    hardware = _hardware_info()
    disks = _disk_info()
    storage_items = [
        InfoItem(
            disk.name,
            f"Toplam: {disk.total} | Boş: {disk.free} | Kullanım: {disk.used_percent} | Tip: {disk.disk_type}",
        )
        for disk in disks
    ]
    extra = _extra_info(screen_resolution)
    return SystemSnapshot(
        sections={
            "Ağ Bilgileri": network,
            "Sistem Bilgileri": system,
            "Donanım Bilgileri": hardware,
            "Depolama": storage_items or [InfoItem("Diskler", UNKNOWN)],
            "Diğer Faydalı Bilgiler": extra,
        },
        disks=disks,
    )


def live_metrics() -> dict[str, float | None]:
    if psutil is None:
        return {"cpu": None, "ram": None}
    try:
        return {
            "cpu": float(psutil.cpu_percent(interval=None)),
            "ram": float(psutil.virtual_memory().percent),
        }
    except Exception:
        return {"cpu": None, "ram": None}


def preferred_target_cidr() -> str:
    details = active_interface_details()
    ip = details.get("local_ip")
    mask = details.get("subnet_mask")
    if not ip or ip == UNKNOWN:
        return ""
    try:
        if mask and mask != UNKNOWN:
            return str(ipaddress.ip_network(f"{ip}/{mask}", strict=False))
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except ValueError:
        return ""


def active_interface_details() -> dict[str, str]:
    if psutil is None:
        return _socket_only_interface()

    candidates: list[dict[str, str]] = []
    stats = psutil.net_if_stats()
    for name, addrs in psutil.net_if_addrs().items():
        ipv4 = ""
        netmask = ""
        mac = ""
        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                ipv4 = addr.address
                netmask = addr.netmask or ""
            elif _is_link_family(addr.family):
                mac = addr.address
        if not ipv4:
            continue
        stat = stats.get(name)
        candidates.append(
            {
                "name": name,
                "local_ip": ipv4,
                "subnet_mask": netmask or UNKNOWN,
                "mac": mac or UNKNOWN,
                "is_up": "Evet" if stat and stat.isup else "Bilinmiyor",
                "connection_type": _connection_type(name),
            }
        )

    if not candidates:
        return _socket_only_interface()

    primary_ip = _primary_local_ip()
    if primary_ip:
        for candidate in candidates:
            if candidate["local_ip"] == primary_ip:
                return candidate

    default_iface = _default_interface_name()
    if default_iface:
        for candidate in candidates:
            if candidate["name"].lower() == default_iface.lower():
                return candidate
    for candidate in candidates:
        if not candidate["local_ip"].startswith("169.254."):
            return candidate
    return candidates[0]


def _network_info() -> list[InfoItem]:
    interface = active_interface_details()
    gateway = _default_gateway()
    dns = _dns_servers()
    public_ip = _public_ip()
    return [
        InfoItem("MAC adresi", interface.get("mac", UNKNOWN)),
        InfoItem("Yerel IP adresi", interface.get("local_ip", UNKNOWN)),
        InfoItem("Public IP", public_ip),
        InfoItem("Subnet mask", interface.get("subnet_mask", UNKNOWN)),
        InfoItem("Gateway", gateway),
        InfoItem("DNS sunucuları", dns),
        InfoItem("Bağlantı türü", interface.get("connection_type", UNKNOWN)),
        InfoItem("Ağ kartı adı", interface.get("name", UNKNOWN)),
    ]


def _system_info() -> list[InfoItem]:
    boot_time = UNKNOWN
    uptime = UNKNOWN
    if psutil is not None:
        try:
            boot_dt = dt.datetime.fromtimestamp(psutil.boot_time())
            boot_time = boot_dt.strftime("%Y-%m-%d %H:%M:%S")
            uptime_delta = dt.datetime.now() - boot_dt
            uptime = _format_timedelta(uptime_delta)
        except Exception:
            pass
    return [
        InfoItem("İşletim sistemi", f"{platform.system()} {platform.release()} {platform.version()}".strip()),
        InfoItem("Bilgisayar adı", socket.gethostname()),
        InfoItem("Kullanıcı adı", first_non_empty([os.environ.get("USERNAME"), os.environ.get("USER")])),
        InfoItem("Sistem mimarisi", platform.machine() or UNKNOWN),
        InfoItem("Boot zamanı", boot_time),
        InfoItem("Sistem uptime", uptime),
    ]


def _hardware_info() -> list[InfoItem]:
    ram_total = UNKNOWN
    ram_usage = UNKNOWN
    physical_cores = UNKNOWN
    logical_cores = str(os.cpu_count() or UNKNOWN)
    if psutil is not None:
        try:
            memory = psutil.virtual_memory()
            ram_total = format_bytes(memory.total)
            ram_usage = percent_text(memory.percent)
            physical = psutil.cpu_count(logical=False)
            if physical:
                physical_cores = str(physical)
        except Exception:
            pass
    return [
        InfoItem("İşlemci modeli", _cpu_model()),
        InfoItem("Çekirdek sayısı", f"Fiziksel: {physical_cores} | Mantıksal: {logical_cores}"),
        InfoItem("RAM toplam", ram_total),
        InfoItem("RAM kullanım oranı", ram_usage),
        InfoItem("GPU modeli", _gpu_model()),
        InfoItem("Diskler ve kapasiteleri", _disk_summary()),
    ]


def _disk_info() -> list[DiskInfo]:
    if psutil is None:
        return []
    disks: list[DiskInfo] = []
    seen: set[str] = set()
    for partition in psutil.disk_partitions(all=False):
        mount = partition.mountpoint
        if mount in seen:
            continue
        seen.add(mount)
        try:
            usage = psutil.disk_usage(mount)
        except (PermissionError, OSError):
            continue
        disks.append(
            DiskInfo(
                name=partition.device or mount,
                total=format_bytes(usage.total),
                free=format_bytes(usage.free),
                used_percent=percent_text(usage.percent),
                disk_type=_disk_type_for_mount(mount, partition.device),
            )
        )
    return disks


def _extra_info(screen_resolution: str | None) -> list[InfoItem]:
    started = f"{PROGRAM_STARTED_AT.strftime('%Y-%m-%d %H:%M:%S')} {PROGRAM_STARTED_AT.tzname() or ''}".strip()
    return [
        InfoItem("Batarya durumu", _battery_status()),
        InfoItem("Ekran çözünürlüğü", screen_resolution or UNKNOWN),
        InfoItem("Program açılış saati", started),
        InfoItem("Kurulu Python versiyonu", sys.version.split()[0]),
    ]


def _socket_only_interface() -> dict[str, str]:
    ip = _primary_local_ip() or UNKNOWN
    if ip == UNKNOWN:
        try:
            ip = socket.gethostbyname(socket.gethostname())
        except OSError:
            pass
    return {
        "name": UNKNOWN,
        "local_ip": ip,
        "subnet_mask": UNKNOWN,
        "mac": UNKNOWN,
        "is_up": UNKNOWN,
        "connection_type": UNKNOWN,
    }


def _primary_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        return ""


def _is_link_family(family: object) -> bool:
    psutil_link = getattr(psutil, "AF_LINK", None) if psutil is not None else None
    return family == psutil_link or str(family).endswith("AF_LINK") or str(family).endswith("AF_PACKET")


def _connection_type(name: str) -> str:
    lower = name.lower()
    if any(token in lower for token in ("wi-fi", "wifi", "wlan", "wireless")):
        return "WiFi"
    if any(token in lower for token in ("eth", "ethernet", "enp", "ens")):
        return "Ethernet"

    if platform.system() == "Windows":
        escaped = name.replace("'", "''")
        result = run_command(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"(Get-NetAdapter -Name '{escaped}' -ErrorAction SilentlyContinue).MediaType",
            ],
            timeout=4,
        )
        if result.ok and result.stdout:
            if "802.11" in result.stdout or "Wireless" in result.stdout:
                return "WiFi"
            if "802.3" in result.stdout:
                return "Ethernet"
            return result.stdout.splitlines()[0].strip()
    return UNKNOWN


def _default_interface_name() -> str:
    system = platform.system()
    if system == "Windows":
        result = run_command(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
                "Sort-Object RouteMetric | Select-Object -First 1 | Get-NetIPInterface).InterfaceAlias",
            ],
            timeout=5,
        )
        return result.stdout.splitlines()[0].strip() if result.ok and result.stdout else ""
    if system == "Linux":
        result = run_command(["ip", "route", "show", "default"], timeout=3)
        if result.ok:
            parts = result.stdout.split()
            if "dev" in parts:
                idx = parts.index("dev")
                if idx + 1 < len(parts):
                    return parts[idx + 1]
    return ""


def _default_gateway() -> str:
    system = platform.system()
    if system == "Windows":
        result = run_command(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
                "Sort-Object RouteMetric | Select-Object -First 1).NextHop",
            ],
            timeout=5,
        )
        return result.stdout.splitlines()[0].strip() if result.ok and result.stdout else UNKNOWN
    if system == "Linux":
        result = run_command(["ip", "route", "show", "default"], timeout=3)
        if result.ok:
            parts = result.stdout.split()
            if "via" in parts:
                idx = parts.index("via")
                if idx + 1 < len(parts):
                    return parts[idx + 1]
    if system == "Darwin":
        result = run_command(["route", "-n", "get", "default"], timeout=3)
        for line in result.stdout.splitlines():
            if "gateway:" in line:
                return line.split("gateway:", 1)[1].strip()
    return UNKNOWN


def _dns_servers() -> str:
    system = platform.system()
    servers: list[str] = []
    if system == "Windows":
        result = run_command(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-DnsClientServerAddress -AddressFamily IPv4 | "
                "Select-Object -ExpandProperty ServerAddresses",
            ],
            timeout=5,
        )
        if result.ok:
            servers = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    else:
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as file:
                for line in file:
                    parts = line.strip().split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        servers.append(parts[1])
        except OSError:
            pass
    return ", ".join(dict.fromkeys(servers)) if servers else UNKNOWN


def _public_ip() -> str:
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=3) as response:
            value = response.read(64).decode("utf-8", errors="replace").strip()
            return value if value else UNKNOWN
    except (urllib.error.URLError, TimeoutError, OSError):
        return "Ulaşılamıyor"


def _cpu_model() -> str:
    system = platform.system()
    if system == "Windows":
        result = run_command(["wmic", "cpu", "get", "Name", "/value"], timeout=5)
        if result.ok:
            for line in result.stdout.splitlines():
                if line.startswith("Name="):
                    return line.split("=", 1)[1].strip() or UNKNOWN
    if system == "Linux":
        try:
            with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as file:
                for line in file:
                    if line.lower().startswith("model name"):
                        return line.split(":", 1)[1].strip()
        except OSError:
            pass
    return first_non_empty([platform.processor(), platform.machine()])


def _gpu_model() -> str:
    system = platform.system()
    if system == "Windows":
        result = run_command(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_VideoController | Select-Object -ExpandProperty Name",
            ],
            timeout=6,
        )
        if result.ok and result.stdout:
            return ", ".join(line.strip() for line in result.stdout.splitlines() if line.strip())
    elif system == "Linux":
        result = run_command(["lspci"], timeout=4)
        if result.ok:
            gpus = [
                line.split(":", 2)[-1].strip()
                for line in result.stdout.splitlines()
                if any(token in line.lower() for token in ("vga compatible controller", "3d controller", "display controller"))
            ]
            if gpus:
                return ", ".join(gpus)
    return UNKNOWN


def _disk_summary() -> str:
    disks = _disk_info()
    if not disks:
        return UNKNOWN
    return " | ".join(f"{disk.name} {disk.total}" for disk in disks)


def _disk_type_for_mount(mount: str, device: str) -> str:
    system = platform.system()
    if system == "Windows":
        letter = (mount or device).replace("\\", "").replace(":", "")[:1]
        if not letter:
            return UNKNOWN
        script = (
            f"$part=Get-Partition -DriveLetter '{letter}' -ErrorAction SilentlyContinue; "
            "if ($part) { "
            "$disk=$part | Get-Disk; "
            "$pd=Get-PhysicalDisk | Where-Object { $_.DeviceId -eq $disk.Number } | Select-Object -First 1; "
            "if ($pd) { $pd.MediaType } else { $disk.BusType } "
            "}"
        )
        result = run_command(["powershell", "-NoProfile", "-Command", script], timeout=6)
        value = result.stdout.splitlines()[0].strip() if result.ok and result.stdout else ""
        return value if value and value.lower() != "unspecified" else UNKNOWN
    if system == "Linux":
        result = run_command(["lsblk", "-J", "-o", "NAME,MOUNTPOINT,ROTA,TYPE"], timeout=4)
        if result.ok and result.stdout:
            try:
                data = json.loads(result.stdout)
            except json.JSONDecodeError:
                return UNKNOWN
            node = _find_lsblk_mount(data.get("blockdevices", []), mount)
            if node is not None and "rota" in node:
                return "HDD" if bool(node["rota"]) else "SSD"
    return UNKNOWN


def _find_lsblk_mount(nodes: list[dict], mount: str) -> dict | None:
    for node in nodes:
        if node.get("mountpoint") == mount:
            return node
        child = _find_lsblk_mount(node.get("children", []) or [], mount)
        if child is not None:
            return child
    return None


def _battery_status() -> str:
    if psutil is None or not hasattr(psutil, "sensors_battery"):
        return UNKNOWN
    try:
        battery = psutil.sensors_battery()
    except Exception:
        return UNKNOWN
    if battery is None:
        return "Batarya yok veya raporlanmıyor"
    plugged = "Şarjda" if battery.power_plugged else "Bataryada"
    return f"{battery.percent:.1f}% | {plugged}"


def _format_timedelta(delta: dt.timedelta) -> str:
    days = delta.days
    hours, remainder = divmod(delta.seconds, 3600)
    minutes, _ = divmod(remainder, 60)
    pieces = []
    if days:
        pieces.append(f"{days} gün")
    pieces.append(f"{hours} saat")
    pieces.append(f"{minutes} dakika")
    return " ".join(pieces)
