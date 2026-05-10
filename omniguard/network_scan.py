from __future__ import annotations

import ipaddress
import platform
import re
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .system_info import preferred_target_cidr
from .utils import UNKNOWN


PORT_RISK_RULES: dict[int, tuple[int, str, str]] = {
    20: (2, "FTP data kanalı", "FTP ihtiyacı yoksa kapatın; gerekiyorsa erişimi kısıtlayın."),
    21: (3, "FTP şifresiz kimlik bilgisi riski", "SFTP/FTPS kullanın veya FTP erişimini güvenilir IP'lerle sınırlayın."),
    22: (1, "SSH yönetim servisi açık", "Anahtar tabanlı giriş, fail2ban/faillock ve güçlü parola politikası kullanın."),
    23: (4, "Telnet şifresiz terminal", "Telnet'i kapatıp SSH kullanın."),
    25: (2, "SMTP açık relay kontrolü gerekebilir", "Relay ayarlarını ve kimlik doğrulamayı doğrulayın."),
    53: (2, "DNS servis açık", "Recursive DNS'i LAN dışına kapatın ve zone transfer kontrolü yapın."),
    80: (2, "HTTP şifresiz trafik veya yönetim paneli", "Yönetim panelini HTTPS'e alın ve erişimi sınırlandırın."),
    110: (3, "POP3 şifresiz posta", "POP3S/IMAPS kullanın."),
    139: (3, "NetBIOS paylaşım yüzeyi", "Gerekmiyorsa kapatın; SMB erişimini segment ve firewall ile kısıtlayın."),
    143: (3, "IMAP şifresiz posta", "IMAPS kullanın."),
    443: (1, "HTTPS servisi açık", "TLS sürümü ve sertifika ayarlarını kontrol edin."),
    445: (3, "SMB paylaşım yüzeyi", "SMBv1'i kapatın, paylaşım ve yetkileri gözden geçirin."),
    1433: (3, "MSSQL iç ağa açık olabilir", "Veritabanı portlarını yalnız uygulama sunucularına açın."),
    1521: (3, "Oracle DB iç ağa açık olabilir", "Veritabanı erişimini firewall ve güçlü kimlik doğrulama ile sınırlandırın."),
    3306: (3, "MySQL iç ağa açık olabilir", "MySQL'i yalnız gerekli hostlara açın."),
    3389: (3, "RDP uzak masaüstü", "NLA, güçlü parola/MFA ve VPN arkasında erişim kullanın."),
    5432: (3, "PostgreSQL iç ağa açık olabilir", "PostgreSQL'i yalnız gerekli hostlara açın."),
    5900: (3, "VNC uzak ekran", "VNC'yi VPN arkasına alın veya kapatın."),
    6379: (4, "Redis kimlik doğrulama kontrolü", "Redis'i dış ağa kapatın, parola ve protected-mode kullanın."),
    8080: (2, "Alternatif HTTP paneli", "Panel erişimini sınırlandırın ve güncelliği kontrol edin."),
    8443: (2, "Alternatif HTTPS yönetim paneli", "Panel erişimini sınırlandırın ve TLS ayarlarını kontrol edin."),
    9200: (4, "Elasticsearch iç ağa açık olabilir", "Kimlik doğrulama ve ağ erişim kurallarını kontrol edin."),
    11211: (4, "Memcached iç ağa açık olabilir", "Memcached'i yalnız localhost/özel segmentte çalıştırın."),
    27017: (4, "MongoDB iç ağa açık olabilir", "MongoDB authentication ve bindIp ayarlarını doğrulayın."),
}

RISKY_PORTS: dict[int, str] = {port: rule[1] for port, rule in PORT_RISK_RULES.items()}

COMMON_OUI_FALLBACKS: dict[str, str] = {
    "00:03:93": "Apple",
    "00:05:02": "Apple",
    "00:0A:27": "Apple",
    "00:0A:95": "Apple",
    "00:16:CB": "Apple",
    "00:17:F2": "Apple",
    "00:1B:63": "Apple",
    "00:1C:B3": "Apple",
    "00:1E:C2": "Apple",
    "00:1F:F3": "Apple",
    "00:21:E9": "Apple",
    "00:22:41": "Apple",
    "00:23:12": "Apple",
    "00:23:32": "Apple",
    "00:23:6C": "Apple",
    "00:25:00": "Apple",
    "00:26:08": "Apple",
    "04:0C:CE": "Apple",
    "04:15:52": "Apple",
    "04:1E:64": "Apple",
    "04:26:65": "Apple",
    "04:4B:ED": "Apple",
    "08:00:27": "Oracle VirtualBox",
    "08:11:96": "Intel",
    "08:3E:8E": "Apple",
    "08:66:98": "Apple",
    "08:70:45": "Apple",
    "08:74:02": "Apple",
    "0C:30:21": "Apple",
    "0C:4D:E9": "Apple",
    "0C:74:C2": "Apple",
    "10:40:F3": "Apple",
    "10:93:E9": "Apple",
    "14:7D:DA": "Apple",
    "18:34:51": "Apple",
    "18:48:59": "Castlenet Technology",
    "18:65:90": "Apple",
    "18:AF:61": "Apple",
    "1C:1A:C0": "Apple",
    "1C:5C:F2": "Apple",
    "1C:91:48": "Apple",
    "20:16:B9": "Intel",
    "20:3C:AE": "Apple",
    "24:A0:74": "Apple",
    "28:CF:E9": "Apple",
    "28:E0:2C": "Apple",
    "2C:54:91": "Microsoft",
    "2C:F0:5D": "Apple",
    "30:10:E4": "Apple",
    "34:08:04": "Apple",
    "34:15:9E": "Apple",
    "34:AB:37": "Apple",
    "38:C9:86": "Apple",
    "3C:07:54": "Apple",
    "3C:15:C2": "Apple",
    "3C:22:FB": "Apple",
    "3C:33:00": "Ralink/MediaTek",
    "3C:5A:B4": "Google",
    "3C:84:6A": "Apple",
    "40:30:04": "Apple",
    "44:00:10": "Apple",
    "44:65:0D": "Amazon",
    "44:D8:84": "Apple",
    "48:3B:38": "Apple",
    "48:4B:AA": "Apple",
    "4C:32:75": "Apple",
    "4C:8D:79": "Apple",
    "50:32:37": "Apple",
    "50:ED:3C": "Apple",
    "52:54:00": "QEMU/KVM",
    "54:26:96": "Apple",
    "58:55:CA": "Apple",
    "5C:59:48": "Apple",
    "5C:95:AE": "Apple",
    "5C:F9:DD": "Dell",
    "60:03:08": "Apple",
    "60:30:D4": "Apple",
    "60:57:18": "Intel",
    "60:67:20": "Intel",
    "60:F8:1D": "Apple",
    "64:1C:67": "Apple",
    "68:5B:35": "Apple",
    "68:A8:6D": "Apple",
    "6C:19:8F": "Apple",
    "6C:40:08": "Apple",
    "70:56:81": "Apple",
    "70:73:CB": "Apple",
    "74:E1:B6": "Apple",
    "78:31:C1": "Apple",
    "78:4F:43": "Apple",
    "7C:04:D0": "Apple",
    "7C:6D:62": "Apple",
    "80:00:6E": "Apple",
    "80:EA:96": "Apple",
    "84:38:35": "Apple",
    "84:85:06": "Apple",
    "88:1F:A1": "Apple",
    "88:66:5A": "Apple",
    "8C:85:90": "Apple",
    "90:72:40": "Apple",
    "90:B0:ED": "Apple",
    "94:B0:0D": "Apple",
    "98:01:A7": "Apple",
    "98:5A:EB": "Apple",
    "98:F2:17": "Castlenet Technology",
    "9C:04:EB": "Apple",
    "9C:20:7B": "Apple",
    "A0:99:9B": "Apple",
    "A4:83:E7": "Apple",
    "A4:C3:F0": "Intel",
    "A8:20:66": "Apple",
    "A8:5B:78": "Apple",
    "AC:87:A3": "Apple",
    "B4:F0:AB": "Apple",
    "B8:27:EB": "Raspberry Pi",
    "B8:E8:56": "Apple",
    "BC:52:B7": "Apple",
    "C0:9F:42": "Apple",
    "C4:2C:03": "Apple",
    "C8:69:CD": "Apple",
    "CC:08:E0": "Apple",
    "D0:03:4B": "Apple",
    "D0:23:DB": "Apple",
    "D4:61:9D": "Apple",
    "D8:30:62": "Apple",
    "D8:A3:5C": "Samsung",
    "DC:2B:2A": "Apple",
    "E0:AC:CB": "Apple",
    "E4:CE:8F": "Apple",
    "E8:06:88": "Apple",
    "EC:35:86": "Apple",
    "F0:18:98": "Apple",
    "F0:99:B6": "Apple",
    "F4:0F:24": "Apple",
    "F8:1E:DF": "Apple",
    "FC:25:3F": "Apple",
    "FC:4A:E9": "Castlenet Technology",
    "FC:FC:48": "Apple",
}


@dataclass(frozen=True)
class PortInfo:
    port: int
    protocol: str
    state: str
    service: str = UNKNOWN
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    risk: str = ""
    risk_score: int = 0
    cve_hint: str = ""
    recommendation: str = ""
    script_output: str = ""


@dataclass
class HostInfo:
    ip: str
    state: str = UNKNOWN
    hostname: str = UNKNOWN
    mac: str = UNKNOWN
    vendor: str = UNKNOWN
    os_guess: str = UNKNOWN
    ports: list[PortInfo] = field(default_factory=list)
    hostname_sources: tuple[str, ...] = ()
    device_type: str = UNKNOWN
    risk_score: int = 0
    risk_level: str = "Düşük"

    @property
    def risk_count(self) -> int:
        return sum(1 for port in self.ports if port.risk or port.cve_hint)


@dataclass(frozen=True)
class ScanResult:
    hosts: list[HostInfo]
    engine: str
    message: str = ""
    gateway: str = UNKNOWN


def default_target() -> str:
    return preferred_target_cidr()


def default_gateway() -> str:
    if platform.system() == "Linux":
        result = _run_command(["ip", "route", "show", "default"], timeout=3)
        if result:
            parts = result.split()
            if "via" in parts:
                index = parts.index("via")
                if index + 1 < len(parts):
                    return parts[index + 1]
    if platform.system() == "Windows":
        result = _run_command(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
                "Sort-Object RouteMetric | Select-Object -First 1).NextHop",
            ],
            timeout=5,
        )
        return result.splitlines()[0].strip() if result else UNKNOWN
    return UNKNOWN


def scan_network(target: str) -> ScanResult:
    target = target.strip()
    if not target:
        raise ValueError("Tarama hedefi boş. Örnek: 192.168.1.0/24")

    python_nmap_error = ""
    try:
        return _finalize_scan(_scan_with_python_nmap(target))
    except ImportError as exc:
        python_nmap_error = str(exc)
    except Exception as exc:
        python_nmap_error = str(exc)

    if shutil.which("nmap"):
        try:
            result = _finalize_scan(_scan_with_cli_nmap(target))
            if python_nmap_error:
                return ScanResult(
                    hosts=result.hosts,
                    engine=result.engine,
                    gateway=result.gateway,
                    message=f"python-nmap kullanılamadı, nmap CLI ile tarandı: {python_nmap_error}",
                )
            return result
        except Exception as exc:
            python_nmap_error = f"{python_nmap_error} | nmap CLI hatası: {exc}".strip(" |")

    try:
        result = _finalize_scan(_discover_with_scapy(target))
        return ScanResult(
            hosts=result.hosts,
            engine=result.engine,
            gateway=result.gateway,
            message=(
                "nmap bulunamadığı için yalnızca Scapy ARP keşfi yapıldı. "
                "Port, servis versiyonu ve akıllı risk için nmap/python-nmap kurun."
            ),
        )
    except Exception as exc:
        details = f"{python_nmap_error} | Scapy hatası: {exc}".strip(" |")
        raise RuntimeError(
            "Tarama yapılamadı. python-nmap paketi, sistem nmap aracı veya Scapy yetkisi gerekli. "
            f"Detay: {details}"
        ) from exc


def _scan_with_python_nmap(target: str) -> ScanResult:
    try:
        import nmap
    except ImportError as exc:
        raise ImportError("python-nmap paketi kurulu değil") from exc

    discover_scanner = nmap.PortScanner()
    discover_scanner.scan(hosts=target, arguments="-sn -R --system-dns -PR -PE -PA80,443,445,3389")
    discovered = _hosts_from_python_nmap(discover_scanner)
    scan_targets = _target_list(discovered) or target

    port_hosts: list[HostInfo] = []
    try:
        port_scanner = nmap.PortScanner()
        port_scanner.scan(hosts=scan_targets, arguments="-sV --version-light --script=banner --top-ports 300 --open -T4 -Pn")
        port_hosts = _hosts_from_python_nmap(port_scanner)
    except Exception:
        port_hosts = []

    hosts = _merge_hosts(discovered, port_hosts)
    message = "Önce canlı cihaz keşfi, ardından bulunan IP'lerde servis ve banner taraması yapıldı."
    if not discovered and port_hosts:
        message = "Keşif yanıtı alınamadı; port taramasında görünen cihazlar listelendi."
    return ScanResult(hosts=hosts, engine="python-nmap keşif+servis", message=message)


def _scan_with_cli_nmap(target: str) -> ScanResult:
    discover = subprocess.run(
        ["nmap", "-oX", "-", "-sn", "-R", "--system-dns", "-PR", "-PE", "-PA80,443,445,3389", target],
        capture_output=True,
        text=True,
        timeout=160,
        check=False,
        encoding="utf-8",
        errors="replace",
    )
    if discover.returncode not in (0, 1):
        raise RuntimeError((discover.stderr or discover.stdout or "nmap keşif hatası").strip())
    discovered = _parse_nmap_xml(discover.stdout)
    scan_targets = _target_list(discovered) or target

    port_hosts: list[HostInfo] = []
    port_scan = subprocess.run(
        [
            "nmap",
            "-oX",
            "-",
            "-sV",
            "--version-light",
            "--script=banner",
            "--top-ports",
            "300",
            "--open",
            "-T4",
            "-Pn",
            *scan_targets.split(),
        ],
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
        encoding="utf-8",
        errors="replace",
    )
    if port_scan.returncode in (0, 1) and port_scan.stdout:
        port_hosts = _parse_nmap_xml(port_scan.stdout)

    hosts = _merge_hosts(discovered, port_hosts)
    return ScanResult(
        hosts=hosts,
        engine="nmap CLI keşif+servis",
        message="Önce canlı cihaz keşfi, ardından bulunan IP'lerde servis ve banner taraması yapıldı.",
    )


def _hosts_from_python_nmap(scanner: object) -> list[HostInfo]:
    hosts: list[HostInfo] = []
    for host in scanner.all_hosts():
        data = scanner[host]
        addresses = data.get("addresses", {})
        mac = addresses.get("mac", UNKNOWN)
        vendor_map = data.get("vendor", {}) or {}
        host_info = HostInfo(
            ip=addresses.get("ipv4", host),
            state=data.state() if callable(getattr(data, "state", None)) else data.get("status", {}).get("state", UNKNOWN),
            hostname=_hostname_from_nmap(data.get("hostnames", [])),
            mac=mac,
            vendor=vendor_map.get(mac, UNKNOWN),
            os_guess=_os_from_python_nmap(data),
        )
        for proto in data.all_protocols():
            for port in sorted(data[proto].keys()):
                port_data = data[proto][port]
                port_number = int(port)
                scripts = _scripts_from_python_nmap(port_data)
                host_info.ports.append(
                    _assess_port(
                        PortInfo(
                            port=port_number,
                            protocol=proto,
                            state=port_data.get("state", UNKNOWN),
                            service=port_data.get("name", UNKNOWN) or UNKNOWN,
                            product=port_data.get("product", ""),
                            version=port_data.get("version", ""),
                            extrainfo=port_data.get("extrainfo", ""),
                            script_output=scripts,
                        )
                    )
                )
        hosts.append(host_info)
    return hosts


def _parse_nmap_xml(xml_text: str) -> list[HostInfo]:
    root = ET.fromstring(xml_text)
    hosts: list[HostInfo] = []
    for host_node in root.findall("host"):
        addresses = {node.attrib.get("addrtype", ""): node.attrib.get("addr", "") for node in host_node.findall("address")}
        mac = addresses.get("mac", UNKNOWN)
        vendor = UNKNOWN
        for addr_node in host_node.findall("address"):
            if addr_node.attrib.get("addrtype") == "mac" and addr_node.attrib.get("vendor"):
                vendor = addr_node.attrib["vendor"]
        status_node = host_node.find("status")
        hostnames = host_node.find("hostnames")
        host_info = HostInfo(
            ip=addresses.get("ipv4") or addresses.get("ipv6") or UNKNOWN,
            state=status_node.attrib.get("state", UNKNOWN) if status_node is not None else UNKNOWN,
            hostname=_hostname_from_xml(hostnames),
            mac=mac,
            vendor=vendor,
            os_guess=_os_from_xml(host_node),
        )
        ports_node = host_node.find("ports")
        if ports_node is not None:
            for port_node in ports_node.findall("port"):
                state_node = port_node.find("state")
                service_node = port_node.find("service")
                port_number = int(port_node.attrib.get("portid", "0"))
                scripts = _scripts_from_xml(port_node)
                host_info.ports.append(
                    _assess_port(
                        PortInfo(
                            port=port_number,
                            protocol=port_node.attrib.get("protocol", UNKNOWN),
                            state=state_node.attrib.get("state", UNKNOWN) if state_node is not None else UNKNOWN,
                            service=service_node.attrib.get("name", UNKNOWN) if service_node is not None else UNKNOWN,
                            product=service_node.attrib.get("product", "") if service_node is not None else "",
                            version=service_node.attrib.get("version", "") if service_node is not None else "",
                            extrainfo=service_node.attrib.get("extrainfo", "") if service_node is not None else "",
                            script_output=scripts,
                        )
                    )
                )
        hosts.append(host_info)
    return hosts


def _merge_hosts(discovered: list[HostInfo], scanned: list[HostInfo]) -> list[HostInfo]:
    merged: dict[str, HostInfo] = {}
    for host in discovered + scanned:
        if not host.ip or host.ip == UNKNOWN:
            continue
        current = merged.get(host.ip)
        if current is None:
            merged[host.ip] = host
            continue
        current.state = _prefer(current.state, host.state)
        current.hostname = _prefer(current.hostname, host.hostname)
        current.mac = _prefer(current.mac, host.mac)
        current.vendor = _prefer(current.vendor, host.vendor)
        current.os_guess = _prefer(current.os_guess, host.os_guess)
        current.hostname_sources = tuple(dict.fromkeys([*current.hostname_sources, *host.hostname_sources]))
        by_key = {(port.protocol, port.port): port for port in current.ports}
        for port in host.ports:
            by_key[(port.protocol, port.port)] = port
        current.ports = sorted(by_key.values(), key=lambda item: (item.protocol, item.port))
    return sorted(merged.values(), key=lambda item: _ip_sort_key(item.ip))


def _finalize_scan(result: ScanResult) -> ScanResult:
    gateway = default_gateway()
    hosts = _merge_hosts(result.hosts, [])
    for host in hosts:
        _enrich_host(host, gateway)
    return ScanResult(hosts=hosts, engine=result.engine, message=result.message, gateway=gateway)


def _enrich_host(host: HostInfo, gateway: str) -> None:
    if not host.vendor or host.vendor == UNKNOWN:
        host.vendor = _vendor_from_mac(host.mac)
    names = _resolve_hostnames(host.ip, host.hostname)
    host.hostname_sources = tuple(names)
    if names:
        host.hostname = _clean_hostname(names[0])
    elif not host.hostname:
        host.hostname = UNKNOWN

    host.device_type = _guess_device_type(host, gateway)
    host.ports = [_assess_port(port) for port in host.ports]
    host.risk_score, host.risk_level = _host_risk(host, gateway)


def _prefer(old: str, new: str) -> str:
    if new and new != UNKNOWN:
        return new
    return old


def _target_list(hosts: list[HostInfo]) -> str:
    return " ".join(host.ip for host in hosts if host.ip and host.ip != UNKNOWN)


def _ip_sort_key(ip: str) -> tuple[int, ...]:
    try:
        address = ipaddress.ip_address(ip)
        if isinstance(address, ipaddress.IPv4Address):
            return tuple(int(part) for part in ip.split("."))
    except Exception:
        pass
    return (999,)


def _discover_with_scapy(target: str) -> ScanResult:
    try:
        from scapy.all import ARP, Ether, conf, srp
    except ImportError as exc:
        raise ImportError("Scapy paketi kurulu değil") from exc

    conf.verb = 0
    answered, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target), timeout=5, retry=2)
    hosts: list[HostInfo] = []
    for _, received in answered:
        mac = str(received.hwsrc)
        hosts.append(
            HostInfo(
                ip=str(received.psrc),
                state="up",
                mac=mac,
                vendor=_vendor_from_mac(mac),
                hostname=_reverse_dns(str(received.psrc)),
            )
        )
    return ScanResult(hosts=hosts, engine="Scapy ARP")


def _assess_port(port: PortInfo) -> PortInfo:
    base_score, base_risk, base_recommendation = PORT_RISK_RULES.get(port.port, (0, "", ""))
    cve_score, cve_hint, cve_recommendation = _version_risk_hint(port)
    score = max(base_score, cve_score)
    risk = base_risk
    recommendation = base_recommendation
    if cve_hint and cve_score >= base_score:
        risk = cve_hint
        recommendation = cve_recommendation
    elif cve_hint:
        risk = f"{base_risk} | {cve_hint}" if base_risk else cve_hint
        recommendation = f"{base_recommendation} {cve_recommendation}".strip()
    return PortInfo(
        port=port.port,
        protocol=port.protocol,
        state=port.state,
        service=port.service,
        product=port.product,
        version=port.version,
        extrainfo=port.extrainfo,
        risk=risk,
        risk_score=score,
        cve_hint=cve_hint,
        recommendation=recommendation,
        script_output=port.script_output,
    )


def _version_risk_hint(port: PortInfo) -> tuple[int, str, str]:
    text = " ".join([port.service, port.product, port.version, port.extrainfo, port.script_output]).lower()
    if not text.strip():
        return 0, "", ""

    if "vsftpd" in text and "2.3.4" in text:
        return 5, "CVE sinyali: vsftpd 2.3.4 backdoor (CVE-2011-2523)", "Servisi acilen kapatın veya güncel güvenli sürüme geçin."
    if "apache" in text or "httpd" in text:
        version = _version_tuple(text)
        if version[:3] in ((2, 4, 49), (2, 4, 50)):
            return 5, "CVE sinyali: Apache 2.4.49/2.4.50 path traversal/RCE riski", "Apache'yi güncelleyin ve web kök dizini izinlerini kontrol edin."
        if version and version < (2, 4, 54):
            return 3, "Eski Apache httpd sürümü; NVD/CVE doğrulaması önerilir", "Apache'yi güncelleyin ve modül listesini gözden geçirin."
    if "openwrt" in text or "luci" in text:
        version = _version_tuple(text)
        if version and version < (22, 0):
            return 4, "Eski OpenWrt/LuCI sürümü; router yönetim yüzeyi riskli olabilir", "OpenWrt firmware'i güncelleyin ve yönetim panelini LAN/VPN ile sınırlandırın."
        return 3, "OpenWrt/LuCI yönetim paneli açık; sürüm bazlı CVE kontrolü önerilir", "Firmware güncelliğini ve yönetim paneli erişimini kontrol edin."
    if "dropbear" in text:
        version = _version_tuple(text)
        if version and version < (2020, 81):
            return 3, "Eski Dropbear SSH sürümü; CVE kontrolü önerilir", "Firmware/paket güncellemesi yapın."
    if "openssh" in text:
        version = _version_tuple(text)
        if version and version < (7, 4):
            return 4, "Çok eski OpenSSH sürümü; CVE kontrolü yüksek öncelikli", "OpenSSH'i güncelleyin ve zayıf algoritmaları kapatın."
        if version and version < (8, 4):
            return 2, "Eski OpenSSH sürümü; CVE ve zayıf algoritma kontrolü önerilir", "OpenSSH'i güncelleyin ve güvenli cipher/MAC ayarlarını kullanın."
    if "samba" in text:
        version = _version_tuple(text)
        if version and version < (4, 10):
            return 4, "Eski Samba/SMB sürümü; bilinen CVE riski olabilir", "Samba'yı güncelleyin, SMBv1'i kapatın ve paylaşım yetkilerini sınırlandırın."
    if "nginx" in text:
        version = _version_tuple(text)
        if version and version < (1, 20):
            return 2, "Eski nginx sürümü; CVE doğrulaması önerilir", "nginx'i güncelleyin ve TLS/header güvenliğini kontrol edin."
    if "boa" in text or "goahead" in text:
        return 4, "Gömülü cihaz web sunucusu tespit edildi; IoT CVE kontrolü önerilir", "Firmware güncelliğini kontrol edin ve panel erişimini sınırlandırın."
    return 0, "", ""


def _host_risk(host: HostInfo, gateway: str) -> tuple[int, str]:
    score = 0
    if host.ip == gateway:
        score += 1
    for port in host.ports:
        score += port.risk_score
    if len(host.ports) >= 8:
        score += 2
    elif len(host.ports) >= 4:
        score += 1
    score = min(score, 10)
    if score >= 8:
        return score, "Kritik"
    if score >= 5:
        return score, "Yüksek"
    if score >= 3:
        return score, "Orta"
    if score >= 1:
        return score, "Düşük"
    return 0, "Temiz"


def _guess_device_type(host: HostInfo, gateway: str) -> str:
    text = " ".join([host.hostname, host.vendor, host.os_guess, " ".join(port.service for port in host.ports)]).lower()
    ports = {port.port for port in host.ports}
    if host.ip == gateway:
        return "Gateway / Router"
    if any(token in text for token in ("iphone", "ipad", "apple")) and not ports:
        return "Telefon / Tablet"
    if any(token in text for token in ("android", "samsung", "huawei", "xiaomi", "oppo", "vivo")) and not ports:
        return "Telefon / Tablet"
    if any(token in text for token in ("printer", "hp ", "epson", "canon", "brother")) or ports & {515, 631, 9100}:
        return "Yazıcı"
    if any(token in text for token in ("openwrt", "router", "gateway", "castlenet", "tp-link", "zyxel", "ubiquiti")):
        return "Ağ Cihazı"
    if ports & {80, 443, 8080, 8443} and ports & {53, 67, 68}:
        return "Router / Ağ Servisi"
    if ports & {139, 445, 3389}:
        return "Windows / Dosya Paylaşımı"
    if ports & {22}:
        return "Linux / Sunucu"
    if ports:
        return "Servis Sunucusu"
    return UNKNOWN


def _resolve_hostnames(ip: str, current: str = UNKNOWN) -> list[str]:
    candidates: list[str] = []
    if current and current != UNKNOWN:
        candidates.append(current)
    for name in (_reverse_dns(ip), _mdns_name(ip), _netbios_name(ip), _socket_fqdn(ip)):
        if name and name != UNKNOWN:
            candidates.append(name)
    cleaned: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        name = _clean_hostname(candidate)
        key = name.lower()
        if not name or key == ip or key in seen:
            continue
        seen.add(key)
        cleaned.append(name)
    return cleaned


def _clean_hostname(value: str) -> str:
    value = value.strip().rstrip(".")
    if not value or value == UNKNOWN:
        return ""
    return value


def _vendor_from_mac(mac: str) -> str:
    if not mac or mac == UNKNOWN:
        return UNKNOWN
    try:
        from manuf import manuf

        parser = manuf.MacParser()
        vendor = parser.get_manuf(mac)
        if vendor:
            return str(vendor)
    except Exception:
        pass
    return _vendor_from_fallback(mac)


def _vendor_from_fallback(mac: str) -> str:
    normalized = _normalize_oui(mac)
    return COMMON_OUI_FALLBACKS.get(normalized, UNKNOWN)


def _normalize_oui(mac: str) -> str:
    hex_chars = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(hex_chars) < 6:
        return ""
    return ":".join(hex_chars[index:index + 2] for index in range(0, 6, 2))


def _reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return UNKNOWN


def _socket_fqdn(ip: str) -> str:
    try:
        name = socket.getfqdn(ip)
    except Exception:
        return UNKNOWN
    return name if name and name != ip else UNKNOWN


def _mdns_name(ip: str) -> str:
    if platform.system() != "Linux" or not shutil.which("avahi-resolve-address"):
        return UNKNOWN
    result = _run_command(["avahi-resolve-address", ip], timeout=3)
    if not result:
        return UNKNOWN
    parts = result.split()
    if len(parts) >= 2:
        return parts[1]
    return UNKNOWN


def _netbios_name(ip: str) -> str:
    system = platform.system()
    if system == "Linux":
        if shutil.which("nmblookup"):
            result = _run_command(["nmblookup", "-A", ip], timeout=4)
            name = _parse_nmblookup(result)
            if name:
                return name
        if shutil.which("nbtscan"):
            result = _run_command(["nbtscan", "-v", ip], timeout=4)
            name = _parse_nbtscan(result)
            if name:
                return name
    if system == "Windows":
        result = _run_command(["nbtstat", "-A", ip], timeout=4)
        name = _parse_nmblookup(result)
        if name:
            return name
    return UNKNOWN


def _parse_nmblookup(output: str) -> str:
    for line in output.splitlines():
        if "<00>" not in line or "GROUP" in line.upper():
            continue
        name = line.split("<00>", 1)[0].strip()
        if name and not name.startswith("_"):
            return name
    return ""


def _parse_nbtscan(output: str) -> str:
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower().startswith(("doing", "ip address", "netbios")):
            continue
        parts = stripped.split()
        if len(parts) >= 2 and _looks_like_ip(parts[0]):
            return parts[1]
    return ""


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _hostname_from_nmap(hostnames: list[dict]) -> str:
    for item in hostnames or []:
        name = item.get("name")
        if name:
            return name
    return UNKNOWN


def _hostname_from_xml(hostnames_node: ET.Element | None) -> str:
    if hostnames_node is None:
        return UNKNOWN
    for node in hostnames_node.findall("hostname"):
        if node.attrib.get("name"):
            return node.attrib["name"]
    return UNKNOWN


def _os_from_python_nmap(data: dict) -> str:
    matches = data.get("osmatch", []) or []
    if matches:
        name = matches[0].get("name")
        accuracy = matches[0].get("accuracy")
        if name and accuracy:
            return f"{name} ({accuracy}%)"
        if name:
            return name
    return UNKNOWN


def _os_from_xml(host_node: ET.Element) -> str:
    os_node = host_node.find("os")
    if os_node is None:
        return UNKNOWN
    match = os_node.find("osmatch")
    if match is None:
        return UNKNOWN
    name = match.attrib.get("name")
    accuracy = match.attrib.get("accuracy")
    if name and accuracy:
        return f"{name} ({accuracy}%)"
    return name or UNKNOWN


def _scripts_from_python_nmap(port_data: dict) -> str:
    scripts = port_data.get("script", {}) or {}
    if not scripts:
        return ""
    return " | ".join(f"{key}: {value}" for key, value in scripts.items() if value)


def _scripts_from_xml(port_node: ET.Element) -> str:
    values = []
    for script in port_node.findall("script"):
        script_id = script.attrib.get("id", "")
        output = script.attrib.get("output", "")
        if script_id and output:
            values.append(f"{script_id}: {output}")
    return " | ".join(values)


def _version_tuple(text: str) -> tuple[int, ...]:
    match = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", text)
    if not match:
        return ()
    return tuple(int(part) for part in match.groups(default="0"))


def _run_command(command: list[str], timeout: int = 4) -> str:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            encoding="utf-8",
            errors="replace",
        )
    except Exception:
        return ""
    return (completed.stdout or completed.stderr or "").strip()
