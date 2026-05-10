from __future__ import annotations

import datetime as dt
import ipaddress
import platform
import shutil
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qsl

from .utils import UNKNOWN


SENSITIVE_FIELD_NAMES = (
    "password",
    "passwd",
    "pass",
    "pwd",
    "token",
    "secret",
    "api_key",
    "apikey",
    "authorization",
    "auth",
    "session",
    "cookie",
)


@dataclass(frozen=True)
class InterfaceInfo:
    name: str
    is_up: bool | None = None
    mac: str = UNKNOWN
    addresses: tuple[str, ...] = ()
    mode: str = UNKNOWN
    channel: str = UNKNOWN
    is_wireless: bool = False
    is_monitor: bool = False
    is_virtual: bool = False
    capture_scope: str = ""
    note: str = ""


@dataclass(frozen=True)
class WebVisit:
    timestamp: str
    source_ip: str
    destination_ip: str
    host: str
    path: str = ""
    method: str = "DNS"


@dataclass(frozen=True)
class HttpPostForm:
    timestamp: str
    source_ip: str
    destination_ip: str
    host: str
    path: str
    fields: dict[str, str]
    raw_preview: str = ""


@dataclass(frozen=True)
class PacketEvent:
    timestamp: str
    event_type: str
    source: str
    destination: str
    summary: str
    alert: bool = False
    protocols: tuple[str, ...] = field(default_factory=tuple)
    web_visit: WebVisit | None = None
    http_post: HttpPostForm | None = None


@dataclass
class TrafficStats:
    total: int = 0
    tcp: int = 0
    udp: int = 0
    dns: int = 0
    http: int = 0
    arp: int = 0
    icmp: int = 0
    suspicious_arp: int = 0
    http_post: int = 0
    https_sites: int = 0
    dns_answers: int = 0
    encrypted_unknown: int = 0
    wifi_frames: int = 0


EventCallback = Callable[[PacketEvent], None]
ErrorCallback = Callable[[str], None]


def available_interfaces() -> list[str]:
    names: set[str] = set()
    try:
        from scapy.all import get_if_list

        names.update(get_if_list())
    except Exception:
        pass
    try:
        import psutil

        names.update(psutil.net_if_addrs().keys())
    except Exception:
        pass
    return sorted(names, key=_interface_sort_key)


def interface_diagnostics(interface: str | None) -> InterfaceInfo:
    name = (interface or "").strip()
    if not name:
        return InterfaceInfo(
            "varsayılan",
            note="Varsayılan arayüz seçildi; işletim sistemi hangi arayüzden trafik alacağını belirler.",
        )

    is_up: bool | None = None
    mac = UNKNOWN
    addresses: list[str] = []
    try:
        import psutil

        stats = psutil.net_if_stats().get(name)
        if stats is not None:
            is_up = bool(stats.isup)
        for addr in psutil.net_if_addrs().get(name, []):
            family_text = str(addr.family)
            value = getattr(addr, "address", "") or ""
            if not value:
                continue
            if "AF_LINK" in family_text or "AF_PACKET" in family_text:
                mac = value
            elif "." in value or ":" in value:
                addresses.append(value.split("%", 1)[0])
    except Exception:
        pass

    mode, channel = _wireless_mode_channel(name)
    lower = name.lower()
    is_wireless = bool(mode != UNKNOWN or lower.startswith(("wl", "wlan")) or "wifi" in lower or "wireless" in lower)
    is_monitor = "monitor" in mode.lower() or lower.endswith("mon")
    is_virtual = _is_virtual_nic(mac)
    capture_scope = _capture_scope(name, mac, is_wireless, is_monitor, is_virtual)
    note = _interface_note(name, mac, is_wireless, is_monitor, mode, is_virtual)
    return InterfaceInfo(
        name=name,
        is_up=is_up,
        mac=mac,
        addresses=tuple(addresses),
        mode=mode,
        channel=channel,
        is_wireless=is_wireless,
        is_monitor=is_monitor,
        is_virtual=is_virtual,
        capture_scope=capture_scope,
        note=note,
    )


class PacketSniffer:
    def __init__(self) -> None:
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._packets: list[object] = []
        self._lock = threading.Lock()
        self._ip_mac: dict[str, str] = {}
        self._ip_to_domain: dict[str, str] = {}
        self._domain_to_ips: dict[str, set[str]] = {}
        self.stats = TrafficStats()
        self.packet_count = 0
        self.alert_count = 0

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self, interface: str | None, on_event: EventCallback, on_error: ErrorCallback) -> None:
        if self.running:
            return
        self._stop_event.clear()
        with self._lock:
            self.stats = TrafficStats()
            self.packet_count = 0
            self.alert_count = 0
            self._ip_mac.clear()
            self._ip_to_domain.clear()
            self._domain_to_ips.clear()
        self._thread = threading.Thread(
            target=self._run,
            args=(interface or None, on_event, on_error),
            daemon=True,
            name="omniguard-sniffer",
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)

    def export_pcap(self, path: str | Path) -> int:
        try:
            from scapy.all import wrpcap
        except ImportError as exc:
            raise RuntimeError("Scapy kurulu olmadığı için PCAP dışa aktarılamadı") from exc
        with self._lock:
            packets = list(self._packets)
        wrpcap(str(path), packets)
        return len(packets)

    def stats_snapshot(self) -> TrafficStats:
        with self._lock:
            return TrafficStats(**self.stats.__dict__)

    def _run(self, interface: str | None, on_event: EventCallback, on_error: ErrorCallback) -> None:
        try:
            from scapy.all import sniff
        except ImportError:
            on_error("Scapy paketi kurulu değil. Paket izleyici için `pip install scapy` gerekli.")
            return

        diagnostics = interface_diagnostics(interface)
        request_monitor = bool(diagnostics.is_wireless and not diagnostics.is_monitor)
        try:
            while not self._stop_event.is_set():
                sniff_kwargs = {
                    "iface": interface,
                    "prn": lambda packet: self._handle_packet(packet, on_event),
                    "store": False,
                    "timeout": 1,
                    "count": 25,
                    "promisc": True,
                }
                # Arayüz zaten monitor moddaysa libpcap/tcpdump tarafında tekrar monitor isteği
                # bazı sürücülerde "doesn't support monitor mode" hatası üretebiliyor.
                if request_monitor:
                    sniff_kwargs["monitor"] = True
                try:
                    sniff(**sniff_kwargs)
                except TypeError:
                    sniff_kwargs.pop("monitor", None)
                    sniff_kwargs.pop("promisc", None)
                    sniff(**sniff_kwargs)
                except Exception as exc:
                    if "monitor mode" in str(exc).lower() and "monitor" in sniff_kwargs:
                        sniff_kwargs.pop("monitor", None)
                        sniff(**sniff_kwargs)
                    else:
                        raise
        except PermissionError:
            on_error("Paket dinleme için yönetici/root yetkisi gerekli. Kali'de root yetkili kısayol ile açın.")
        except OSError as exc:
            on_error(f"Paket dinleme başlatılamadı: {exc}")
        except Exception as exc:
            on_error(f"Paket izleyici hata verdi: {exc}")

    def _handle_packet(self, packet: object, on_event: EventCallback) -> None:
        with self._lock:
            self._packets.append(packet)
            if len(self._packets) > 10000:
                del self._packets[:1000]

        event = self._packet_to_event(packet)
        if event is not None:
            on_event(event)

    def _packet_to_event(self, packet: object) -> PacketEvent | None:
        try:
            from scapy.all import ARP, DNS, DNSQR, DNSRR, Dot11, Dot11Elt, ICMP, IP, IPv6, Raw, TCP, UDP
        except ImportError:
            return None

        timestamp = dt.datetime.now().strftime("%H:%M:%S")
        is_wifi = packet.haslayer(Dot11)
        is_tcp = packet.haslayer(TCP)
        is_udp = packet.haslayer(UDP)
        is_arp = packet.haslayer(ARP)
        is_icmp = packet.haslayer(ICMP)
        src, dst = _packet_endpoints(packet, IP, IPv6)
        wifi_event = _wifi_event(packet, Dot11, Dot11Elt, timestamp) if is_wifi else None

        is_dns_query = False
        dns_answer_count = 0
        dns_summary = ""
        dns_visit: WebVisit | None = None
        if packet.haslayer(DNS):
            dns = packet[DNS]
            if getattr(dns, "qr", 1) == 0 and packet.haslayer(DNSQR):
                query = _dns_name(packet[DNSQR].qname)
                dns_summary = f"Sorgu: {query}"
                dns_visit = WebVisit(timestamp, src, dst, query, "", "DNS")
                is_dns_query = True
            elif getattr(dns, "qr", 0) == 1:
                dns_answer_count = self._learn_dns_answers(packet, DNS, DNSRR)

        http_summary = ""
        http_visit: WebVisit | None = None
        http_post: HttpPostForm | None = None
        https_summary = ""
        https_visit: WebVisit | None = None
        encrypted_unknown = False
        if (is_tcp or is_udp) and packet.haslayer(Raw):
            source_port = 0
            destination_port = 0
            if is_tcp:
                tcp = packet[TCP]
                source_port = int(getattr(tcp, "sport", 0))
                destination_port = int(getattr(tcp, "dport", 0))
            elif is_udp:
                udp = packet[UDP]
                source_port = int(getattr(udp, "sport", 0))
                destination_port = int(getattr(udp, "dport", 0))
            payload = bytes(packet[Raw].load)

            if is_tcp and (destination_port == 80 or source_port == 80):
                parsed_http = _parse_http_request(payload, timestamp, src, dst)
                if parsed_http is not None:
                    http_summary, http_visit, http_post = parsed_http

            if destination_port == 443 or source_port == 443:
                if is_tcp:
                    sni = _parse_tls_sni(payload)
                    if sni:
                        https_visit = WebVisit(timestamp, src, dst, sni, "", "HTTPS/SNI")
                        https_summary = f"HTTPS site: {sni}"
                if not https_summary:
                    cached = self._domain_for_ip(dst if destination_port == 443 else src)
                    if cached:
                        method = "HTTPS/DNS" if is_tcp else "QUIC/DNS"
                        https_visit = WebVisit(timestamp, src, dst, cached, "", method)
                        https_summary = f"{method} site: {cached}"
                    elif is_udp:
                        encrypted_unknown = True

        suspicious_arp = False
        arp_event: PacketEvent | None = None
        if is_arp:
            arp = packet[ARP]
            source_ip = str(getattr(arp, "psrc", UNKNOWN))
            source_mac = str(getattr(arp, "hwsrc", UNKNOWN))
            with self._lock:
                previous = self._ip_mac.get(source_ip)
                self._ip_mac[source_ip] = source_mac
            suspicious_arp = bool(previous and previous.lower() != source_mac.lower())
            if suspicious_arp:
                arp_event = PacketEvent(
                    timestamp,
                    "ARP Uyarısı",
                    source_ip,
                    "LAN",
                    f"Aynı IP için MAC değişti: {previous} -> {source_mac}",
                    True,
                    ("ARP",),
                )
            else:
                arp_event = PacketEvent(timestamp, "ARP", source_ip, "LAN", f"{source_ip} = {source_mac}", False, ("ARP",))

        with self._lock:
            self.stats.total += 1
            if is_wifi:
                self.stats.wifi_frames += 1
            if is_tcp:
                self.stats.tcp += 1
            if is_udp:
                self.stats.udp += 1
            if is_dns_query:
                self.stats.dns += 1
            if dns_answer_count:
                self.stats.dns_answers += dns_answer_count
            if http_summary:
                self.stats.http += 1
            if http_post is not None:
                self.stats.http_post += 1
            if https_summary:
                self.stats.https_sites += 1
            if encrypted_unknown:
                self.stats.encrypted_unknown += 1
            if is_arp:
                self.stats.arp += 1
            if is_icmp:
                self.stats.icmp += 1
            if suspicious_arp:
                self.stats.suspicious_arp += 1
            self.packet_count = self.stats.total
            self.alert_count = self.stats.suspicious_arp

        if arp_event is not None:
            return arp_event
        if is_dns_query:
            return PacketEvent(timestamp, "DNS", src, dst, dns_summary, False, _protocols("DNS", is_tcp, is_udp), dns_visit)
        if http_summary:
            event_type = "HTTP POST" if http_post is not None else "HTTP"
            return PacketEvent(timestamp, event_type, src, dst, http_summary, False, _protocols("HTTP", is_tcp, is_udp), http_visit, http_post)
        if https_summary:
            proto = "UDP" if is_udp else "TCP"
            return PacketEvent(timestamp, "HTTPS", src, dst, https_summary, False, ("HTTPS", proto), https_visit)
        if encrypted_unknown:
            return PacketEvent(
                timestamp,
                "QUIC/ECH",
                src,
                dst,
                "Alan adı görülemedi; QUIC, DoH veya ECH kullanılıyor olabilir.",
                False,
                ("HTTPS", "UDP"),
            )
        if is_icmp:
            return PacketEvent(timestamp, "ICMP", src, dst, "ICMP paketi", False, ("ICMP",))
        if is_tcp:
            tcp = packet[TCP]
            summary = f"{getattr(tcp, 'sport', '')} -> {getattr(tcp, 'dport', '')} | Flags: {getattr(tcp, 'flags', '')}"
            return PacketEvent(timestamp, "TCP", src, dst, summary, False, ("TCP",))
        if is_udp:
            udp = packet[UDP]
            summary = f"{getattr(udp, 'sport', '')} -> {getattr(udp, 'dport', '')}"
            return PacketEvent(timestamp, "UDP", src, dst, summary, False, ("UDP",))
        if wifi_event is not None:
            return wifi_event

        return None

    def _learn_dns_answers(self, packet: object, dns_layer: object, rr_layer: object) -> int:
        dns = packet[dns_layer]
        count = 0
        answers = int(getattr(dns, "ancount", 0) or 0)
        for index in range(answers):
            try:
                answer = dns.an[index]
            except Exception:
                continue
            rrname = _dns_name(getattr(answer, "rrname", ""))
            rdata = getattr(answer, "rdata", "")
            if isinstance(rdata, bytes):
                rdata = rdata.decode("utf-8", errors="replace")
            ip_value = str(rdata)
            try:
                ipaddress.ip_address(ip_value)
            except ValueError:
                continue
            if not rrname:
                continue
            with self._lock:
                self._ip_to_domain[ip_value] = rrname
                self._domain_to_ips.setdefault(rrname, set()).add(ip_value)
            count += 1
        return count

    def _domain_for_ip(self, ip_value: str) -> str:
        with self._lock:
            return self._ip_to_domain.get(ip_value, "")


def _interface_sort_key(name: str) -> tuple[int, str]:
    lower = name.lower()
    if lower.endswith("mon") or "monitor" in lower:
        return (0, lower)
    if lower.startswith(("wlan", "wl")):
        return (1, lower)
    if lower.startswith(("eth", "en")):
        return (2, lower)
    return (3, lower)


def _wireless_mode_channel(interface: str) -> tuple[str, str]:
    if platform.system() != "Linux":
        return UNKNOWN, UNKNOWN
    if shutil.which("iw"):
        result = _run_command(["iw", "dev", interface, "info"])
        if result:
            mode = UNKNOWN
            channel = UNKNOWN
            for line in result.splitlines():
                stripped = line.strip()
                if stripped.startswith("type "):
                    mode = stripped.split(None, 1)[1]
                elif stripped.startswith("channel "):
                    channel = stripped.split(None, 1)[1]
            return mode, channel
    if shutil.which("iwconfig"):
        result = _run_command(["iwconfig", interface])
        if result:
            mode = UNKNOWN
            channel = UNKNOWN
            for part in result.replace("\n", " ").split():
                if part.startswith("Mode:"):
                    mode = part.split(":", 1)[1]
                elif part.startswith("Channel"):
                    channel = part.split("=", 1)[-1]
            return mode, channel
    return UNKNOWN, UNKNOWN


def _is_virtual_nic(mac: str) -> bool:
    normalized = mac.lower().replace("-", ":")
    virtual_prefixes = (
        "08:00:27",  # VirtualBox
        "00:05:69",
        "00:0c:29",
        "00:1c:14",
        "00:50:56",  # VMware
        "52:54:00",  # QEMU/KVM
        "00:15:5d",  # Hyper-V
    )
    return any(normalized.startswith(prefix) for prefix in virtual_prefixes)


def _capture_scope(name: str, mac: str, is_wireless: bool, is_monitor: bool, is_virtual: bool) -> str:
    lower = name.lower()
    if is_wireless and is_monitor:
        return "Kablosuz monitor mod: ham WiFi frame'leri görebilir; şifreli WPA/WPA2 içeriklerini otomatik çözmez."
    if is_wireless:
        return "Kablosuz managed mod: çoğunlukla yalnızca bu cihazın kendi trafiğini gösterir."
    if lower.startswith(("eth", "en")) and is_virtual:
        return "Sanal ethernet/VM: genelde yalnızca Kali, host makine ve broadcast trafiği görünür; telefonların unicast web trafiği bu karta gelmez."
    if lower.startswith(("eth", "en")):
        return "Ethernet: yalnızca bu porta fiziksel olarak ulaşan trafik görünür; switch/router diğer cihazların unicast trafiğini bu porta kopyalamaz."
    return "Yakalama kapsamı seçilen arayüzün ağ topolojisine bağlıdır."


def _interface_note(name: str, mac: str, is_wireless: bool, is_monitor: bool, mode: str, is_virtual: bool) -> str:
    lower = name.lower()
    if is_wireless and is_monitor:
        return (
            "Monitor mod algılandı. Arayüz adı wlan0 veya wlan0mon olabilir; listede hangisi monitor görünüyorsa onu seçin. "
            "Kanal hedef ağla aynı değilse paket gelmez. Test için arayüz zaten monitor ise tcpdump komutunda -I kullanmayın. WPA/WPA2 trafiği şifreliyse site/DNS içeriği çözülemeyebilir."
        )
    if is_wireless:
        return (
            "Kablosuz arayüz managed modda görünüyor. Bu mod genelde yalnızca bu cihazın trafiğini gösterir; "
            "diğer cihazlar için monitor arayüzü seçin. Bazı sistemlerde adı wlan0mon olur, bazılarında wlan0 monitor moda dönüşür."
        )
    if lower.startswith(("eth", "en")) and is_virtual:
        return (
            f"Sanal ethernet/VM adaptörü algılandı ({mac}). Bu noktada annenizin telefonu gibi diğer LAN cihazlarının HTTP/HTTPS trafiği bu karta ulaşmaz; "
            "OmniGuard yalnızca gördüğü paketleri analiz eder. Yetkili tüm-LAN izleme için uygulama gateway/router üzerinde, bridge üzerinde veya switch port mirror/TAP noktasında çalışmalıdır."
        )
    if lower.startswith(("eth", "en")):
        return (
            "Ethernet arayüzde pasif dinleme modern switch/router topolojisinde çoğunlukla yalnızca bu makineye gelen/giden ve broadcast trafiğini gösterir. "
            "Diğer cihazların web trafiği için yetkili router/AP yakalama, bridge, TAP veya port mirror gerekir."
        )
    return "Bu arayüzde görülen trafik işletim sistemi ve ağ topolojisine bağlıdır."


def _run_command(command: list[str]) -> str:
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=2, check=False, encoding="utf-8", errors="replace")
    except Exception:
        return ""
    if completed.returncode != 0:
        return completed.stdout.strip() or completed.stderr.strip()
    return completed.stdout.strip()


def _protocols(primary: str, is_tcp: bool, is_udp: bool) -> tuple[str, ...]:
    protocols = [primary]
    if is_tcp:
        protocols.append("TCP")
    if is_udp:
        protocols.append("UDP")
    return tuple(protocols)


def _packet_endpoints(packet: object, ip_layer: object, ipv6_layer: object) -> tuple[str, str]:
    if packet.haslayer(ip_layer):
        return str(packet[ip_layer].src), str(packet[ip_layer].dst)
    if packet.haslayer(ipv6_layer):
        return str(packet[ipv6_layer].src), str(packet[ipv6_layer].dst)
    return UNKNOWN, UNKNOWN


def _wifi_event(packet: object, dot11_layer: object, dot11_elt_layer: object, timestamp: str) -> PacketEvent:
    dot11 = packet[dot11_layer]
    source = str(getattr(dot11, "addr2", "") or getattr(dot11, "addr3", "") or UNKNOWN)
    destination = str(getattr(dot11, "addr1", "") or UNKNOWN)
    frame_type = int(getattr(dot11, "type", -1))
    subtype = int(getattr(dot11, "subtype", -1))
    protected = bool(int(getattr(dot11, "FCfield", 0) or 0) & 0x40)
    ssid = _wifi_ssid(packet, dot11_elt_layer)

    if frame_type == 0 and subtype == 8:
        summary = f"Beacon yayını: {ssid or 'SSID gizli'}"
    elif frame_type == 0 and subtype == 4:
        summary = f"Probe isteği: {ssid or 'SSID belirtilmedi'}"
    elif frame_type == 0 and subtype == 5:
        summary = f"Probe cevabı: {ssid or 'SSID belirtilmedi'}"
    elif frame_type == 2:
        summary = "WiFi veri frame'i"
        if protected:
            summary += " (şifreli)"
    else:
        summary = f"802.11 frame | tip: {frame_type} | alt tip: {subtype}"
        if protected:
            summary += " | şifreli"

    return PacketEvent(timestamp, "WiFi", source, destination, summary, False, ("WIFI",))


def _wifi_ssid(packet: object, dot11_elt_layer: object) -> str:
    try:
        elt = packet.getlayer(dot11_elt_layer)
        while elt is not None:
            if int(getattr(elt, "ID", -1)) == 0:
                raw = getattr(elt, "info", b"") or b""
                if isinstance(raw, bytes):
                    return raw.decode("utf-8", errors="replace").strip("\x00")
                return str(raw).strip("\x00")
            elt = getattr(elt, "payload", None)
            if not getattr(elt, "name", "") == "802.11 Information Element":
                break
    except Exception:
        return ""
    return ""


def _dns_name(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip(".")
    return str(value).rstrip(".")


def _parse_http_request(payload: bytes, timestamp: str, src: str, dst: str) -> tuple[str, WebVisit, HttpPostForm | None] | None:
    try:
        text = payload.decode("latin-1", errors="replace")
    except Exception:
        return None
    lines = text.splitlines()
    first_line = lines[0].strip() if lines else ""
    methods = ("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ")
    if not first_line.startswith(methods):
        return None

    parts = first_line.split()
    method = parts[0].upper() if parts else "HTTP"
    path = parts[1] if len(parts) > 1 else "/"
    headers, body = _split_http_payload(text)
    host = headers.get("host", "") or dst
    visit = WebVisit(timestamp, src, dst, host, path, method)

    if method == "POST":
        fields = _parse_form_fields(body, headers.get("content-type", ""))
        preview = _safe_preview(body)
        form = HttpPostForm(timestamp, src, dst, host, path, fields, preview)
        field_names = ", ".join(fields.keys()) if fields else "form gövdesi"
        return f"Şifresiz HTTP POST: {host}{path} | Alanlar: {field_names}", visit, form

    return f"Şifresiz HTTP: {method} {host}{path}", visit, None


def _parse_tls_sni(payload: bytes) -> str:
    if len(payload) < 9 or payload[0] != 0x16:
        return ""
    record_length = int.from_bytes(payload[3:5], "big")
    record_end = min(len(payload), 5 + record_length)
    if record_end <= 5 or payload[5] != 0x01:
        return ""
    pos = 9
    if pos + 34 > record_end:
        return ""
    pos += 2 + 32
    if pos + 1 > record_end:
        return ""
    session_id_length = payload[pos]
    pos += 1 + session_id_length
    if pos + 2 > record_end:
        return ""
    cipher_suites_length = int.from_bytes(payload[pos:pos + 2], "big")
    pos += 2 + cipher_suites_length
    if pos + 1 > record_end:
        return ""
    compression_methods_length = payload[pos]
    pos += 1 + compression_methods_length
    if pos + 2 > record_end:
        return ""
    extensions_length = int.from_bytes(payload[pos:pos + 2], "big")
    pos += 2
    extensions_end = min(record_end, pos + extensions_length)

    while pos + 4 <= extensions_end:
        extension_type = int.from_bytes(payload[pos:pos + 2], "big")
        extension_length = int.from_bytes(payload[pos + 2:pos + 4], "big")
        pos += 4
        extension_end = pos + extension_length
        if extension_end > extensions_end:
            return ""
        if extension_type == 0x0000:
            return _parse_sni_extension(payload[pos:extension_end])
        pos = extension_end
    return ""


def _parse_sni_extension(data: bytes) -> str:
    if len(data) < 5:
        return ""
    list_length = int.from_bytes(data[0:2], "big")
    pos = 2
    list_end = min(len(data), pos + list_length)
    while pos + 3 <= list_end:
        name_type = data[pos]
        name_length = int.from_bytes(data[pos + 1:pos + 3], "big")
        pos += 3
        name_end = pos + name_length
        if name_end > list_end:
            return ""
        if name_type == 0:
            hostname = data[pos:name_end].decode("ascii", errors="ignore").strip().rstrip(".")
            return hostname.lower()
        pos = name_end
    return ""


def _split_http_payload(text: str) -> tuple[dict[str, str], str]:
    header_text, separator, body = text.partition("\r\n\r\n")
    if not separator:
        header_text, separator, body = text.partition("\n\n")
    headers: dict[str, str] = {}
    for line in header_text.splitlines()[1:80]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return headers, body


def _parse_form_fields(body: str, content_type: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    lowered = content_type.lower()
    if "application/x-www-form-urlencoded" in lowered or "=" in body:
        for key, value in parse_qsl(body, keep_blank_values=True, errors="replace"):
            clean_key = key.strip()[:80]
            if not clean_key:
                continue
            fields[clean_key] = _mask_if_sensitive(clean_key, value.strip())
    return fields


def _mask_if_sensitive(key: str, value: str) -> str:
    lowered = key.lower()
    if any(name in lowered for name in SENSITIVE_FIELD_NAMES):
        return "••••••"
    return value[:160]


def _safe_preview(body: str) -> str:
    preview = body.replace("\r", " ").replace("\n", " ").strip()
    if not preview:
        return ""
    parts = []
    for item in preview.split("&")[:12]:
        if "=" not in item:
            parts.append(item[:80])
            continue
        key, value = item.split("=", 1)
        parts.append(f"{key}={_mask_if_sensitive(key, value)}")
    return "&".join(parts)[:500]
