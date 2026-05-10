from __future__ import annotations

import datetime as dt
import hashlib
import html
import ipaddress
import json
import os
import platform
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .network_scan import RISKY_PORTS
from .utils import UNKNOWN, format_bytes, run_command

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None


NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DATA_DIR = Path(__file__).resolve().parents[1] / "audit_data"
FIM_BASELINE = DATA_DIR / "fim_baseline.json"
NVD_RESULTS_PER_PAGE = 50
NVD_MAX_PAGES_PER_PACKAGE = 5


SEVERITY_WEIGHT = {
    "critical": 18,
    "high": 10,
    "medium": 5,
    "low": 2,
    "info": 0,
}

CATEGORY_CAP = {
    "CVE": 14,
    "Açık Port": 18,
    "Güncellemeler": 16,
    "Firewall": 16,
    "Şifre Politikası": 16,
    "Kullanıcı/Yetki": 18,
    "Dosya Bütünlüğü": 18,
    "Process": 16,
    "Persistence": 18,
    "Dış Bağlantı": 10,
    "IOC": 25,
}


@dataclass(frozen=True)
class CpeHint:
    package_pattern: str
    cpe_part: str
    vendor: str
    product: str
    display_name: str


CPE_HINTS = (
    CpeHint(r"^openssl$", "a", "openssl", "openssl", "OpenSSL"),
    CpeHint(r"^libssl", "a", "openssl", "openssl", "OpenSSL"),
    CpeHint(r"^openssh-(client|server)$", "a", "openbsd", "openssh", "OpenSSH"),
    CpeHint(r"^sudo$", "a", "sudo_project", "sudo", "sudo"),
    CpeHint(r"^bash$", "a", "gnu", "bash", "GNU Bash"),
    CpeHint(r"^curl$", "a", "haxx", "curl", "curl"),
    CpeHint(r"^wget$", "a", "gnu", "wget", "GNU Wget"),
    CpeHint(r"^apache2$", "a", "apache", "http_server", "Apache HTTP Server"),
    CpeHint(r"^nginx", "a", "nginx", "nginx", "nginx"),
    CpeHint(r"^samba", "a", "samba", "samba", "Samba"),
    CpeHint(r"^postgresql", "a", "postgresql", "postgresql", "PostgreSQL"),
    CpeHint(r"^mysql", "a", "oracle", "mysql", "MySQL"),
    CpeHint(r"^python3", "a", "python", "python", "Python"),
    CpeHint(r"^linux-image", "o", "linux", "linux_kernel", "Linux kernel"),
)


@dataclass(frozen=True)
class AuditFinding:
    severity: str
    category: str
    title: str
    detail: str
    recommendation: str
    evidence: str = ""


@dataclass
class SecurityReport:
    generated_at: str
    host: str
    os_name: str
    score: int = 100
    findings: list[AuditFinding] = field(default_factory=list)
    updates: list[dict[str, str]] = field(default_factory=list)
    firewall: list[dict[str, str]] = field(default_factory=list)
    users: list[dict[str, str]] = field(default_factory=list)
    logins: list[dict[str, str]] = field(default_factory=list)
    open_ports: list[dict[str, str]] = field(default_factory=list)
    external_connections: list[dict[str, str]] = field(default_factory=list)
    file_integrity: list[dict[str, str]] = field(default_factory=list)
    suspicious_processes: list[dict[str, str]] = field(default_factory=list)
    persistence: list[dict[str, str]] = field(default_factory=list)
    software: list[dict[str, str]] = field(default_factory=list)
    cves: list[dict[str, str]] = field(default_factory=list)
    iocs: list[dict[str, str]] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {key: 0 for key in ("critical", "high", "medium", "low", "info")}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts


def run_security_audit(include_cve: bool = False, nvd_api_key: str = "") -> SecurityReport:
    report = SecurityReport(
        generated_at=dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        host=socket.gethostname(),
        os_name=f"{platform.system()} {platform.release()} {platform.version()}".strip(),
    )

    _check_updates(report)
    _check_password_policy(report)
    _check_firewall(report)
    _collect_users(report)
    _collect_last_logins(report)
    _collect_open_ports(report)
    _collect_external_connections(report)
    _check_file_integrity(report)
    _check_processes(report)
    _check_persistence(report)
    _collect_software(report)
    _check_iocs(report)
    if include_cve:
        _match_nvd_cves(report, nvd_api_key)
    _score_report(report)
    return report


def export_html_report(report: SecurityReport, path: str | Path) -> None:
    Path(path).write_text(_report_html(report), encoding="utf-8")


def export_pdf_report(report: SecurityReport, path: str | Path) -> None:
    try:
        from PyQt6.QtGui import QPageSize, QTextDocument
        from PyQt6.QtPrintSupport import QPrinter
    except ImportError as exc:
        raise RuntimeError("PDF raporu icin PyQt6 QtPrintSupport gerekli") from exc

    printer = QPrinter(QPrinter.PrinterMode.HighResolution)
    printer.setOutputFormat(QPrinter.OutputFormat.PdfFormat)
    printer.setOutputFileName(str(path))
    printer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    document = QTextDocument()
    document.setHtml(_report_html(report))
    document.print(printer)


def _add_finding(
    report: SecurityReport,
    severity: str,
    category: str,
    title: str,
    detail: str,
    recommendation: str,
    evidence: str = "",
) -> None:
    report.findings.append(
        AuditFinding(
            severity=severity,
            category=category,
            title=title,
            detail=_prefix_once(detail, "Neden riskli:"),
            recommendation=_prefix_once(recommendation, "Nasıl düzeltilir:"),
            evidence=evidence,
        )
    )


def _score_report(report: SecurityReport) -> None:
    category_penalties: dict[str, int] = {}
    for finding in report.findings:
        category_penalties[finding.category] = category_penalties.get(finding.category, 0) + SEVERITY_WEIGHT.get(finding.severity, 0)
    penalty = 0
    for category, value in category_penalties.items():
        penalty += min(value, CATEGORY_CAP.get(category, 14))
    report.score = max(0, min(100, 100 - penalty))


def _prefix_once(value: str, prefix: str) -> str:
    if not value:
        return prefix
    return value if value.startswith(prefix) else f"{prefix} {value}"


def _check_updates(report: SecurityReport) -> None:
    system = platform.system()
    if system == "Linux":
        apt = run_command(["apt", "list", "--upgradable"], timeout=25)
        if apt.ok:
            packages = [line for line in apt.stdout.splitlines() if "/" in line and "Listing" not in line]
            report.updates.append({"kaynak": "apt", "durum": f"{len(packages)} paket güncellenebilir"})
            if packages:
                severity = "high" if len(packages) >= 25 else "medium"
                _add_finding(
                    report,
                    severity,
                    "Güncellemeler",
                    "Eksik sistem güncellemeleri var",
                    f"apt {len(packages)} güncellenebilir paket raporladı; bilinen güvenlik düzeltmeleri eksik kalabilir.",
                    "Kali üzerinde `sudo apt update && sudo apt full-upgrade` planla.",
                    "\n".join(packages[:12]),
                )
        else:
            report.updates.append({"kaynak": "apt", "durum": apt.stderr or "apt kontrolü yapılamadı"})
            _add_finding(report, "low", "Güncellemeler", "Güncelleme kontrolü yapılamadı", "apt komutu başarısız oldu; eksik güvenlik yamaları görünmeyebilir.", "Paket yöneticisini elle kontrol et.", apt.stderr)
    elif system == "Windows":
        hotfix = run_command(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID,InstalledOn | Format-Table -HideTableHeaders",
            ],
            timeout=10,
        )
        service = run_command(
            ["powershell", "-NoProfile", "-Command", "(Get-Service wuauserv -ErrorAction SilentlyContinue).Status"],
            timeout=5,
        )
        report.updates.append({"kaynak": "Windows Update", "durum": f"Servis: {service.stdout or UNKNOWN}"})
        if hotfix.ok and hotfix.stdout:
            report.updates.append({"kaynak": "Son hotfix", "durum": hotfix.stdout})
        if service.ok and "Stopped" in service.stdout:
            _add_finding(report, "medium", "Güncellemeler", "Windows Update servisi durmuş", "wuauserv servisi Stopped durumda; güncellemeler otomatik alınmayabilir.", "Windows Update servisini ve güncelleme politikasını kontrol et.", service.stdout)
    else:
        report.updates.append({"kaynak": system, "durum": "Bu işletim sistemi için otomatik güncelleme kontrolü yok"})


def _check_password_policy(report: SecurityReport) -> None:
    system = platform.system()
    if system == "Linux":
        login_defs = _read_text(Path("/etc/login.defs"))
        common_password = _read_text(Path("/etc/pam.d/common-password"))
        pwquality_conf = _read_text(Path("/etc/security/pwquality.conf"))
        min_len = _extract_login_def(login_defs, "PASS_MIN_LEN")
        max_days = _extract_login_def(login_defs, "PASS_MAX_DAYS")
        min_days = _extract_login_def(login_defs, "PASS_MIN_DAYS")
        warn_age = _extract_login_def(login_defs, "PASS_WARN_AGE")
        report.users.append({"ad": "PASS_MIN_LEN", "rol": min_len or UNKNOWN, "durum": "/etc/login.defs"})
        report.users.append({"ad": "PASS_MAX_DAYS", "rol": max_days or UNKNOWN, "durum": "/etc/login.defs"})
        report.users.append({"ad": "PASS_MIN_DAYS", "rol": min_days or UNKNOWN, "durum": "/etc/login.defs"})
        report.users.append({"ad": "PASS_WARN_AGE", "rol": warn_age or UNKNOWN, "durum": "/etc/login.defs"})
        if min_len and min_len.isdigit() and int(min_len) < 12:
            _add_finding(report, "medium", "Şifre Politikası", "Minimum şifre uzunluğu zayıf", f"PASS_MIN_LEN={min_len}; kısa şifreler brute-force ve parola tahmin saldırılarına daha dayanaksızdır.", "Minimum uzunluğu 12 veya üzeri yap; mümkünse pam_pwquality minlen ile de zorunlu kıl.")
        if max_days and max_days.isdigit() and int(max_days) > 365:
            _add_finding(report, "low", "Şifre Politikası", "Şifre yenileme süresi çok uzun", f"PASS_MAX_DAYS={max_days}; uzun süre değişmeyen parolalar sızıntı sonrası daha uzun süre geçerli kalabilir.", "PASS_MAX_DAYS değerini kurum politikasına göre 90-365 aralığında değerlendir.")

        pwquality_enabled = "pam_pwquality" in common_password
        pw_minlen = _extract_pwquality_value(common_password + "\n" + pwquality_conf, "minlen")
        report.users.append({"ad": "pam_pwquality", "rol": "enabled" if pwquality_enabled else "missing", "durum": f"minlen={pw_minlen or UNKNOWN}"})
        if not pwquality_enabled:
            _add_finding(report, "medium", "Şifre Politikası", "pam_pwquality etkin görünmüyor", "PAM yapılandırmasında pam_pwquality bulunamadı; karmaşıklık ve kalite denetimi uygulanmıyor olabilir.", "libpam-pwquality kurup common-password içinde minlen, ucredit, lcredit, dcredit ve retry ayarlarını etkinleştir.")
        elif pw_minlen and pw_minlen.isdigit() and int(pw_minlen) < 12:
            _add_finding(report, "medium", "Şifre Politikası", "pam_pwquality minlen zayıf", f"pam_pwquality minlen={pw_minlen}; kalite modülü etkin ama minimum uzunluk düşük.", "pam_pwquality minlen değerini 12 veya üzerine çıkar.")

        faillock = _linux_faillock_state()
        report.users.append({"ad": "faillock", "rol": faillock["state"], "durum": faillock["detail"]})
        if faillock["state"] != "enabled":
            _add_finding(report, "medium", "Şifre Politikası", "faillock etkin görünmüyor", "Başarısız giriş denemeleri için hesap kilitleme sinyali bulunamadı; brute-force denemeleri sınırsız kalabilir.", "pam_faillock yapılandırmasını etkinleştir; deny ve unlock_time değerlerini politikanla uyumlu ayarla.")
    elif system == "Windows":
        accounts = run_command(["net", "accounts"], timeout=8)
        report.users.append({"ad": "Windows parola politikası", "rol": "net accounts", "durum": accounts.stdout[:500] if accounts.ok else accounts.stderr})
        text = accounts.stdout.lower()
        length = _first_number_after(text, ["minimum password length", "minimum parola uzunlugu", "minimum sifre uzunlugu"])
        if length is not None and length < 12:
            _add_finding(report, "medium", "Şifre Politikası", "Minimum şifre uzunluğu zayıf", f"Minimum password length={length}; kısa parolalar parola tahmin saldırılarına daha açıktır.", "Yerel/AD parola ilkesinde minimum uzunluğu 12 veya üzeri yap.")
        if accounts.ok and ("lockout threshold: never" in text or "kilitlenme esigi: hicbir zaman" in text):
            _add_finding(report, "medium", "Şifre Politikası", "Hesap kilitleme eşiği yok", "Brute-force denemeleri için kilitlenme eşiği görünmüyor.", "Hesap kilitleme politikasını etkinleştir.")


def _check_firewall(report: SecurityReport) -> None:
    system = platform.system()
    if system == "Windows":
        result = run_command(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-NetFirewallProfile | ForEach-Object { $_.Name + '=' + $_.Enabled }",
            ],
            timeout=8,
        )
        if result.ok:
            for line in result.stdout.splitlines():
                if "=" in line:
                    name, state = line.split("=", 1)
                    report.firewall.append({"profil": name.strip(), "durum": state.strip(), "detay": "Windows Firewall"})
                    if state.strip().lower() != "true":
                        _add_finding(report, "high", "Firewall", f"{name.strip()} firewall kapalı", "Get-NetFirewallProfile Enabled=False döndü; bu profil ağ trafiğini filtrelemiyor olabilir.", "Firewall profilini etkinleştir.")
        else:
            report.firewall.append({"profil": "Windows Firewall", "durum": "unknown", "detay": result.stderr})
    elif system == "Linux":
        ufw = run_command(["ufw", "status"], timeout=5)
        firewalld = run_command(["systemctl", "is-active", "firewalld"], timeout=5)
        nft = run_command(["nft", "list", "ruleset"], timeout=6)
        report.firewall.append({"profil": "ufw", "durum": ufw.stdout.splitlines()[0] if ufw.ok and ufw.stdout else "not available", "detay": ufw.stderr})
        report.firewall.append({"profil": "firewalld", "durum": firewalld.stdout or "not available", "detay": firewalld.stderr})
        has_rules = nft.ok and bool(nft.stdout.strip())
        report.firewall.append({"profil": "nftables", "durum": "rules present" if has_rules else "no rules detected", "detay": nft.stderr})
        if ("inactive" in (ufw.stdout or "").lower()) and firewalld.stdout.strip() != "active" and not has_rules:
            _add_finding(report, "high", "Firewall", "Aktif firewall kural seti bulunamadı", "ufw inactive, firewalld inactive ve nftables boş görünüyor; dinleyen servisler ağdan filtrelenmeden erişilebilir olabilir.", "Kali için ufw/nftables kurallarını amacına göre etkinleştir.")


def _collect_users(report: SecurityReport) -> None:
    system = platform.system()
    if system == "Linux":
        passwd = _read_text(Path("/etc/passwd"))
        group = _read_text(Path("/etc/group"))
        shadow = _read_text(Path("/etc/shadow"))
        shadow_state = _shadow_states(shadow)
        uid0_accounts: list[str] = []
        for line in passwd.splitlines():
            parts = line.split(":")
            if len(parts) < 7:
                continue
            name, uid, gid, home, shell = parts[0], parts[2], parts[3], parts[5], parts[6]
            if uid == "0":
                uid0_accounts.append(name)
            status = shadow_state.get(name, "shadow okunamadı" if not shadow else "bilinmiyor")
            if shell not in ("/usr/sbin/nologin", "/bin/false", "/sbin/nologin"):
                report.users.append({"ad": name, "rol": f"uid={uid}, gid={gid}", "durum": f"{status} | shell={shell} | home={home}"})
            if status == "boş parola":
                _add_finding(report, "critical", "Kullanıcı/Yetki", f"Boş parolalı kullanıcı: {name}", "Shadow kaydında parola alanı boş; hesap parolasız oturum açmaya izin verebilir.", "Hesabı kilitle veya güçlü parola atayıp PAM/SSH politikalarını kontrol et.")
        sudo_users = _group_members(group, "sudo") + _group_members(group, "wheel")
        for user in sudo_users:
            report.users.append({"ad": user, "rol": "sudo/wheel", "durum": "yetkili grup üyesi"})
        if len(uid0_accounts) > 1:
            _add_finding(report, "critical", "Kullanıcı/Yetki", "Birden fazla UID 0 hesabı var", f"UID 0 hesapları: {', '.join(uid0_accounts)}; root dışındaki UID 0 hesapları tam sistem yetkisi verir.", "UID 0 hesaplarını root ile sınırla ve beklenmeyen hesapları devre dışı bırak.")
        _check_sudo_policy(report)
    elif system == "Windows":
        admins = run_command(["net", "localgroup", "administrators"], timeout=8)
        if admins.ok:
            for line in admins.stdout.splitlines():
                clean = line.strip()
                if clean and "---" not in clean and "command completed" not in clean.lower() and "alias name" not in clean.lower():
                    report.users.append({"ad": clean, "rol": "Administrators", "durum": "yerel grup"})


def _collect_last_logins(report: SecurityReport) -> None:
    if platform.system() == "Linux":
        result = run_command(["last", "-n", "10", "-w"], timeout=8)
        if result.ok:
            for line in result.stdout.splitlines()[:10]:
                if line.strip():
                    report.logins.append({"kaynak": "last", "olay": line.strip(), "durum": "ok"})
    elif platform.system() == "Windows":
        result = run_command(
            ["wevtutil", "qe", "Security", "/q:*[System[(EventID=4624)]]", "/c:8", "/f:text"],
            timeout=10,
        )
        report.logins.append({"kaynak": "Security Event 4624", "olay": result.stdout[:1000] if result.ok else result.stderr, "durum": "ok" if result.ok else "failed"})


def _collect_open_ports(report: SecurityReport) -> None:
    if psutil is None:
        _add_finding(report, "low", "Açık Port", "psutil kurulu değil", "Yerel dinleyen portlar okunamadı; ağ yüzeyi eksik raporlanır.", "requirements.txt bağımlılıklarını kur.")
        return
    try:
        connections = psutil.net_connections(kind="inet")
    except Exception as exc:
        _add_finding(report, "low", "Açık Port", "Dinleyen portlar okunamadı", f"psutil net_connections hata verdi: {exc}", "Root/yönetici yetkisiyle tekrar dene.")
        return
    for conn in connections:
        if not conn.laddr:
            continue
        protocol = "tcp" if conn.type == socket.SOCK_STREAM else "udp" if conn.type == socket.SOCK_DGRAM else str(conn.type)
        if protocol == "tcp" and conn.status != psutil.CONN_LISTEN:
            continue
        if protocol == "udp" and conn.raddr:
            continue
        ip = getattr(conn.laddr, "ip", "")
        port = int(getattr(conn.laddr, "port", 0))
        process = _process_name(conn.pid)
        service = _service_name(port, protocol)
        exposure = "external" if ip in ("0.0.0.0", "::", "") else "local"
        risk = RISKY_PORTS.get(port, "")
        reason = risk if risk else ("Tüm arayüzlerde dinliyor" if exposure == "external" else "Yerel arayüzde dinliyor")
        fix = "Gereksizse servisi kapat; gerekiyorsa firewall ile kaynak IP ve arayüzü sınırla." if exposure == "external" else "Servisin beklenen uygulamaya ait olduğunu doğrula."
        report.open_ports.append(
            {
                "protokol": protocol,
                "ip": ip or "*",
                "port": str(port),
                "servis": service,
                "pid": str(conn.pid or ""),
                "process": process,
                "maruziyet": exposure,
                "neden riskli": reason,
                "nasıl düzeltilir": fix,
            }
        )
        if exposure == "external" and risk:
            _add_finding(report, "high", "Açık Port", f"Riskli port dış arayüzde dinliyor: {port}/{protocol}", f"{process} PID={conn.pid or UNKNOWN} {ip}:{port} ({service}) dış arayüzde açık; {risk}.", "Servisi kapat, firewall ile sınırla veya yalnızca gerekli arayüze bağla.")


def _collect_external_connections(report: SecurityReport) -> None:
    if psutil is None:
        return
    try:
        connections = psutil.net_connections(kind="inet")
    except Exception:
        return
    seen: set[tuple[str, int, int | None]] = set()
    for conn in connections:
        if not conn.raddr or conn.status != getattr(psutil, "CONN_ESTABLISHED", "ESTABLISHED"):
            continue
        rip = getattr(conn.raddr, "ip", "")
        rport = int(getattr(conn.raddr, "port", 0))
        if not rip or _is_private_ip(rip):
            continue
        key = (rip, rport, conn.pid)
        if key in seen:
            continue
        seen.add(key)
        report.external_connections.append({"uzak": f"{rip}:{rport}", "process": _process_name(conn.pid), "pid": str(conn.pid or ""), "durum": conn.status})
    if len(report.external_connections) > 25:
        _add_finding(report, "medium", "Dış Bağlantı", "Çok sayıda dış bağlantı var", f"{len(report.external_connections)} established dış bağlantı görüldü; beklenmeyen veri çıkışı veya yoğun bağlantı davranışı olabilir.", "Süreç listesini, hedef IP'leri ve uygulama imzalarını incele.")


def _check_file_integrity(report: SecurityReport) -> None:
    try:
        DATA_DIR.mkdir(exist_ok=True)
    except OSError as exc:
        _add_finding(report, "low", "Dosya Bütünlüğü", "FIM veri klasörü oluşturulamadı", f"FIM baseline klasörü yazılamadı: {exc}", "Proje klasörü yazma izinlerini kontrol et.")
        return
    baseline = _load_baseline()
    current: dict[str, str] = {}
    baseline_created = not baseline
    for item in _fim_targets():
        label, value = item
        digest = _hash_target(label, value)
        row = {"hedef": label, "yol": value, "sha256": digest or UNKNOWN, "durum": "ok"}
        if not digest:
            row["durum"] = "okunamadı"
            report.file_integrity.append(row)
            continue
        current[label] = digest
        previous = baseline.get(label)
        if baseline_created or previous is None:
            row["durum"] = "baseline oluşturuldu"
        elif previous != digest:
            row["durum"] = "değişti"
            _add_finding(report, "high", "Dosya Bütünlüğü", f"Kritik hedef değişti: {label}", f"Önceki SHA256 {previous[:12]}..., yeni {digest[:12]}...; kritik dosya/registry değişimi yetkisiz kalıcılık veya politika değişikliği gösterebilir.", "Değişikliğin beklenen/izinli olup olmadığını kontrol et; değilse dosyayı/anahtarı yedekten doğrula ve olay incelemesi başlat.")
        report.file_integrity.append(row)
    for old_label in sorted(set(baseline) - set(current)):
        _add_finding(report, "medium", "Dosya Bütünlüğü", f"Baseline hedefi kayboldu: {old_label}", "Önceki baseline'da vardı, şimdi okunamadı; silinmiş veya erişim yetkisi değişmiş olabilir.", "Dosya veya registry hedefini kontrol et.")
    if baseline_created:
        try:
            _save_baseline(current)
            _add_finding(report, "info", "Dosya Bütünlüğü", "FIM baseline oluşturuldu", f"{len(current)} hedef için SHA256 baseline kaydedildi.", "Sonraki denetimlerde değişiklikler raporlanacak.")
        except OSError as exc:
            _add_finding(report, "low", "Dosya Bütünlüğü", "FIM baseline kaydedilemedi", f"Baseline dosyası yazılamadı: {exc}", "Proje klasörü yazma izinlerini kontrol et.")


def _check_processes(report: SecurityReport) -> None:
    if psutil is None:
        return
    suspicious_names = {"mimikatz", "meterpreter", "nc", "ncat", "netcat", "socat", "cryptominer", "xmrig"}
    temp_tokens = ("/tmp/", "/var/tmp/", "\\temp\\", "\\appdata\\local\\temp\\")
    try:
        iterator = psutil.process_iter(["pid", "name", "exe", "cmdline", "username", "cpu_percent", "memory_info"])
    except Exception:
        return
    for proc in iterator:
        try:
            info = proc.info
            name = (info.get("name") or "").lower()
            exe = (info.get("exe") or "").lower()
            cmdline = " ".join(info.get("cmdline") or [])
            reason = ""
            if name in suspicious_names:
                reason = "bilinen şüpheli araç adı"
            elif any(token in exe for token in temp_tokens):
                reason = "geçici dizinden çalışan süreç"
            elif ("powershell" in name or "pwsh" in name) and re.search(r"-enc|-encodedcommand", cmdline, re.I):
                reason = "encoded powershell komutu"
            if reason:
                report.suspicious_processes.append(
                    {
                        "pid": str(info.get("pid") or ""),
                        "name": info.get("name") or UNKNOWN,
                        "kullanıcı": info.get("username") or UNKNOWN,
                        "neden riskli": reason,
                        "cmdline": cmdline[:250],
                    }
                )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    if report.suspicious_processes:
        _add_finding(report, "high", "Process", "Şüpheli process işaretleri bulundu", f"{len(report.suspicious_processes)} process incelenmeli; ad, çalıştığı dizin veya komut satırı kötüye kullanım sinyali taşıyor.", "PID, imza, başlatan kullanıcı ve ağ bağlantılarını kontrol et.")


def _check_persistence(report: SecurityReport) -> None:
    system = platform.system()
    if system == "Linux":
        crontab = run_command(["crontab", "-l"], timeout=5)
        if crontab.ok and crontab.stdout:
            report.persistence.append({"tip": "user crontab", "ad": "current user", "detay": crontab.stdout[:500]})
            if "/tmp/" in crontab.stdout or "curl " in crontab.stdout or "wget " in crontab.stdout:
                _add_finding(report, "high", "Persistence", "Şüpheli crontab girdisi", "crontab içinde /tmp/curl/wget kullanımı görüldü; bu desen kötü amaçlı kalıcılık veya payload indirme davranışı olabilir.", "Crontab girdilerini doğrula; beklenmeyen girdileri kaldır ve ilgili dosyaları incele.")
        for cron_path in ("/etc/crontab", "/etc/cron.d", "/etc/cron.daily"):
            path = Path(cron_path)
            if path.is_file():
                report.persistence.append({"tip": "cron", "ad": cron_path, "detay": "var"})
            elif path.is_dir():
                count = len([p for p in path.iterdir() if not p.name.startswith(".")])
                report.persistence.append({"tip": "cron dizini", "ad": cron_path, "detay": f"{count} öğe"})
        enabled = run_command(["systemctl", "list-unit-files", "--state=enabled", "--no-pager", "--no-legend"], timeout=10)
        if enabled.ok:
            lines = [line.strip() for line in enabled.stdout.splitlines() if line.strip()]
            report.persistence.append({"tip": "systemd", "ad": "enabled units", "detay": f"{len(lines)} unit"})
    elif system == "Windows":
        for key in _windows_run_keys():
            result = run_command(["reg", "query", key], timeout=5)
            if result.ok and result.stdout:
                report.persistence.append({"tip": "registry run", "ad": key, "detay": result.stdout[:700]})
        tasks = run_command(["schtasks", "/Query", "/FO", "CSV", "/NH"], timeout=12)
        if tasks.ok:
            count = max(0, len(tasks.stdout.splitlines()))
            report.persistence.append({"tip": "scheduled tasks", "ad": "schtasks", "detay": f"{count} task"})


def _collect_software(report: SecurityReport) -> None:
    system = platform.system()
    if system == "Linux":
        result = run_command(["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\n"], timeout=20)
        if result.ok:
            interesting = ("openssl", "openssh", "sudo", "bash", "curl", "wget", "apache", "nginx", "samba", "mysql", "postgresql", "python3", "linux-image")
            for line in result.stdout.splitlines():
                if "\t" not in line:
                    continue
                name, version = line.split("\t", 1)
                if any(token in name for token in interesting):
                    report.software.append({"ad": name, "sürüm": version, "normalize_sürüm": _normalize_package_version(version), "kaynak": "dpkg"})
                if len(report.software) >= 80:
                    break
    elif system == "Windows":
        script = (
            "$paths=@('HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
            "'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*');"
            "Get-ItemProperty $paths -ErrorAction SilentlyContinue | "
            "Where-Object DisplayName | Select-Object -First 80 DisplayName,DisplayVersion | "
            "ForEach-Object { $_.DisplayName + \"`t\" + $_.DisplayVersion }"
        )
        result = run_command(["powershell", "-NoProfile", "-Command", script], timeout=15)
        if result.ok:
            for line in result.stdout.splitlines():
                if "\t" in line:
                    name, version = line.split("\t", 1)
                    report.software.append({"ad": name, "sürüm": version or UNKNOWN, "normalize_sürüm": _normalize_package_version(version), "kaynak": "registry"})


def _match_nvd_cves(report: SecurityReport, nvd_api_key: str) -> None:
    if requests is None:
        _add_finding(report, "low", "CVE", "requests paketi kurulu değil", "NVD API sorgusu yapılamadı; CVE doğrulaması eksik kalır.", "requirements.txt içindeki requests bağımlılığını kur.")
        return
    candidates = _cpe_candidates(report.software)
    if not candidates:
        _add_finding(report, "info", "CVE", "CPE ile doğrulanabilir paket bulunamadı", "Yazılım envanterinde CPE eşleştirme haritasına giren paket bulunamadı; keyword bazlı tahmin yapılmadı.", "CPE_HINTS haritasına izlemek istediğin ürünleri ekle veya paket adlarını kontrol et.")
        return
    headers = {"User-Agent": "OmniGuard/0.1"}
    if nvd_api_key.strip():
        headers["apiKey"] = nvd_api_key.strip()
    grouped: dict[str, list[dict[str, str]]] = {}
    seen: set[tuple[str, str]] = set()
    for candidate in candidates[:10]:
        for page in range(NVD_MAX_PAGES_PER_PACKAGE):
            try:
                response = _nvd_request(candidate, headers, page * NVD_RESULTS_PER_PAGE)
                if response.status_code == 429:
                    _add_finding(report, "low", "CVE", "NVD rate limit", "NVD API 429 döndü; canlı CVE doğrulaması tamamlanamadı.", "Bir API anahtarı ile veya daha sonra tekrar dene.")
                    return
                response.raise_for_status()
                data = response.json()
            except Exception as exc:
                if page > 0 and grouped.get(candidate["package"]):
                    break
                _add_finding(report, "low", "CVE", "NVD API sorgusu başarısız", f"NVD isteği hata verdi: {exc}", "İnternet/API erişimini ve varsa NVD API anahtarını kontrol et.")
                return
            vulnerabilities = data.get("vulnerabilities", [])
            if not vulnerabilities:
                break
            for item in vulnerabilities:
                cve = item.get("cve", {})
                cve_id = cve.get("id", "")
                if not cve_id or (candidate["package"], cve_id) in seen:
                    continue
                if not _cve_matches_candidate(cve, candidate):
                    continue
                seen.add((candidate["package"], cve_id))
                score, severity = _cve_score(cve)
                description = _cve_description(cve)
                row = {
                    "id": cve_id,
                    "seviye": severity,
                    "score": score,
                    "yayın": cve.get("published", ""),
                    "paket": candidate["package"],
                    "kurulu_sürüm": candidate["version"],
                    "ürün": candidate["display"],
                    "doğrulama": "CPE + sürüm aralığı eşleşti",
                    "açıklama": description[:350],
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                }
                report.cves.append(row)
                grouped.setdefault(candidate["package"], []).append(row)
            if data.get("totalResults", 0) <= (page + 1) * NVD_RESULTS_PER_PAGE:
                break
    for package, rows in grouped.items():
        worst = _worst_cve_severity(rows)
        sample = ", ".join(row["id"] for row in rows[:5])
        installed = rows[0].get("kurulu_sürüm", UNKNOWN)
        _add_finding(
            report,
            _finding_severity_from_cve(worst),
            "CVE",
            f"{package} için doğrulanmış CVE eşleşmeleri",
            f"{package} {installed} için NVD CPE ve sürüm aralığı doğrulamasıyla {len(rows)} CVE eşleşti. Örnek: {sample}.",
            "Paketi dağıtım deposundan güncelle; düzeltme yoksa servis erişimini sınırla, geçici azaltıcı kontroller uygula ve CVE referanslarını incele.",
            "\n".join(row["url"] for row in rows[:8]),
        )


def _nvd_request(candidate: dict[str, str], headers: dict[str, str], start_index: int = 0):
    params = {
        "virtualMatchString": candidate["virtual_match"],
        "resultsPerPage": NVD_RESULTS_PER_PAGE,
        "startIndex": start_index,
    }
    try:
        return requests.get(
            NVD_CVE_URL,
            params=params,
            headers=headers,
            timeout=12,
        )
    except Exception as exc:
        if "ProxyError" not in exc.__class__.__name__:
            raise
        session = requests.Session()
        session.trust_env = False
        return session.get(
            NVD_CVE_URL,
            params=params,
            headers=headers,
            timeout=12,
        )


def _nvd_time(value: dt.datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _check_iocs(report: SecurityReport) -> None:
    ioc_path = DATA_DIR / "ioc.txt"
    if not ioc_path.exists():
        report.iocs.append({"tip": "durum", "değer": str(ioc_path), "eşleşme": "IOC listesi yok"})
        return
    indicators = [line.strip() for line in _read_text(ioc_path).splitlines() if line.strip() and not line.startswith("#")]
    if not indicators:
        report.iocs.append({"tip": "durum", "değer": str(ioc_path), "eşleşme": "IOC listesi boş"})
        return
    haystack = "\n".join(
        [json.dumps(row, ensure_ascii=False) for row in report.external_connections + report.suspicious_processes + report.persistence]
    ).lower()
    for indicator in indicators:
        if indicator.lower() in haystack:
            report.iocs.append({"tip": "eşleşme", "değer": indicator, "eşleşme": "system artifact"})
            _add_finding(report, "critical", "IOC", "IOC eşleşmesi bulundu", f"{indicator} mevcut süreç/bağlantı/persistence kayıtlarında görüldü; bilinen tehdit göstergesiyle temas olabilir.", "İlgili süreç/bağlantı/persistence kaydını izole edip incele.")


def _cpe_candidates(software: list[dict[str, str]]) -> list[dict[str, str]]:
    candidates: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in software:
        package = item.get("ad") or item.get("name") or ""
        raw_version = item.get("sürüm") or item.get("version") or ""
        version = item.get("normalize_sürüm") or _normalize_package_version(raw_version)
        if not package or not version:
            continue
        hint = _cpe_hint_for_package(package)
        if hint is None:
            continue
        key = (hint.vendor, hint.product)
        if key in seen:
            continue
        seen.add(key)
        virtual = f"cpe:2.3:{hint.cpe_part}:{hint.vendor}:{hint.product}:*:*:*:*:*:*:*:*"
        candidates.append(
            {
                "package": package,
                "version": version,
                "raw_version": raw_version,
                "vendor": hint.vendor,
                "product": hint.product,
                "part": hint.cpe_part,
                "display": hint.display_name,
                "virtual_match": virtual,
            }
        )
    return candidates


def _cpe_hint_for_package(package: str) -> CpeHint | None:
    for hint in CPE_HINTS:
        if re.search(hint.package_pattern, package, re.I):
            return hint
    return None


def _cve_matches_candidate(cve: dict[str, Any], candidate: dict[str, str]) -> bool:
    for match in _iter_cpe_matches(cve.get("configurations", [])):
        if not match.get("vulnerable", False):
            continue
        criteria = match.get("criteria", "")
        parts = criteria.split(":")
        if len(parts) < 6:
            continue
        part, vendor, product = parts[2], parts[3], parts[4]
        if part != candidate["part"] or vendor != candidate["vendor"] or product != candidate["product"]:
            continue
        if _version_in_cpe_match(candidate["version"], parts[5], match):
            return True
    return False


def _iter_cpe_matches(nodes: list[dict[str, Any]]):
    for node in nodes:
        for item in node.get("cpeMatch", []) or []:
            yield item
        for child in node.get("nodes", []) or []:
            yield from _iter_cpe_matches([child])


def _version_in_cpe_match(installed: str, cpe_version: str, match: dict[str, Any]) -> bool:
    installed_norm = _normalize_package_version(installed)
    cpe_norm = _normalize_package_version(cpe_version)
    if cpe_norm not in ("", "*", "-") and installed_norm == cpe_norm:
        return True
    start_inc = match.get("versionStartIncluding")
    start_exc = match.get("versionStartExcluding")
    end_inc = match.get("versionEndIncluding")
    end_exc = match.get("versionEndExcluding")
    if not any([start_inc, start_exc, end_inc, end_exc]):
        return False
    if start_inc and _compare_versions(installed_norm, _normalize_package_version(start_inc)) < 0:
        return False
    if start_exc and _compare_versions(installed_norm, _normalize_package_version(start_exc)) <= 0:
        return False
    if end_inc and _compare_versions(installed_norm, _normalize_package_version(end_inc)) > 0:
        return False
    if end_exc and _compare_versions(installed_norm, _normalize_package_version(end_exc)) >= 0:
        return False
    return True


def _normalize_package_version(version: str) -> str:
    value = (version or "").strip()
    if ":" in value:
        value = value.split(":", 1)[1]
    value = re.split(r"[-+~]", value, 1)[0]
    return value.strip().lower()


def _compare_versions(left: str, right: str) -> int:
    left_parts = _version_tokens(left)
    right_parts = _version_tokens(right)
    max_len = max(len(left_parts), len(right_parts))
    for index in range(max_len):
        lval = left_parts[index] if index < len(left_parts) else 0
        rval = right_parts[index] if index < len(right_parts) else 0
        if lval == rval:
            continue
        if isinstance(lval, int) and isinstance(rval, int):
            return -1 if lval < rval else 1
        return -1 if str(lval) < str(rval) else 1
    return 0


def _version_tokens(version: str) -> list[int | str]:
    tokens: list[int | str] = []
    for token in re.findall(r"\d+|[a-zA-Z]+", version):
        tokens.append(int(token) if token.isdigit() else token.lower())
    return tokens or [0]


def _worst_cve_severity(rows: list[dict[str, str]]) -> str:
    order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    return max((row.get("seviye", UNKNOWN) for row in rows), key=lambda item: order.get(item.upper(), 0), default=UNKNOWN)


def _finding_severity_from_cve(severity: str) -> str:
    value = severity.upper()
    if value == "CRITICAL":
        return "critical"
    if value == "HIGH":
        return "high"
    if value == "MEDIUM":
        return "medium"
    return "low"


def _fim_targets() -> list[tuple[str, str]]:
    if platform.system() == "Windows":
        targets = [("hosts", r"C:\Windows\System32\drivers\etc\hosts")]
        targets.extend((f"registry:{key}", key) for key in _windows_run_keys())
        return targets
    if platform.system() == "Linux":
        return [
            ("/etc/passwd", "/etc/passwd"),
            ("/etc/group", "/etc/group"),
            ("/etc/sudoers", "/etc/sudoers"),
            ("/etc/ssh/sshd_config", "/etc/ssh/sshd_config"),
            ("/etc/crontab", "/etc/crontab"),
        ]
    return []


def _hash_target(label: str, value: str) -> str:
    if label.startswith("registry:"):
        result = run_command(["reg", "query", value], timeout=5)
        if not result.ok:
            return ""
        return hashlib.sha256(result.stdout.encode("utf-8", errors="replace")).hexdigest()
    path = Path(value)
    if not path.exists() or not path.is_file():
        return ""
    try:
        digest = hashlib.sha256()
        with path.open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return ""


def _load_baseline() -> dict[str, str]:
    try:
        data = json.loads(FIM_BASELINE.read_text(encoding="utf-8"))
        return {str(key): str(value) for key, value in data.items()}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_baseline(data: dict[str, str]) -> None:
    FIM_BASELINE.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _extract_pwquality_value(text: str, key: str) -> str:
    pattern = re.compile(rf"(?:^|\s){re.escape(key)}\s*=\s*([^\s#]+)", re.M)
    match = pattern.search(text)
    return match.group(1) if match else ""


def _linux_faillock_state() -> dict[str, str]:
    files = [
        Path("/etc/security/faillock.conf"),
        Path("/etc/pam.d/common-auth"),
        Path("/etc/pam.d/system-auth"),
        Path("/etc/pam.d/password-auth"),
    ]
    text = "\n".join(_read_text(path) for path in files)
    if "pam_faillock" not in text and "faillock" not in text:
        return {"state": "missing", "detail": "pam_faillock/faillock girdisi bulunamadı"}
    deny = _extract_pwquality_value(text, "deny")
    unlock = _extract_pwquality_value(text, "unlock_time")
    detail = f"deny={deny or UNKNOWN}, unlock_time={unlock or UNKNOWN}"
    if deny and deny.isdigit() and int(deny) > 5:
        return {"state": "weak", "detail": detail}
    return {"state": "enabled", "detail": detail}


def _shadow_states(shadow: str) -> dict[str, str]:
    states: dict[str, str] = {}
    for line in shadow.splitlines():
        parts = line.split(":")
        if len(parts) < 2:
            continue
        name, password = parts[0], parts[1]
        if password == "":
            states[name] = "boş parola"
        elif password.startswith(("!", "*")):
            states[name] = "kilitli"
        else:
            states[name] = "parola hash var"
    return states


def _check_sudo_policy(report: SecurityReport) -> None:
    sudo_text = _read_text(Path("/etc/sudoers"))
    sudo_dir = Path("/etc/sudoers.d")
    if sudo_dir.is_dir():
        for item in sudo_dir.iterdir():
            if item.is_file() and not item.name.startswith("."):
                sudo_text += "\n" + _read_text(item)
    if "NOPASSWD" in sudo_text:
        _add_finding(report, "high", "Kullanıcı/Yetki", "NOPASSWD sudo kuralı var", "sudoers içinde NOPASSWD görüldü; yetki yükseltme parola sormadan yapılabilir.", "Gerekmiyorsa NOPASSWD kuralını kaldır; gerekiyorsa komut bazlı ve kullanıcı bazlı daralt.")
    for line in sudo_text.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        if "ALL=(ALL" in clean and "ALL" in clean.split()[-1]:
            report.users.append({"ad": "sudoers", "rol": "geniş sudo kuralı", "durum": clean[:220]})


def _extract_login_def(text: str, key: str) -> str:
    for line in text.splitlines():
        clean = line.strip()
        if clean.startswith("#"):
            continue
        parts = clean.split()
        if len(parts) >= 2 and parts[0] == key:
            return parts[1]
    return ""


def _group_members(group_text: str, group_name: str) -> list[str]:
    for line in group_text.splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[0] == group_name:
            return [item for item in parts[3].split(",") if item]
    return []


def _first_number_after(text: str, labels: list[str]) -> int | None:
    for label in labels:
        idx = text.find(label)
        if idx < 0:
            continue
        match = re.search(r"(\d+)", text[idx : idx + 80])
        if match:
            return int(match.group(1))
    return None


def _process_name(pid: int | None) -> str:
    if psutil is None or not pid:
        return UNKNOWN
    try:
        return psutil.Process(pid).name()
    except Exception:
        return UNKNOWN


def _service_name(port: int, protocol: str) -> str:
    try:
        return socket.getservbyport(port, protocol)
    except OSError:
        return UNKNOWN


def _is_private_ip(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
        return address.is_private or address.is_loopback or address.is_link_local or address.is_multicast
    except ValueError:
        return True


def _windows_run_keys() -> list[str]:
    return [
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    ]


def _cve_score(cve: dict[str, Any]) -> tuple[str, str]:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        values = metrics.get(key) or []
        if values:
            data = values[0].get("cvssData", {})
            severity = values[0].get("cvssData", {}).get("baseSeverity") or values[0].get("baseSeverity") or UNKNOWN
            score = data.get("baseScore", UNKNOWN)
            return str(score), str(severity)
    return UNKNOWN, UNKNOWN


def _cve_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions", [])
    for item in descriptions:
        if item.get("lang") == "en":
            return item.get("value", "")
    return descriptions[0].get("value", "") if descriptions else ""


def _report_html(report: SecurityReport) -> str:
    counts = report.severity_counts
    return f"""
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>OmniGuard Security Report</title>
  <style>
    body {{ background:#07080b; color:#f4f5f7; font-family:Segoe UI,Arial,sans-serif; margin:28px; }}
    h1, h2 {{ color:#ff3347; }}
    .score {{ font-size:48px; font-weight:800; }}
    .panel {{ border:1px solid #3a1119; border-radius:8px; padding:16px; margin:14px 0; background:#101116; }}
    table {{ width:100%; border-collapse:collapse; margin-top:10px; }}
    th, td {{ border-bottom:1px solid #2a2e38; padding:8px; text-align:left; vertical-align:top; }}
    th {{ color:#ff7a86; }}
    .critical,.high {{ color:#ff3347; font-weight:700; }}
    .medium {{ color:#facc15; }}
    .low {{ color:#7dd3fc; }}
  </style>
</head>
<body>
  <h1>OmniGuard Güvenlik Raporu</h1>
  <div class="panel">
    <div>Host: {html.escape(report.host)}</div>
    <div>OS: {html.escape(report.os_name)}</div>
    <div>Oluşturma: {html.escape(report.generated_at)}</div>
    <div class="score">{report.score}/100</div>
    <div>Critical: {counts['critical']} | High: {counts['high']} | Medium: {counts['medium']} | Low: {counts['low']}</div>
  </div>
  {_html_findings(report.findings)}
  {_html_table("Açık Portlar", report.open_ports)}
  {_html_table("Dış Bağlantılar", report.external_connections)}
  {_html_table("Dosya Bütünlüğü", report.file_integrity)}
  {_html_table("Şüpheli Process", report.suspicious_processes)}
  {_html_table("Persistence", report.persistence)}
  {_html_table("NVD CVE Eşleşmeleri", report.cves)}
</body>
</html>
"""


def _html_findings(findings: list[AuditFinding]) -> str:
    rows = []
    for finding in findings:
        rows.append(
            "<tr>"
            f"<td class='{html.escape(finding.severity)}'>{html.escape(finding.severity.upper())}</td>"
            f"<td>{html.escape(finding.category)}</td>"
            f"<td>{html.escape(finding.title)}</td>"
            f"<td>{html.escape(finding.detail)}</td>"
            f"<td>{html.escape(finding.recommendation)}</td>"
            "</tr>"
        )
    return "<div class='panel'><h2>Bulgular</h2><table><tr><th>Seviye</th><th>Kategori</th><th>Başlık</th><th>Neden Riskli</th><th>Nasıl Düzeltilir</th></tr>" + "".join(rows) + "</table></div>"


def _html_table(title: str, rows: list[dict[str, str]]) -> str:
    if not rows:
        return f"<div class='panel'><h2>{html.escape(title)}</h2><p>Kayıt yok.</p></div>"
    columns = list(rows[0].keys())
    header = "".join(f"<th>{html.escape(col)}</th>" for col in columns)
    body = []
    for row in rows:
        body.append("<tr>" + "".join(f"<td>{html.escape(str(row.get(col, '')))}</td>" for col in columns) + "</tr>")
    return f"<div class='panel'><h2>{html.escape(title)}</h2><table><tr>{header}</tr>{''.join(body)}</table></div>"
