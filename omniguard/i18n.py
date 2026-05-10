from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QAbstractButton, QComboBox, QGroupBox, QLabel, QLineEdit, QTabWidget, QTableWidget, QWidget


ENGLISH: dict[str, str] = {
    "Hazır": "Ready",
    "Başlat": "Start",
    "Durdur": "Stop",
    "Yenile": "Refresh",
    "Tara": "Scan",
    "Yerel Ağ": "Local Network",
    "Hedef": "Target",
    "Arayüz": "Interface",
    "Protokol": "Protocol",
    "Tümü": "All",
    "Canlı Paketler": "Live Packets",
    "Girilen Siteler": "Visited Sites",
    "HTTP POST": "HTTP POST",
    "HTTPS site": "HTTPS site",
    "Toplam Paket": "Total Packets",
    "Yakalanan tüm paketler": "All captured packets",
    "Oturum / web / servis trafiği": "Session / web / service traffic",
    "DNS ve hızlı protokoller": "DNS and fast protocols",
    "Sorgu sayısı": "Query count",
    "Şifresiz istekler": "Plaintext requests",
    "Adres çözme paketleri": "Address resolution packets",
    "Ping ve kontrol paketleri": "Ping and control packets",
    "Şüpheli ARP": "Suspicious ARP",
    "MAC değişimi uyarıları": "MAC change alerts",
    "Saat": "Time",
    "Tip": "Type",
    "Kaynak": "Source",
    "Hedef": "Destination",
    "Özet": "Summary",
    "Kaynak IP": "Source IP",
    "Hedef IP": "Destination IP",
    "Site / Host": "Site / Host",
    "Yöntem": "Method",
    "Yol": "Path",
    "Alanlar": "Fields",
    "Gövde Özeti": "Body Summary",
    "CPU": "CPU",
    "RAM": "RAM",
    "Yerel IP": "Local IP",
    "Depolama": "Storage",
    "Anlık kullanım": "Live usage",
    "Aktif ağ arayüzü": "Active network interface",
    "İlk bağlı disk": "First mounted disk",
    "CPU kullanımı": "CPU usage",
    "RAM kullanımı": "RAM usage",
    "Bilgiler okunuyor...": "Reading system information...",
    "Gerçek sistem verileri güncellendi": "Live system data updated",
    "Ağ Bilgileri": "Network Information",
    "Sistem Bilgileri": "System Information",
    "Donanım Bilgileri": "Hardware Information",
    "Diğer Faydalı Bilgiler": "Other Useful Information",
    "MAC adresi": "MAC address",
    "Yerel IP adresi": "Local IP address",
    "Subnet mask": "Subnet mask",
    "Gateway": "Gateway",
    "DNS sunucuları": "DNS servers",
    "Bağlantı türü": "Connection type",
    "Ağ kartı adı": "Network adapter name",
    "İşletim sistemi": "Operating system",
    "Bilgisayar adı": "Computer name",
    "Kullanıcı adı": "Username",
    "Sistem mimarisi": "System architecture",
    "Boot zamanı": "Boot time",
    "Sistem uptime": "System uptime",
    "İşlemci modeli": "CPU model",
    "Çekirdek sayısı": "Core count",
    "RAM toplam": "Total RAM",
    "RAM kullanım oranı": "RAM usage",
    "GPU modeli": "GPU model",
    "Diskler ve kapasiteleri": "Disks and capacities",
    "Batarya durumu": "Battery status",
    "Ekran çözünürlüğü": "Screen resolution",
    "Program açılış saati": "Program start time",
    "Kurulu Python versiyonu": "Installed Python version",
    "LAN Cihazları": "LAN Devices",
    "Cihaz Detayı": "Device Details",
    "Cihaz Detayi": "Device Details",
    "Açık Portlar ve Servisler": "Open Ports and Services",
    "Durum": "Status",
    "Marka": "Vendor",
    "Risk": "Risk",
    "Servis": "Service",
    "Versiyon": "Version",
    "Not": "Note",
    "OS tahmini": "OS guess",
    "Riskli port sayısı": "Risky port count",
    "Denetimi Başlat": "Start Audit",
    "NVD CVE doğrula": "Verify NVD CVE",
    "NVD API key opsiyonel": "NVD API key optional",
    "Güvenlik Skoru": "Security Score",
    "Denetim bekleniyor": "Waiting for audit",
    "Acil bulgu": "Urgent finding",
    "Yüksek risk": "High risk",
    "Orta risk": "Medium risk",
    "Düşük risk": "Low risk",
    "Açık Port": "Open Port",
    "Yerel dinleyen port": "Local listening port",
    "Dış Bağlantı": "External Connection",
    "Doğrulanmış eşleşme": "Verified match",
    "Akıllı Risk Analizi": "Smart Risk Analysis",
    "Seviye": "Severity",
    "Kategori": "Category",
    "Başlık": "Title",
    "Neden Riskli": "Why Risky",
    "Nasıl Düzeltilir": "How to Fix",
    "Güncelleme": "Updates",
    "Kullanıcı": "Users",
    "Son Giriş": "Last Logins",
    "Yazılım": "Software",
    "Kriptografi": "Cryptography",
    "Hash Analizi ve VirusTotal": "Hash Analysis and VirusTotal",
    "Şifre Üretici ve Güvenlik Skoru": "Password Generator and Security Score",
    "Şifrelenecek veya çözülecek dosya": "File to encrypt or decrypt",
    "Çıktı dosyası": "Output file",
    "AES anahtarı için parola": "Password for AES key",
    "Hash analizi yapılacak dosya": "File to hash",
    "VirusTotal API anahtarı": "VirusTotal API key",
    "Dosya seçip hash hesaplayın": "Select a file and calculate hash",
    "AES-256 Şifrele": "AES-256 Encrypt",
    "Şifre Çöz": "Decrypt",
    "Çıktı": "Output",
    "Dosya": "File",
    "MD5 / SHA-256 Hesapla": "Calculate MD5 / SHA-256",
    "Alan": "Field",
    "Değer": "Value",
    "VirusTotal Sorgula": "Query VirusTotal",
    "Uzunluk": "Length",
    "Sembol": "Symbol",
    "Üret": "Generate",
    "Kopyala": "Copy",
    "Güvenliği ölçülecek şifre": "Password to score",
    "Şifre Skoru": "Password Score",
    "Yerel analiz": "Local analysis",
    "Hazır": "Ready",
    "SHA-256 ile sorgu": "Query by SHA-256",
    "Dosya parmak izi": "File fingerprint",
}


def translate_text(text: str, language: str) -> str:
    if language != "en" or not text:
        return text
    if text in ENGLISH:
        return ENGLISH[text]
    for tr, en in ENGLISH.items():
        if text.startswith(tr + ":"):
            return en + text[len(tr):]
    return text


def apply_widget_language(root: QWidget, language: str) -> None:
    for widget in [root, *root.findChildren(QWidget)]:
        _translate_widget(widget, language)


def _original(obj: object, key: str, value: str) -> str:
    prop = f"omniguard_original_{key}"
    stored = obj.property(prop) if hasattr(obj, "property") else None
    if stored is None:
        obj.setProperty(prop, value)
        return value
    return str(stored)


def _translate_widget(widget: QWidget, language: str) -> None:
    if isinstance(widget, QLabel):
        original = _original(widget, "text", widget.text())
        widget.setText(translate_text(original, language))
    if isinstance(widget, QAbstractButton):
        original = _original(widget, "text", widget.text())
        widget.setText(translate_text(original, language))
    if isinstance(widget, QGroupBox):
        original = _original(widget, "title", widget.title())
        widget.setTitle(translate_text(original, language))
    if isinstance(widget, QLineEdit):
        original = _original(widget, "placeholder", widget.placeholderText())
        widget.setPlaceholderText(translate_text(original, language))
    if isinstance(widget, QComboBox):
        originals = widget.property("omniguard_original_items")
        if originals is None:
            originals = [widget.itemText(index) for index in range(widget.count())]
            widget.setProperty("omniguard_original_items", originals)
        for index, original in enumerate(originals):
            if index < widget.count():
                widget.setItemText(index, translate_text(str(original), language))
    if isinstance(widget, QTabWidget):
        originals = widget.property("omniguard_original_tabs")
        if originals is None:
            originals = [widget.tabText(index) for index in range(widget.count())]
            widget.setProperty("omniguard_original_tabs", originals)
        for index, original in enumerate(originals):
            if index < widget.count():
                widget.setTabText(index, translate_text(str(original), language))
    if isinstance(widget, QTableWidget):
        headers = widget.property("omniguard_original_headers")
        if headers is None:
            headers = []
            for index in range(widget.columnCount()):
                item = widget.horizontalHeaderItem(index)
                headers.append(item.text() if item is not None else "")
            widget.setProperty("omniguard_original_headers", headers)
        for index, original in enumerate(headers):
            item = widget.horizontalHeaderItem(index)
            if item is not None:
                item.setText(translate_text(str(original), language))