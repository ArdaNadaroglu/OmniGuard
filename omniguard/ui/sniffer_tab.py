from __future__ import annotations

import datetime as dt

from PyQt6.QtCore import QObject, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QBrush
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHeaderView,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from omniguard.sniffer import HttpPostForm, PacketEvent, PacketSniffer, WebVisit, available_interfaces, interface_diagnostics
from omniguard.ui.widgets import MetricCard


FILTER_ALL = "Tümü"
FILTERS = [FILTER_ALL, "HTTP", "HTTPS", "DNS", "TCP", "UDP", "ARP", "ICMP", "WIFI"]


class SnifferSignals(QObject):
    event = pyqtSignal(object)
    error = pyqtSignal(str)


class SnifferTab(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.sniffer = PacketSniffer()
        self.signals = SnifferSignals()
        self.interface_combo = QComboBox()
        self.start_button = QPushButton("Başlat")
        self.stop_button = QPushButton("Durdur")
        self.export_button = QPushButton("PCAP")
        self.sites_button = QPushButton("Girilen Siteler")
        self.posts_button = QPushButton("HTTP POST")
        self.protocol_filter = QComboBox()
        self.status_label = QLabel("Hazır")
        self.status_label.setObjectName("Muted")
        self.interface_hint = QLabel("")
        self.interface_hint.setObjectName("Muted")
        self.interface_hint.setWordWrap(True)
        self.events: list[PacketEvent] = []
        self.web_visits: list[WebVisit] = []
        self.http_posts: list[HttpPostForm] = []
        self.total_card = MetricCard("Toplam Paket", "0", "Yakalanan tüm paketler")
        self.tcp_card = MetricCard("TCP", "0", "Oturum / web / servis trafiği")
        self.udp_card = MetricCard("UDP", "0", "DNS ve hızlı protokoller")
        self.dns_card = MetricCard("DNS", "0", "Sorgu ve cevap sayısı")
        self.http_card = MetricCard("HTTP/HTTPS", "0", "HTTP, SNI ve DNS cache")
        self.arp_card = MetricCard("ARP", "0", "Adres çözme paketleri")
        self.icmp_card = MetricCard("ICMP", "0", "Ping ve kontrol paketleri")
        self.suspicious_arp_card = MetricCard("Şüpheli ARP", "0", "MAC değişimi uyarıları")
        self.event_table = QTableWidget(0, 5)
        self.site_table = QTableWidget(0, 5)
        self.post_table = QTableWidget(0, 6)
        self.detail_tabs = QTabWidget()
        self._build_ui()
        self._wire()
        self.refresh_interfaces()

        self.counter_timer = QTimer(self)
        self.counter_timer.timeout.connect(self._refresh_counters)
        self.counter_timer.start(1000)

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(14)

        toolbar = QFrame()
        toolbar.setObjectName("Panel")
        toolbar_layout = QHBoxLayout(toolbar)
        toolbar_layout.setContentsMargins(14, 12, 14, 12)
        toolbar_layout.setSpacing(10)
        toolbar_layout.addWidget(QLabel("Arayüz"))
        toolbar_layout.addWidget(self.interface_combo, 1)
        toolbar_layout.addWidget(QLabel("Protokol"))
        self.protocol_filter.addItems(FILTERS)
        toolbar_layout.addWidget(self.protocol_filter)
        refresh_button = QPushButton("Yenile")
        refresh_button.clicked.connect(self.refresh_interfaces)
        toolbar_layout.addWidget(refresh_button)
        toolbar_layout.addWidget(self.sites_button)
        toolbar_layout.addWidget(self.posts_button)
        toolbar_layout.addWidget(self.start_button)
        toolbar_layout.addWidget(self.stop_button)
        toolbar_layout.addWidget(self.export_button)
        root.addWidget(toolbar)
        root.addWidget(self.interface_hint)

        cards = QGridLayout()
        cards.setHorizontalSpacing(12)
        cards.setVerticalSpacing(12)
        for index, card in enumerate(
            [
                self.total_card,
                self.tcp_card,
                self.udp_card,
                self.dns_card,
                self.http_card,
                self.arp_card,
                self.icmp_card,
                self.suspicious_arp_card,
            ]
        ):
            cards.addWidget(card, index // 4, index % 4)
        root.addLayout(cards)

        root.addWidget(self.status_label)
        self._prepare_tables()
        self.detail_tabs.addTab(self.event_table, "Canlı Paketler")
        self.detail_tabs.addTab(self.site_table, "Girilen Siteler")
        self.detail_tabs.addTab(self.post_table, "HTTP POST")
        root.addWidget(self.detail_tabs, 1)
        self.stop_button.setEnabled(False)

    def _prepare_tables(self) -> None:
        self.event_table.setHorizontalHeaderLabels(["Saat", "Tip", "Kaynak", "Hedef", "Özet"])
        self.site_table.setHorizontalHeaderLabels(["Saat", "Kaynak IP", "Hedef IP", "Site / Host", "Yöntem"])
        self.post_table.setHorizontalHeaderLabels(["Saat", "Kaynak IP", "Site / Host", "Yol", "Alanlar", "Gövde Özeti"])
        for table in [self.event_table, self.site_table, self.post_table]:
            table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
            table.setAlternatingRowColors(True)
            table.verticalHeader().setVisible(False)
            table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
            table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            table.verticalHeader().setDefaultSectionSize(32)

    def _wire(self) -> None:
        self.start_button.clicked.connect(self.start_sniffer)
        self.stop_button.clicked.connect(self.stop_sniffer)
        self.export_button.clicked.connect(self.export_pcap)
        self.sites_button.clicked.connect(lambda: self.detail_tabs.setCurrentIndex(1))
        self.posts_button.clicked.connect(lambda: self.detail_tabs.setCurrentIndex(2))
        self.protocol_filter.currentTextChanged.connect(lambda _value: self._render_events())
        self.interface_combo.currentTextChanged.connect(lambda _value: self._update_interface_hint())
        self.signals.event.connect(self._add_event)
        self.signals.error.connect(self._sniffer_error)

    def refresh_interfaces(self) -> None:
        current = self.interface_combo.currentText()
        self.interface_combo.clear()
        interfaces = available_interfaces()
        self.interface_combo.addItem("")
        for interface in interfaces:
            self.interface_combo.addItem(interface)
        if current:
            index = self.interface_combo.findText(current)
            if index >= 0:
                self.interface_combo.setCurrentIndex(index)
        self._update_interface_hint()

    def _update_interface_hint(self) -> None:
        selected = self.interface_combo.currentText().strip() or None
        info = interface_diagnostics(selected)
        pieces = [f"Arayüz: {info.name}"]
        if info.is_up is not None:
            pieces.append("up" if info.is_up else "down")
        if info.mode != "Kullanılamıyor":
            pieces.append(f"mod: {info.mode}")
        if info.channel != "Kullanılamıyor":
            pieces.append(f"kanal: {info.channel}")
        if info.mac != "Kullanılamıyor":
            pieces.append(f"MAC: {info.mac}")
        if getattr(info, "is_virtual", False):
            pieces.append("sanal NIC")
        if info.addresses:
            pieces.append("IP: " + ", ".join(info.addresses[:3]))
        notes = [info.note]
        if getattr(info, "capture_scope", ""):
            notes.append(f"Yakalama kapsamı: {info.capture_scope}")
        self.interface_hint.setText(" | ".join(pieces) + "\n" + "\n".join(notes))

    def start_sniffer(self) -> None:
        interface = self.interface_combo.currentText().strip() or None
        self.events.clear()
        self.web_visits.clear()
        self.http_posts.clear()
        self.event_table.setRowCount(0)
        self.site_table.setRowCount(0)
        self.post_table.setRowCount(0)
        self.sniffer.start(interface, self.signals.event.emit, self.signals.error.emit)
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self._update_interface_hint()
        info = interface_diagnostics(interface)
        if getattr(info, "capture_scope", ""):
            self.status_label.setText(f"Paket izleme başladı: {interface or 'varsayılan'} | {info.capture_scope}")
        else:
            self.status_label.setText(f"Paket izleme başladı: {interface or 'varsayılan'}")

    def stop_sniffer(self) -> None:
        self.sniffer.stop()
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.status_label.setText("Paket izleme durdu")

    def export_pcap(self) -> None:
        default_name = f"omniguard-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}.pcap"
        path, _ = QFileDialog.getSaveFileName(self, "PCAP Kaydet", default_name, "PCAP Files (*.pcap)")
        if not path:
            return
        try:
            count = self.sniffer.export_pcap(path)
        except Exception as exc:
            QMessageBox.warning(self, "PCAP", str(exc))
            return
        self.status_label.setText(f"{count} paket PCAP olarak kaydedildi")

    def _add_event(self, event: PacketEvent) -> None:
        self.events.insert(0, event)
        if len(self.events) > 2500:
            del self.events[2000:]
        if event.web_visit is not None:
            self._add_web_visit(event.web_visit)
        if event.http_post is not None:
            self._add_http_post(event.http_post)
        if self._event_matches_filter(event):
            self._insert_event_row(event)
        if event.alert or event.event_type == "QUIC/ECH":
            self.status_label.setText(event.summary)

    def _add_web_visit(self, visit: WebVisit) -> None:
        key = (visit.source_ip, visit.host, visit.path, visit.method)
        for old in self.web_visits[:120]:
            if (old.source_ip, old.host, old.path, old.method) == key:
                return
        self.web_visits.insert(0, visit)
        if len(self.web_visits) > 1000:
            del self.web_visits[800:]
        row = 0
        self.site_table.insertRow(row)
        values = [visit.timestamp, visit.source_ip, visit.destination_ip, _format_host_path(visit), visit.method]
        for column, value in enumerate(values):
            item = QTableWidgetItem(value)
            if visit.method != "DNS":
                item.setForeground(QBrush(QColor("#ff7a86")))
            self.site_table.setItem(row, column, item)
        if self.site_table.rowCount() > 800:
            self.site_table.removeRow(self.site_table.rowCount() - 1)

    def _add_http_post(self, post: HttpPostForm) -> None:
        self.http_posts.insert(0, post)
        if len(self.http_posts) > 600:
            del self.http_posts[500:]
        row = 0
        self.post_table.insertRow(row)
        fields = _format_fields(post.fields)
        values = [post.timestamp, post.source_ip, post.host, post.path, fields, post.raw_preview]
        for column, value in enumerate(values):
            item = QTableWidgetItem(value)
            item.setForeground(QBrush(QColor("#ff7a86")))
            self.post_table.setItem(row, column, item)
        if self.post_table.rowCount() > 500:
            self.post_table.removeRow(self.post_table.rowCount() - 1)
        self.status_label.setText(f"HTTP POST yakalandı: {post.source_ip} -> {post.host}")

    def _render_events(self) -> None:
        self.event_table.setRowCount(0)
        visible = 0
        for event in self.events:
            if self._event_matches_filter(event):
                self._insert_event_row(event)
                visible += 1
                if visible >= 600:
                    break
        self.status_label.setText(f"Filtre: {self.protocol_filter.currentText()} | Görünen olay: {visible}")

    def _event_matches_filter(self, event: PacketEvent) -> bool:
        selected = self.protocol_filter.currentText()
        return selected == FILTER_ALL or selected in event.protocols

    def _insert_event_row(self, event: PacketEvent) -> None:
        row = 0
        self.event_table.insertRow(row)
        values = [event.timestamp, event.event_type, event.source, event.destination, event.summary]
        for column, value in enumerate(values):
            item = QTableWidgetItem(value)
            if event.alert:
                item.setForeground(QBrush(QColor("#ff3347")))
            elif event.event_type.startswith("HTTP") or event.event_type in {"HTTPS", "QUIC/ECH"}:
                item.setForeground(QBrush(QColor("#ff7a86")))
            elif event.event_type == "DNS":
                item.setForeground(QBrush(QColor("#7dd3fc")))
            elif event.event_type == "ARP":
                item.setForeground(QBrush(QColor("#facc15")))
            elif event.event_type == "WiFi":
                item.setForeground(QBrush(QColor("#38bdf8")))
            self.event_table.setItem(row, column, item)
        if self.event_table.rowCount() > 600:
            self.event_table.removeRow(self.event_table.rowCount() - 1)

    def _sniffer_error(self, message: str) -> None:
        self.status_label.setText(message)
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)

    def _refresh_counters(self) -> None:
        stats = self.sniffer.stats_snapshot()
        self.total_card.set_value(str(stats.total), f"Yakalanan tüm paketler | WiFi frame: {stats.wifi_frames}")
        self.tcp_card.set_value(str(stats.tcp), "TCP paketleri")
        self.udp_card.set_value(str(stats.udp), "UDP paketleri")
        self.dns_card.set_value(str(stats.dns), f"Sorgu: {stats.dns} | Cevap IP: {stats.dns_answers}")
        self.http_card.set_value(str(stats.http + stats.https_sites), f"HTTPS site: {stats.https_sites} | Gizli: {stats.encrypted_unknown} | POST: {stats.http_post}")
        self.arp_card.set_value(str(stats.arp), "ARP paketleri")
        self.icmp_card.set_value(str(stats.icmp), "ICMP paketleri")
        self.suspicious_arp_card.set_value(str(stats.suspicious_arp), "Şüpheli ARP paketleri")


def _format_host_path(visit: WebVisit) -> str:
    if visit.path and visit.path != "/":
        return f"{visit.host}{visit.path}"
    return visit.host


def _format_fields(fields: dict[str, str]) -> str:
    if not fields:
        return "Form alanı ayrıştırılamadı"
    return " | ".join(f"{key}: {value}" for key, value in fields.items())
