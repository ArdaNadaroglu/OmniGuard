from __future__ import annotations

import math

from PyQt6.QtCore import QThread, Qt, pyqtSignal
from PyQt6.QtGui import QBrush, QColor, QFont, QPainter, QPen
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QGraphicsEllipseItem,
    QGraphicsLineItem,
    QGraphicsScene,
    QGraphicsTextItem,
    QGraphicsView,
    QHeaderView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QTabWidget,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from omniguard import network_scan
from omniguard.i18n import translate_text
from omniguard.network_scan import HostInfo, PortInfo
from omniguard.ui.widgets import InfoSection
from omniguard.utils import UNKNOWN


class ScanThread(QThread):
    ready = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, target: str) -> None:
        super().__init__()
        self.target = target

    def run(self) -> None:
        try:
            self.ready.emit(network_scan.scan_network(self.target))
        except Exception as exc:
            self.failed.emit(str(exc))


class NetworkTab(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.scan_thread: ScanThread | None = None
        self.language = "tr"
        self.hosts: list[HostInfo] = []
        self.current_host: HostInfo | None = None
        self.gateway = UNKNOWN
        self.target_input = QLineEdit(network_scan.default_target())
        self.status_label = QLabel("Hazır")
        self.status_label.setObjectName("Muted")
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        self.host_table = QTableWidget(0, 8)
        self.detail_section = InfoSection("Cihaz Detayı")
        self.port_table = QTableWidget(0, 8)
        self.port_tabs = QTabWidget()
        self.port_detail = QTextEdit()
        self.topology_scene = QGraphicsScene(self)
        self.topology_view = QGraphicsView(self.topology_scene)
        self.scan_button = QPushButton("Tara")
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(14)

        toolbar = QFrame()
        toolbar.setObjectName("Panel")
        toolbar_layout = QHBoxLayout(toolbar)
        toolbar_layout.setContentsMargins(14, 12, 14, 12)
        toolbar_layout.setSpacing(10)
        toolbar_layout.addWidget(QLabel("Hedef"))
        toolbar_layout.addWidget(self.target_input, 1)
        local_button = QPushButton("Yerel Ağ")
        local_button.clicked.connect(self._fill_local_target)
        self.scan_button.clicked.connect(self.start_scan)
        toolbar_layout.addWidget(local_button)
        toolbar_layout.addWidget(self.scan_button)
        root.addWidget(toolbar)

        status_row = QHBoxLayout()
        status_row.addWidget(self.status_label)
        status_row.addWidget(self.progress)
        root.addLayout(status_row)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._build_hosts_panel())
        splitter.addWidget(self._build_details_panel())
        splitter.setSizes([820, 620])
        root.addWidget(splitter, 1)

    def _build_hosts_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        title = QLabel("LAN Cihazları")
        title.setObjectName("Accent")
        layout.addWidget(title)

        self.host_table.setHorizontalHeaderLabels(["IP", "Durum", "Hostname", "Cihaz", "MAC", "Marka", "Risk", "Seviye"])
        self.host_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.host_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.host_table.setAlternatingRowColors(True)
        self.host_table.verticalHeader().setVisible(False)
        self.host_table.verticalHeader().setDefaultSectionSize(32)
        self.host_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.host_table.itemSelectionChanged.connect(self._selection_changed)
        layout.addWidget(self.host_table, 1)
        return panel

    def _build_details_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        layout.addWidget(self.detail_section, 0)

        detail_splitter = QSplitter(Qt.Orientation.Vertical)
        detail_splitter.addWidget(self._build_ports_panel())
        detail_splitter.addWidget(self._build_topology_panel())
        detail_splitter.setSizes([360, 520])
        layout.addWidget(detail_splitter, 1)
        return panel

    def _build_ports_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        ports_title = QLabel("Açık Portlar, Servisler ve Risk")
        ports_title.setObjectName("Accent")
        layout.addWidget(ports_title)
        self.port_table.setHorizontalHeaderLabels(["Port", "Proto", "Durum", "Servis", "Versiyon", "Risk", "CVE/İpucu", "Öneri"])
        self.port_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.port_table.setAlternatingRowColors(True)
        self.port_table.verticalHeader().setVisible(False)
        self.port_table.verticalHeader().setDefaultSectionSize(34)
        self.port_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.port_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        header = self.port_table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for column in (0, 1, 2, 3):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        self.port_table.itemClicked.connect(self._port_clicked)

        self.port_detail.setReadOnly(True)
        self.port_detail.setMinimumHeight(170)
        self.port_detail.setPlaceholderText("Risk satırına tıklayınca tam açıklama burada görünür.")

        self.port_tabs.addTab(self.port_table, "Port Tablosu")
        self.port_tabs.addTab(self.port_detail, "Risk Detayı")
        layout.addWidget(self.port_tabs, 1)
        return panel

    def _build_topology_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        topology_title = QLabel("Ağ Topolojisi Haritası")
        topology_title.setObjectName("Accent")
        layout.addWidget(topology_title)
        self.topology_view.setMinimumHeight(430)
        self.topology_view.setObjectName("Panel")
        self.topology_view.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.topology_view.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.topology_view.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        layout.addWidget(self.topology_view, 1)
        legend = QLabel("Renkler: yeşil temiz, mavi düşük, turuncu orta, pembe yüksek, kırmızı kritik. Haritayı sürükleyerek gezebilirsiniz.")
        legend.setObjectName("Muted")
        legend.setWordWrap(True)
        layout.addWidget(legend)
        return panel

    def set_language(self, language: str) -> None:
        self.language = language
        selected = self.host_table.selectionModel().selectedRows() if self.host_table.selectionModel() else []
        if selected and selected[0].row() < len(self.hosts):
            self._show_host(self.hosts[selected[0].row()])

    def _t(self, text: str) -> str:
        return translate_text(text, self.language)

    def _fill_local_target(self) -> None:
        self.target_input.setText(network_scan.default_target())

    def start_scan(self) -> None:
        if self.scan_thread and self.scan_thread.isRunning():
            return
        target = self.target_input.text().strip()
        self.status_label.setText(f"Tarama başladı: {target}")
        self.scan_button.setEnabled(False)
        self.progress.setVisible(True)
        self.progress.setRange(0, 0)
        self.host_table.setRowCount(0)
        self.port_table.setRowCount(0)
        self.port_detail.clear()
        self.topology_scene.clear()
        self.detail_section.set_items([])
        self.scan_thread = ScanThread(target)
        self.scan_thread.ready.connect(self._scan_ready)
        self.scan_thread.failed.connect(self._scan_failed)
        self.scan_thread.start()

    def _scan_ready(self, result: object) -> None:
        self.hosts = list(result.hosts)
        self.gateway = getattr(result, "gateway", UNKNOWN) or UNKNOWN
        self._populate_hosts()
        self._render_topology()
        suffix = f" | {result.message}" if result.message else ""
        gateway = f" | Gateway: {self.gateway}" if self.gateway != UNKNOWN else ""
        self.status_label.setText(f"{len(self.hosts)} cihaz bulundu ({result.engine}){gateway}{suffix}")
        self.scan_button.setEnabled(True)
        self.progress.setVisible(False)
        self.progress.setRange(0, 100)
        if self.hosts:
            self.host_table.selectRow(0)

    def _scan_failed(self, message: str) -> None:
        self.status_label.setText(message)
        self.scan_button.setEnabled(True)
        self.progress.setVisible(False)
        self.progress.setRange(0, 100)

    def _populate_hosts(self) -> None:
        self.host_table.setRowCount(len(self.hosts))
        for row, host in enumerate(self.hosts):
            values = [
                host.ip,
                host.state,
                host.hostname,
                host.device_type,
                host.mac,
                host.vendor,
                str(host.risk_score),
                host.risk_level,
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value or UNKNOWN)
                if host.risk_score:
                    item.setForeground(_risk_brush(host.risk_score))
                self.host_table.setItem(row, column, item)

    def _selection_changed(self) -> None:
        selected = self.host_table.selectionModel().selectedRows()
        if not selected:
            return
        row = selected[0].row()
        if row >= len(self.hosts):
            return
        self._show_host(self.hosts[row])

    def _show_host(self, host: HostInfo) -> None:
        self.current_host = host
        hostname_sources = " | ".join(host.hostname_sources) if host.hostname_sources else UNKNOWN
        self.detail_section.set_items(
            [
                (self._t("IP"), host.ip),
                (self._t("Durum"), host.state),
                (self._t("Hostname"), host.hostname),
                (self._t("Hostname kaynakları"), hostname_sources),
                (self._t("MAC"), host.mac),
                (self._t("Marka"), host.vendor),
                (self._t("Cihaz tipi"), host.device_type),
                (self._t("OS tahmini"), host.os_guess),
                (self._t("Açık port"), str(len(host.ports))),
                (self._t("Risk skoru"), f"{host.risk_score}/10 - {host.risk_level}"),
            ]
        )
        self.port_table.setRowCount(len(host.ports))
        for row, port in enumerate(host.ports):
            version = " ".join(part for part in [port.product, port.version, port.extrainfo] if part)
            if port.script_output:
                version = f"{version} | {port.script_output}" if version else port.script_output
            values = [
                str(port.port),
                port.protocol,
                port.state,
                port.service,
                version or UNKNOWN,
                f"{port.risk_score}/5 - {port.risk or ''}".strip(" -"),
                port.cve_hint or "",
                port.recommendation or "",
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                if port.risk_score:
                    item.setForeground(_risk_brush(port.risk_score * 2))
                self.port_table.setItem(row, column, item)
        self.port_detail.setPlainText("Port satırına tıklayınca risk, CVE ipucu ve öneri tam metin olarak burada görünür.")
        self.port_tabs.setCurrentIndex(0)

    def _port_clicked(self, item: QTableWidgetItem) -> None:
        host = self.current_host
        if host is None:
            return
        row = item.row()
        if row >= len(host.ports):
            return
        port = host.ports[row]
        self.port_detail.setPlainText(_port_detail_text(host, port))
        self.port_tabs.setCurrentIndex(1)

    def _render_topology(self) -> None:
        self.topology_scene.clear()
        if not self.hosts:
            self.topology_scene.addText("Tarama sonrası ağ haritası burada görünür.")
            return

        center_x = 0.0
        center_y = 0.0
        gateway_label = self.gateway if self.gateway != UNKNOWN else "Gateway"
        self._add_node(center_x, center_y, "Gateway", gateway_label, QColor("#facc15"), 86)

        radius = max(300, min(470, 220 + len(self.hosts) * 18))
        count = max(len(self.hosts), 1)
        for index, host in enumerate(self.hosts):
            angle = (2 * math.pi * index / count) - math.pi / 2
            x = center_x + math.cos(angle) * radius
            y = center_y + math.sin(angle) * radius
            color = _risk_color(host.risk_score)
            line = QGraphicsLineItem(center_x, center_y, x, y)
            line.setPen(QPen(QColor("#475569"), 2.2))
            self.topology_scene.addItem(line)
            title = host.hostname if host.hostname != UNKNOWN else host.ip
            subtitle = f"{host.ip} | {host.risk_level}"
            if host.device_type != UNKNOWN:
                subtitle = f"{host.device_type} | {subtitle}"
            self._add_node(x, y, title, subtitle, color, 76)

        self.topology_scene.setSceneRect(self.topology_scene.itemsBoundingRect().adjusted(-120, -120, 120, 120))
        self.topology_view.fitInView(self.topology_scene.sceneRect(), Qt.AspectRatioMode.KeepAspectRatio)
        self.topology_view.scale(1.14, 1.14)

    def _add_node(self, x: float, y: float, title: str, subtitle: str, color: QColor, size: int) -> None:
        ellipse = QGraphicsEllipseItem(x - size / 2, y - size / 2, size, size)
        ellipse.setBrush(QBrush(color))
        ellipse.setPen(QPen(QColor("#0f172a"), 2))
        self.topology_scene.addItem(ellipse)

        title_item = QGraphicsTextItem(title[:26])
        title_item.setDefaultTextColor(QColor("#f8fafc"))
        title_font = QFont()
        title_font.setPointSize(11)
        title_font.setBold(True)
        title_item.setFont(title_font)
        title_item.setPos(x - title_item.boundingRect().width() / 2, y + size / 2 + 4)
        self.topology_scene.addItem(title_item)

        subtitle_item = QGraphicsTextItem(subtitle[:42])
        subtitle_item.setDefaultTextColor(QColor("#cbd5e1"))
        subtitle_font = QFont()
        subtitle_font.setPointSize(9)
        subtitle_item.setFont(subtitle_font)
        subtitle_item.setPos(x - subtitle_item.boundingRect().width() / 2, y + size / 2 + 22)
        self.topology_scene.addItem(subtitle_item)


def _risk_color(score: int) -> QColor:
    if score >= 8:
        return QColor("#ff3347")
    if score >= 5:
        return QColor("#fb7185")
    if score >= 3:
        return QColor("#f59e0b")
    if score >= 1:
        return QColor("#38bdf8")
    return QColor("#22c55e")


def _risk_brush(score: int) -> QBrush:
    return QBrush(_risk_color(score))


def _port_detail_text(host: HostInfo, port: PortInfo) -> str:
    version = " ".join(part for part in [port.product, port.version, port.extrainfo] if part) or UNKNOWN
    script_output = port.script_output or "Yok"
    risk = port.risk or "Bu port için özel risk sinyali yok."
    cve_hint = port.cve_hint or "CVE/banner ipucu bulunamadı."
    recommendation = port.recommendation or "Servisin gerçekten gerekli olduğunu, erişim kapsamını ve güncelliğini kontrol edin."
    return "\n".join(
        [
            f"Cihaz: {host.hostname if host.hostname != UNKNOWN else host.ip}",
            f"IP: {host.ip}",
            f"Port: {port.port}/{port.protocol}",
            f"Durum: {port.state}",
            f"Servis: {port.service}",
            f"Versiyon/Banner: {version}",
            "",
            f"Risk Skoru: {port.risk_score}/5",
            f"Risk: {risk}",
            "",
            f"CVE / İpucu: {cve_hint}",
            "",
            f"Nasıl Düzeltilir: {recommendation}",
            "",
            f"Nmap Script/Banner Çıktısı: {script_output}",
        ]
    )
