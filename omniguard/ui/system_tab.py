from __future__ import annotations

from PyQt6.QtCore import QThread, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from omniguard import system_info
from omniguard.i18n import translate_text
from omniguard.ui.widgets import InfoSection, MetricCard, SparklineWidget, two_column_row
from omniguard.utils import UNKNOWN, percent_text


class SnapshotThread(QThread):
    ready = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, screen_resolution: str) -> None:
        super().__init__()
        self.screen_resolution = screen_resolution

    def run(self) -> None:
        try:
            self.ready.emit(system_info.collect_snapshot(self.screen_resolution))
        except Exception as exc:
            self.failed.emit(str(exc))


class SystemTab(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.sections: dict[str, InfoSection] = {}
        self.language = "tr"
        self.snapshot_thread: SnapshotThread | None = None

        self.cpu_card = MetricCard("CPU", "-", "Anlık kullanım")
        self.ram_card = MetricCard("RAM", "-", "Anlık kullanım")
        self.network_card = MetricCard("Yerel IP", "-", "Aktif ağ arayüzü")
        self.disk_card = MetricCard("Depolama", "-", "İlk bağlı disk")
        self.cpu_graph = SparklineWidget("CPU kullanımı", "#ff3347")
        self.ram_graph = SparklineWidget("RAM kullanımı", "#ff7a86")
        self.status_label = QLabel("Hazır")
        self.status_label.setObjectName("Muted")

        self._build_ui()
        self.metrics_timer = QTimer(self)
        self.metrics_timer.timeout.connect(self._refresh_metrics)
        self.metrics_timer.start(1000)
        self._refresh_metrics()
        self.refresh_snapshot()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(16)

        top = QHBoxLayout()
        top.setSpacing(12)
        top.addWidget(self.cpu_card)
        top.addWidget(self.ram_card)
        top.addWidget(self.network_card)
        top.addWidget(self.disk_card)
        root.addLayout(top)

        root.addWidget(two_column_row(self.cpu_graph, self.ram_graph))

        toolbar = QHBoxLayout()
        refresh_button = QPushButton("Yenile")
        refresh_button.clicked.connect(self.refresh_snapshot)
        toolbar.addWidget(self.status_label)
        toolbar.addStretch(1)
        toolbar.addWidget(refresh_button)
        root.addLayout(toolbar)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        container = QWidget()
        grid = QGridLayout(container)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(14)

        for index, title in enumerate(
            ["Ağ Bilgileri", "Sistem Bilgileri", "Donanım Bilgileri", "Depolama", "Diğer Faydalı Bilgiler"]
        ):
            section = InfoSection(title)
            self.sections[title] = section
            grid.addWidget(section, index // 2, index % 2)
        scroll.setWidget(container)
        root.addWidget(scroll, 1)

    def set_language(self, language: str) -> None:
        self.language = language

    def _t(self, text: str) -> str:
        return translate_text(text, self.language)
    def refresh_snapshot(self) -> None:
        if self.snapshot_thread and self.snapshot_thread.isRunning():
            return
        self.status_label.setText("Bilgiler okunuyor...")
        self.snapshot_thread = SnapshotThread(self._screen_resolution())
        self.snapshot_thread.ready.connect(self._apply_snapshot)
        self.snapshot_thread.failed.connect(self._snapshot_failed)
        self.snapshot_thread.start()

    def _apply_snapshot(self, snapshot: object) -> None:
        for title, items in snapshot.sections.items():
            section = self.sections.get(title)
            if section:
                section.set_items([(self._t(item.label), item.value) for item in items])

        network_items = {item.label: item.value for item in snapshot.sections.get("Ağ Bilgileri", [])}
        self.network_card.set_value(network_items.get("Yerel IP adresi", UNKNOWN), network_items.get("Ağ kartı adı", ""))
        if snapshot.disks:
            first = snapshot.disks[0]
            self.disk_card.set_value(first.used_percent, f"{first.name} | Boş: {first.free}")
        else:
            self.disk_card.set_value(UNKNOWN, "Disk bilgisi okunamadı")
        self.status_label.setText("Gerçek sistem verileri güncellendi")

    def _snapshot_failed(self, message: str) -> None:
        self.status_label.setText(f"Bilgi okunamadı: {message}")

    def _refresh_metrics(self) -> None:
        metrics = system_info.live_metrics()
        cpu = metrics.get("cpu")
        ram = metrics.get("ram")
        self.cpu_card.set_value(percent_text(cpu), "Anlık kullanım")
        self.ram_card.set_value(percent_text(ram), "Anlık kullanım")
        self.cpu_graph.push(cpu)
        self.ram_graph.push(ram)

    def _screen_resolution(self) -> str:
        screen = QApplication.primaryScreen()
        if screen is None:
            return UNKNOWN
        size = screen.size()
        return f"{size.width()}x{size.height()}"
