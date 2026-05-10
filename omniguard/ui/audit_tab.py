from __future__ import annotations

import datetime as dt

from PyQt6.QtCore import QThread, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QBrush, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHeaderView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from omniguard.security_audit import SecurityReport, export_html_report, export_pdf_report, run_security_audit
from omniguard.ui.widgets import MetricCard


class AuditThread(QThread):
    ready = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, include_cve: bool, nvd_api_key: str) -> None:
        super().__init__()
        self.include_cve = include_cve
        self.nvd_api_key = nvd_api_key

    def run(self) -> None:
        try:
            self.ready.emit(run_security_audit(self.include_cve, self.nvd_api_key))
        except Exception as exc:
            self.failed.emit(str(exc))


class AuditTab(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.audit_thread: AuditThread | None = None
        self.report: SecurityReport | None = None
        self.run_button = QPushButton("Denetimi Başlat")
        self.html_button = QPushButton("HTML Rapor")
        self.pdf_button = QPushButton("PDF Rapor")
        self.nvd_checkbox = QCheckBox("NVD CVE doğrula")
        self.api_key_input = QLineEdit()
        self.api_key_input.setPlaceholderText("NVD API key opsiyonel")
        self.api_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.status_label = QLabel("Hazır")
        self.status_label.setObjectName("Muted")
        self.progress = QProgressBar()
        self.progress.setVisible(False)

        self.score_card = MetricCard("Güvenlik Skoru", "-", "Denetim bekleniyor")
        self.critical_card = MetricCard("Critical", "0", "Acil bulgu")
        self.high_card = MetricCard("High", "0", "Yüksek risk")
        self.medium_card = MetricCard("Medium", "0", "Orta risk")
        self.low_card = MetricCard("Low", "0", "Düşük risk")
        self.ports_card = MetricCard("Açık Port", "0", "Yerel dinleyen port")
        self.external_card = MetricCard("Dış Bağlantı", "0", "Established remote")
        self.cve_card = MetricCard("CVE", "0", "Doğrulanmış eşleşme")

        self.findings_table = QTableWidget(0, 5)
        self.tables: dict[str, QTableWidget] = {
            "updates": QTableWidget(0, 0),
            "firewall": QTableWidget(0, 0),
            "ports": QTableWidget(0, 0),
            "connections": QTableWidget(0, 0),
            "fim": QTableWidget(0, 0),
            "processes": QTableWidget(0, 0),
            "persistence": QTableWidget(0, 0),
            "software": QTableWidget(0, 0),
            "cves": QTableWidget(0, 0),
            "users": QTableWidget(0, 0),
            "logins": QTableWidget(0, 0),
            "iocs": QTableWidget(0, 0),
        }
        self._build_ui()
        self._wire()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(14)

        toolbar = QFrame()
        toolbar.setObjectName("Panel")
        toolbar_layout = QHBoxLayout(toolbar)
        toolbar_layout.setContentsMargins(14, 12, 14, 12)
        toolbar_layout.setSpacing(10)
        toolbar_layout.addWidget(self.run_button)
        toolbar_layout.addWidget(self.nvd_checkbox)
        toolbar_layout.addWidget(self.api_key_input)
        toolbar_layout.addStretch(1)
        toolbar_layout.addWidget(self.html_button)
        toolbar_layout.addWidget(self.pdf_button)
        root.addWidget(toolbar)

        status_row = QHBoxLayout()
        status_row.addWidget(self.status_label)
        status_row.addWidget(self.progress)
        root.addLayout(status_row)

        cards = QGridLayout()
        cards.setHorizontalSpacing(12)
        cards.setVerticalSpacing(12)
        for index, card in enumerate(
            [
                self.score_card,
                self.critical_card,
                self.high_card,
                self.medium_card,
                self.low_card,
                self.ports_card,
                self.external_card,
                self.cve_card,
            ]
        ):
            cards.addWidget(card, index // 4, index % 4)
        root.addLayout(cards)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self._build_findings_panel())
        splitter.addWidget(self._build_detail_tabs())
        splitter.setSizes([320, 460])
        root.addWidget(splitter, 1)
        self.html_button.setEnabled(False)
        self.pdf_button.setEnabled(False)

    def _build_findings_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        title = QLabel("Akıllı Risk Analizi")
        title.setObjectName("Accent")
        layout.addWidget(title)
        self.findings_table.setHorizontalHeaderLabels(["Seviye", "Kategori", "Başlık", "Neden Riskli", "Nasıl Düzeltilir"])
        _prepare_table(self.findings_table)
        layout.addWidget(self.findings_table, 1)
        return panel

    def _build_detail_tabs(self) -> QWidget:
        tabs = QTabWidget()
        tabs.addTab(self.tables["updates"], "Güncelleme")
        tabs.addTab(self.tables["firewall"], "Firewall")
        tabs.addTab(self.tables["ports"], "Açık Port")
        tabs.addTab(self.tables["connections"], "Dış Bağlantı")
        tabs.addTab(self.tables["fim"], "FIM")
        tabs.addTab(self.tables["processes"], "Process")
        tabs.addTab(self.tables["persistence"], "Persistence")
        tabs.addTab(self.tables["software"], "Yazılım")
        tabs.addTab(self.tables["cves"], "NVD CVE")
        tabs.addTab(self.tables["users"], "Kullanıcı")
        tabs.addTab(self.tables["logins"], "Son Giriş")
        tabs.addTab(self.tables["iocs"], "IOC")
        for table in self.tables.values():
            _prepare_table(table)
        return tabs

    def _wire(self) -> None:
        self.run_button.clicked.connect(self.start_audit)
        self.html_button.clicked.connect(self.export_html)
        self.pdf_button.clicked.connect(self.export_pdf)

    def start_audit(self) -> None:
        if self.audit_thread and self.audit_thread.isRunning():
            return
        self.status_label.setText("Sistem denetimi çalışıyor...")
        self.progress.setVisible(True)
        self.progress.setRange(0, 0)
        self.run_button.setEnabled(False)
        self.html_button.setEnabled(False)
        self.pdf_button.setEnabled(False)
        self.audit_thread = AuditThread(self.nvd_checkbox.isChecked(), self.api_key_input.text().strip())
        self.audit_thread.ready.connect(self._audit_ready)
        self.audit_thread.failed.connect(self._audit_failed)
        self.audit_thread.start()

    def _audit_ready(self, report: SecurityReport) -> None:
        self.report = report
        self._populate_report(report)
        self.progress.setVisible(False)
        self.progress.setRange(0, 100)
        self.run_button.setEnabled(True)
        self.html_button.setEnabled(True)
        self.pdf_button.setEnabled(True)
        self.status_label.setText(f"Denetim tamamlandı: {report.generated_at}")

    def _audit_failed(self, message: str) -> None:
        self.progress.setVisible(False)
        self.progress.setRange(0, 100)
        self.run_button.setEnabled(True)
        self.status_label.setText(f"Denetim hata verdi: {message}")

    def _populate_report(self, report: SecurityReport) -> None:
        counts = report.severity_counts
        self.score_card.set_value(f"{report.score}/100", f"{report.host} | {report.os_name}")
        self.critical_card.set_value(str(counts["critical"]), "Acil müdahale")
        self.high_card.set_value(str(counts["high"]), "Yüksek risk")
        self.medium_card.set_value(str(counts["medium"]), "Orta risk")
        self.low_card.set_value(str(counts["low"]), "Düşük risk")
        self.ports_card.set_value(str(len(report.open_ports)), "Yerel dinleyen port")
        self.external_card.set_value(str(len(report.external_connections)), "Dış established bağlantı")
        self.cve_card.set_value(str(len(report.cves)), "CPE+sürüm doğrulandı")
        self._populate_findings(report)
        _populate_table(self.tables["updates"], report.updates)
        _populate_table(self.tables["firewall"], report.firewall)
        _populate_table(self.tables["ports"], report.open_ports)
        _populate_table(self.tables["connections"], report.external_connections)
        _populate_table(self.tables["fim"], report.file_integrity)
        _populate_table(self.tables["processes"], report.suspicious_processes)
        _populate_table(self.tables["persistence"], report.persistence)
        _populate_table(self.tables["software"], report.software)
        _populate_table(self.tables["cves"], report.cves)
        _populate_table(self.tables["users"], report.users)
        _populate_table(self.tables["logins"], report.logins)
        _populate_table(self.tables["iocs"], report.iocs)

    def _populate_findings(self, report: SecurityReport) -> None:
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings = sorted(report.findings, key=lambda item: severity_order.get(item.severity, 9))
        self.findings_table.setRowCount(len(findings))
        for row, finding in enumerate(findings):
            values = [finding.severity.upper(), finding.category, finding.title, finding.detail, finding.recommendation]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                color = _severity_color(finding.severity)
                if color:
                    item.setForeground(QBrush(color))
                self.findings_table.setItem(row, column, item)
        self.findings_table.resizeRowsToContents()

    def export_html(self) -> None:
        if self.report is None:
            QMessageBox.information(self, "Rapor", "Önce denetim çalıştır.")
            return
        default = f"omniguard-security-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}.html"
        path, _ = QFileDialog.getSaveFileName(self, "HTML Rapor Kaydet", default, "HTML Files (*.html)")
        if not path:
            return
        try:
            export_html_report(self.report, path)
        except Exception as exc:
            QMessageBox.warning(self, "HTML Rapor", str(exc))
            return
        self.status_label.setText(f"HTML rapor kaydedildi: {path}")

    def export_pdf(self) -> None:
        if self.report is None:
            QMessageBox.information(self, "Rapor", "Önce denetim çalıştır.")
            return
        default = f"omniguard-security-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}.pdf"
        path, _ = QFileDialog.getSaveFileName(self, "PDF Rapor Kaydet", default, "PDF Files (*.pdf)")
        if not path:
            return
        try:
            export_pdf_report(self.report, path)
        except Exception as exc:
            QMessageBox.warning(self, "PDF Rapor", str(exc))
            return
        self.status_label.setText(f"PDF rapor kaydedildi: {path}")


def _prepare_table(table: QTableWidget) -> None:
    font = QFont("Segoe UI", 11)
    table.setFont(font)
    table.horizontalHeader().setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setAlternatingRowColors(True)
    table.setWordWrap(True)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(46)
    table.setMinimumHeight(180)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)


def _populate_table(table: QTableWidget, rows: list[dict[str, str]]) -> None:
    if not rows:
        table.setRowCount(0)
        table.setColumnCount(0)
        return
    columns = list(rows[0].keys())
    table.setColumnCount(len(columns))
    table.setHorizontalHeaderLabels(columns)
    table.setRowCount(len(rows))
    for row_index, row in enumerate(rows):
        for column_index, column in enumerate(columns):
            value = str(row.get(column, ""))
            item = QTableWidgetItem(value)
            if column in ("risk", "severity", "status", "seviye", "durum", "maruziyet"):
                color = _cell_color(value)
                if color:
                    item.setForeground(QBrush(color))
            table.setItem(row_index, column_index, item)
    table.resizeRowsToContents()


def _severity_color(severity: str) -> QColor | None:
    return {
        "critical": QColor("#ff3347"),
        "high": QColor("#ff7a86"),
        "medium": QColor("#facc15"),
        "low": QColor("#7dd3fc"),
        "info": QColor("#9ca3af"),
    }.get(severity.lower())


def _cell_color(value: str) -> QColor | None:
    lower = value.lower()
    if any(token in lower for token in ("critical", "high", "changed", "external", "değişti", "dış")):
        return QColor("#ff3347")
    if any(token in lower for token in ("medium", "baseline_created", "unreadable", "baseline", "okunamadı")):
        return QColor("#facc15")
    if any(token in lower for token in ("low", "info")):
        return QColor("#7dd3fc")
    return None
