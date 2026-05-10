from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import QThread, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QBrush
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from omniguard.crypto_tools import (
    FileHashResult,
    VirusTotalResult,
    calculate_file_hashes,
    decrypt_file,
    default_decrypted_path,
    default_encrypted_path,
    encrypt_file,
    generate_password,
    query_virustotal_file_hash,
    score_password,
)
from omniguard.ui.widgets import MetricCard


class CryptoWorker(QThread):
    ready = pyqtSignal(str)
    failed = pyqtSignal(str)

    def __init__(self, mode: str, source: str, target: str, password: str) -> None:
        super().__init__()
        self.mode = mode
        self.source = source
        self.target = target
        self.password = password

    def run(self) -> None:
        try:
            if self.mode == "encrypt":
                self.ready.emit(encrypt_file(self.source, self.target, self.password))
            else:
                self.ready.emit(decrypt_file(self.source, self.target, self.password))
        except Exception as exc:
            self.failed.emit(str(exc))


class HashWorker(QThread):
    ready = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path

    def run(self) -> None:
        try:
            self.ready.emit(calculate_file_hashes(self.path))
        except Exception as exc:
            self.failed.emit(str(exc))


class VirusTotalWorker(QThread):
    ready = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, sha256_hash: str, api_key: str) -> None:
        super().__init__()
        self.sha256_hash = sha256_hash
        self.api_key = api_key

    def run(self) -> None:
        try:
            self.ready.emit(query_virustotal_file_hash(self.sha256_hash, self.api_key))
        except Exception as exc:
            self.failed.emit(str(exc))


class CryptoForensicsTab(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.crypto_worker: CryptoWorker | None = None
        self.hash_worker: HashWorker | None = None
        self.vt_worker: VirusTotalWorker | None = None
        self.current_hash: FileHashResult | None = None

        self.crypto_file_input = QLineEdit()
        self.crypto_file_input.setPlaceholderText("Şifrelenecek veya çözülecek dosya")
        self.crypto_output_input = QLineEdit()
        self.crypto_output_input.setPlaceholderText("Çıktı dosyası")
        self.crypto_password_input = QLineEdit()
        self.crypto_password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.crypto_password_input.setPlaceholderText("AES anahtarı için parola")
        self.crypto_status = QLabel("Hazır")
        self.crypto_status.setObjectName("Muted")
        self.crypto_progress = QProgressBar()
        self.crypto_progress.setVisible(False)

        self.hash_file_input = QLineEdit()
        self.hash_file_input.setPlaceholderText("Hash analizi yapılacak dosya")
        self.vt_api_input = QLineEdit()
        self.vt_api_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.vt_api_input.setPlaceholderText("VirusTotal API anahtarı")
        self.hash_table = QTableWidget(0, 2)
        self.vt_result_box = QTextEdit()
        self.vt_result_box.setReadOnly(True)
        self.hash_status = QLabel("Dosya seçip hash hesaplayın")
        self.hash_status.setObjectName("Muted")

        self.generated_password = QLineEdit()
        self.password_to_score = QLineEdit()
        self.password_to_score.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_length = QSpinBox()
        self.password_length.setRange(8, 128)
        self.password_length.setValue(24)
        self.upper_check = QCheckBox("A-Z")
        self.lower_check = QCheckBox("a-z")
        self.digit_check = QCheckBox("0-9")
        self.symbol_check = QCheckBox("Sembol")
        for checkbox in [self.upper_check, self.lower_check, self.digit_check, self.symbol_check]:
            checkbox.setChecked(True)
        self.score_bar = QProgressBar()
        self.score_label = QLabel("0/100")
        self.score_label.setObjectName("Accent")
        self.score_details = QTextEdit()
        self.score_details.setReadOnly(True)

        self.aes_card = MetricCard("AES-256", "GCM", "PBKDF2 + rastgele salt/nonce")
        self.hash_card = MetricCard("Hash", "MD5/SHA-256", "Dosya parmak izi")
        self.vt_card = MetricCard("VirusTotal", "Hazır", "SHA-256 ile sorgu")
        self.password_card = MetricCard("Şifre Skoru", "0/100", "Yerel analiz")

        self._build_ui()
        self._wire()
        self.generate_secure_password()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 18, 18, 18)
        root.setSpacing(14)

        cards = QGridLayout()
        cards.setHorizontalSpacing(12)
        cards.setVerticalSpacing(12)
        for index, card in enumerate([self.aes_card, self.hash_card, self.vt_card, self.password_card]):
            cards.addWidget(card, 0, index)
        root.addLayout(cards)

        content = QGridLayout()
        content.setHorizontalSpacing(14)
        content.setVerticalSpacing(14)
        content.addWidget(self._crypto_panel(), 0, 0)
        content.addWidget(self._hash_panel(), 0, 1)
        content.addWidget(self._password_panel(), 1, 0, 1, 2)
        content.setColumnStretch(0, 1)
        content.setColumnStretch(1, 1)
        root.addLayout(content, 1)

    def _crypto_panel(self) -> QWidget:
        panel = QFrame()
        panel.setObjectName("Panel")
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)
        title = QLabel("Kriptografi")
        title.setObjectName("Accent")
        layout.addWidget(title)
        layout.addLayout(self._file_picker_row(self.crypto_file_input, self._choose_crypto_file))
        layout.addLayout(self._file_picker_row(self.crypto_output_input, self._choose_crypto_output, "Çıktı"))
        layout.addWidget(self.crypto_password_input)
        buttons = QHBoxLayout()
        encrypt_button = QPushButton("AES-256 Şifrele")
        decrypt_button = QPushButton("Şifre Çöz")
        encrypt_button.clicked.connect(self.encrypt_selected_file)
        decrypt_button.clicked.connect(self.decrypt_selected_file)
        buttons.addWidget(encrypt_button)
        buttons.addWidget(decrypt_button)
        layout.addLayout(buttons)
        layout.addWidget(self.crypto_progress)
        layout.addWidget(self.crypto_status)
        return panel

    def _hash_panel(self) -> QWidget:
        panel = QFrame()
        panel.setObjectName("Panel")
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)
        title = QLabel("Hash Analizi ve VirusTotal")
        title.setObjectName("Accent")
        layout.addWidget(title)
        layout.addLayout(self._file_picker_row(self.hash_file_input, self._choose_hash_file))
        hash_button = QPushButton("MD5 / SHA-256 Hesapla")
        hash_button.clicked.connect(self.calculate_hashes)
        layout.addWidget(hash_button)
        self.hash_table.setHorizontalHeaderLabels(["Alan", "Değer"])
        self.hash_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.hash_table.setAlternatingRowColors(True)
        self.hash_table.verticalHeader().setVisible(False)
        self.hash_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.hash_table, 1)
        vt_row = QHBoxLayout()
        vt_row.addWidget(self.vt_api_input, 1)
        vt_button = QPushButton("VirusTotal Sorgula")
        vt_button.clicked.connect(self.query_virustotal)
        vt_row.addWidget(vt_button)
        layout.addLayout(vt_row)
        layout.addWidget(self.vt_result_box, 1)
        layout.addWidget(self.hash_status)
        return panel

    def _password_panel(self) -> QWidget:
        panel = QFrame()
        panel.setObjectName("Panel")
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)
        title = QLabel("Şifre Üretici ve Güvenlik Skoru")
        title.setObjectName("Accent")
        layout.addWidget(title)

        generator = QHBoxLayout()
        generator.addWidget(QLabel("Uzunluk"))
        generator.addWidget(self.password_length)
        generator.addWidget(self.upper_check)
        generator.addWidget(self.lower_check)
        generator.addWidget(self.digit_check)
        generator.addWidget(self.symbol_check)
        generate_button = QPushButton("Üret")
        copy_button = QPushButton("Kopyala")
        generate_button.clicked.connect(self.generate_secure_password)
        copy_button.clicked.connect(self.copy_generated_password)
        generator.addWidget(generate_button)
        generator.addWidget(copy_button)
        layout.addLayout(generator)
        layout.addWidget(self.generated_password)

        score_row = QHBoxLayout()
        self.password_to_score.setPlaceholderText("Güvenliği ölçülecek şifre")
        score_row.addWidget(self.password_to_score, 1)
        score_row.addWidget(self.score_label)
        layout.addLayout(score_row)
        layout.addWidget(self.score_bar)
        layout.addWidget(self.score_details, 1)
        return panel

    def _file_picker_row(self, line_edit: QLineEdit, callback, button_text: str = "Dosya") -> QHBoxLayout:
        row = QHBoxLayout()
        row.addWidget(line_edit, 1)
        button = QPushButton(button_text)
        button.clicked.connect(callback)
        row.addWidget(button)
        return row

    def _wire(self) -> None:
        self.crypto_file_input.textChanged.connect(self._update_default_crypto_output)
        self.password_to_score.textChanged.connect(self._score_password)
        for checkbox in [self.upper_check, self.lower_check, self.digit_check, self.symbol_check]:
            checkbox.stateChanged.connect(lambda _state: self.generate_secure_password())
        self.password_length.valueChanged.connect(lambda _value: self.generate_secure_password())

    def _choose_crypto_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Dosya Seç")
        if path:
            self.crypto_file_input.setText(path)

    def _choose_crypto_output(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Çıktı Dosyası")
        if path:
            self.crypto_output_input.setText(path)

    def _choose_hash_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Hash Dosyası Seç")
        if path:
            self.hash_file_input.setText(path)

    def _update_default_crypto_output(self) -> None:
        path = self.crypto_file_input.text().strip()
        if not path or self.crypto_output_input.text().strip():
            return
        self.crypto_output_input.setText(default_encrypted_path(path))

    def encrypt_selected_file(self) -> None:
        source = self.crypto_file_input.text().strip()
        target = self.crypto_output_input.text().strip() or default_encrypted_path(source)
        self._start_crypto("encrypt", source, target)

    def decrypt_selected_file(self) -> None:
        source = self.crypto_file_input.text().strip()
        target = self.crypto_output_input.text().strip() or default_decrypted_path(source)
        self._start_crypto("decrypt", source, target)

    def _start_crypto(self, mode: str, source: str, target: str) -> None:
        password = self.crypto_password_input.text()
        if not source or not target:
            QMessageBox.warning(self, "Kriptografi", "Kaynak ve çıktı dosyası seçilmeli.")
            return
        if len(password) < 8:
            QMessageBox.warning(self, "Kriptografi", "Parola en az 8 karakter olmalı.")
            return
        if Path(target).exists():
            answer = QMessageBox.question(
                self,
                "Çıktı Dosyası",
                "Çıktı dosyası zaten var. Üzerine yazılsın mı?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        if self.crypto_worker and self.crypto_worker.isRunning():
            return
        self.crypto_progress.setVisible(True)
        self.crypto_progress.setRange(0, 0)
        self.crypto_status.setText("Dosya işleniyor...")
        self.crypto_worker = CryptoWorker(mode, source, target, password)
        self.crypto_worker.ready.connect(self._crypto_ready)
        self.crypto_worker.failed.connect(self._crypto_failed)
        self.crypto_worker.start()

    def _crypto_ready(self, output_path: str) -> None:
        self.crypto_progress.setVisible(False)
        self.crypto_progress.setRange(0, 100)
        self.crypto_status.setText(f"Tamamlandı: {output_path}")
        self.aes_card.set_value("Tamam", Path(output_path).name)

    def _crypto_failed(self, message: str) -> None:
        self.crypto_progress.setVisible(False)
        self.crypto_progress.setRange(0, 100)
        self.crypto_status.setText(f"Hata: {message}")
        self.aes_card.set_value("Hata", message[:44])

    def calculate_hashes(self) -> None:
        path = self.hash_file_input.text().strip()
        if not path:
            QMessageBox.warning(self, "Hash Analizi", "Dosya seçilmeli.")
            return
        if self.hash_worker and self.hash_worker.isRunning():
            return
        self.hash_status.setText("Hash hesaplanıyor...")
        self.hash_worker = HashWorker(path)
        self.hash_worker.ready.connect(self._hash_ready)
        self.hash_worker.failed.connect(self._hash_failed)
        self.hash_worker.start()

    def _hash_ready(self, result: FileHashResult) -> None:
        self.current_hash = result
        rows = [
            ("Dosya", result.path),
            ("Boyut", f"{result.size_bytes:,} byte"),
            ("MD5", result.md5),
            ("SHA-1", result.sha1),
            ("SHA-256", result.sha256),
        ]
        self.hash_table.setRowCount(0)
        for row, (name, value) in enumerate(rows):
            self.hash_table.insertRow(row)
            self.hash_table.setItem(row, 0, QTableWidgetItem(name))
            self.hash_table.setItem(row, 1, QTableWidgetItem(value))
        self.hash_table.resizeRowsToContents()
        self.hash_status.setText("Hash hesaplandı; VirusTotal için SHA-256 kullanılacak.")
        self.hash_card.set_value("Hazır", Path(result.path).name)

    def _hash_failed(self, message: str) -> None:
        self.hash_status.setText(f"Hash hatası: {message}")
        self.hash_card.set_value("Hata", message[:44])

    def query_virustotal(self) -> None:
        if self.current_hash is None:
            QMessageBox.warning(self, "VirusTotal", "Önce dosyanın hash değerini hesaplayın.")
            return
        api_key = self.vt_api_input.text().strip()
        if not api_key:
            QMessageBox.warning(self, "VirusTotal", "API anahtarı girilmeli.")
            return
        if self.vt_worker and self.vt_worker.isRunning():
            return
        self.vt_result_box.setPlainText("VirusTotal sorgusu çalışıyor...")
        self.vt_card.set_value("Sorgu", "Bekleniyor")
        self.vt_worker = VirusTotalWorker(self.current_hash.sha256, api_key)
        self.vt_worker.ready.connect(self._vt_ready)
        self.vt_worker.failed.connect(self._vt_failed)
        self.vt_worker.start()

    def _vt_ready(self, result: VirusTotalResult) -> None:
        lines = [result.message]
        if result.stats:
            lines.append("")
            lines.append("Analiz istatistikleri:")
            for key in ["malicious", "suspicious", "harmless", "undetected", "timeout"]:
                if key in result.stats:
                    lines.append(f"- {key}: {result.stats[key]}")
        if result.engine_hits:
            lines.append("")
            lines.append("Motor bulguları:")
            lines.extend(f"- {item}" for item in result.engine_hits)
        if result.permalink:
            lines.append("")
            lines.append(result.permalink)
        self.vt_result_box.setPlainText("\n".join(lines))
        if result.status == "risky":
            self.vt_card.set_value("Risk", result.message)
        elif result.status == "clean":
            self.vt_card.set_value("Temiz", "Malicious/suspicious yok")
        else:
            self.vt_card.set_value("Yok", "VT kaydı bulunamadı")

    def _vt_failed(self, message: str) -> None:
        self.vt_result_box.setPlainText(f"VirusTotal hatası: {message}")
        self.vt_card.set_value("Hata", message[:44])

    def generate_secure_password(self) -> None:
        try:
            password = generate_password(
                self.password_length.value(),
                self.upper_check.isChecked(),
                self.lower_check.isChecked(),
                self.digit_check.isChecked(),
                self.symbol_check.isChecked(),
            )
        except Exception as exc:
            self.generated_password.clear()
            self.password_to_score.clear()
            self.score_bar.setValue(0)
            self.score_label.setText("0/100 - Geçersiz")
            self.score_label.setStyleSheet("color: #ff3347; font-weight: 800;")
            self.password_card.set_value("0/100", "Karakter türü seçilmedi")
            self.score_details.setPlainText(str(exc))
            return
        self.generated_password.setText(password)
        self.password_to_score.setText(password)
        self._score_password()

    def copy_generated_password(self) -> None:
        if self.generated_password.text():
            QApplication.clipboard().setText(self.generated_password.text())


    def _score_password(self) -> None:
        result = score_password(self.password_to_score.text())
        self.score_bar.setValue(result.score)
        self.score_label.setText(f"{result.score}/100 - {result.label}")
        self.password_card.set_value(f"{result.score}/100", result.label)
        lines = [f"Tahmini entropi: {result.entropy_bits:.1f} bit", ""]
        lines.extend(f"- {reason}" for reason in result.reasons)
        self.score_details.setPlainText("\n".join(lines))
        if result.score >= 70:
            self.score_label.setStyleSheet("color: #22c55e; font-weight: 800;")
        elif result.score >= 40:
            self.score_label.setStyleSheet("color: #facc15; font-weight: 800;")
        else:
            self.score_label.setStyleSheet("color: #ff3347; font-weight: 800;")


def color_table_item(item: QTableWidgetItem, color: str) -> QTableWidgetItem:
    item.setForeground(QBrush(QColor(color)))
    return item
