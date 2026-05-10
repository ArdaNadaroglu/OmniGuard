from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from PyQt6.QtCore import QSize, Qt, QTimer
from PyQt6.QtGui import QAction, QIcon, QPixmap
from PyQt6.QtWidgets import QApplication, QFrame, QHBoxLayout, QLabel, QMainWindow, QMenu, QPushButton, QTabWidget, QVBoxLayout, QWidget

from omniguard import __app_name__
from omniguard.i18n import apply_widget_language
from omniguard.theme import APP_STYLESHEET, LIGHT_STYLESHEET
from omniguard.ui.audit_tab import AuditTab
from omniguard.ui.crypto_forensics_tab import CryptoForensicsTab
from omniguard.ui.network_tab import NetworkTab
from omniguard.ui.sniffer_tab import SnifferTab
from omniguard.ui.system_tab import SystemTab


try:
    TURKEY_TZ = ZoneInfo("Europe/Istanbul")
except ZoneInfoNotFoundError:
    TURKEY_TZ = dt.timezone(dt.timedelta(hours=3), name="TRT")

ASSET_DIR = Path(__file__).resolve().parent / "assets"
LOGO_CANDIDATES = [ASSET_DIR / "omniguard_logo.png", ASSET_DIR / "omniguard_logo.jpg", ASSET_DIR / "omniguard_logo.svg"]

TEXTS = {
    "tr": {
        "window": "Siber Güvenlik Operasyon Merkezi",
        "subtitle": "Siber Güvenlik Operasyon Merkezi",
        "settings_tip": "Ayarlar",
        "language": "Dil",
        "theme": "Tema",
        "turkish": "Türkçe",
        "english": "İngilizce",
        "dark": "Koyu Tema",
        "light": "Açık Tema",
        "tabs": [
            "Temel Bilgiler",
            "Ağ Analizi",
            "Paket İzleyici",
            "Zafiyet Denetçisi",
            "Şifreleme ve Adli Bilişim Araçları",
        ],
    },
    "en": {
        "window": "Cyber Security Operations Center",
        "subtitle": "Cyber Security Operations Center",
        "settings_tip": "Settings",
        "language": "Language",
        "theme": "Theme",
        "turkish": "Turkish",
        "english": "English",
        "dark": "Dark Theme",
        "light": "Light Theme",
        "tabs": [
            "System Info",
            "Network Analysis",
            "Packet Monitor",
            "Vulnerability Auditor",
            "Encryption and Forensics Tools",
        ],
    },
}


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.language = "tr"
        self.theme_name = "dark"
        self.resize(1380, 860)
        self.system_tab = SystemTab()
        self.network_tab = NetworkTab()
        self.sniffer_tab = SnifferTab()
        self.audit_tab = AuditTab()
        self.forensics_tab = CryptoForensicsTab()
        self.tabs = QTabWidget()
        self.subtitle_label = QLabel()
        self.settings_button = QPushButton("⚙")
        self.clock_label = QLabel()
        self.logo_label = QLabel()
        self.clock_label.setObjectName("Clock")
        self.logo_label.setObjectName("Logo")
        self.language_menu: QMenu | None = None
        self.theme_menu: QMenu | None = None
        self.tr_action: QAction | None = None
        self.en_action: QAction | None = None
        self.dark_action: QAction | None = None
        self.light_action: QAction | None = None
        self._build_ui()
        self._apply_window_icon()
        self._apply_language()
        self._start_clock()

    def _build_ui(self) -> None:
        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._header())

        self.tabs.addTab(self.system_tab, "")
        self.tabs.addTab(self.network_tab, "")
        self.tabs.addTab(self.sniffer_tab, "")
        self.tabs.addTab(self.audit_tab, "")
        self.tabs.addTab(self.forensics_tab, "")
        self.tabs.setDocumentMode(True)
        layout.addWidget(self.tabs, 1)
        self.setCentralWidget(central)

    def _header(self) -> QWidget:
        header = QFrame()
        header.setObjectName("Header")
        layout = QHBoxLayout(header)
        layout.setContentsMargins(22, 14, 22, 14)
        layout.setSpacing(12)

        self._load_header_logo()
        brand = QLabel("OmniGuard")
        brand.setObjectName("Brand")
        self.subtitle_label.setObjectName("Muted")
        self.settings_button.setObjectName("HeaderButton")
        self.settings_button.setFixedSize(40, 36)
        self.settings_button.setToolTip("Ayarlar")
        self.settings_button.setMenu(self._settings_menu())

        layout.addWidget(self.logo_label)
        layout.addWidget(brand)
        layout.addWidget(self.subtitle_label)
        layout.addWidget(self.settings_button)
        layout.addStretch(1)
        layout.addWidget(self.clock_label)
        return header

    def _settings_menu(self) -> QMenu:
        menu = QMenu(self)
        self.language_menu = menu.addMenu("Dil")
        self.tr_action = self.language_menu.addAction("Türkçe")
        self.en_action = self.language_menu.addAction("İngilizce")
        self.tr_action.setCheckable(True)
        self.en_action.setCheckable(True)
        self.tr_action.triggered.connect(lambda: self._set_language("tr"))
        self.en_action.triggered.connect(lambda: self._set_language("en"))

        self.theme_menu = menu.addMenu("Tema")
        self.dark_action = self.theme_menu.addAction("Koyu Tema")
        self.light_action = self.theme_menu.addAction("Açık Tema")
        self.dark_action.setCheckable(True)
        self.light_action.setCheckable(True)
        self.dark_action.triggered.connect(lambda: self._set_theme("dark"))
        self.light_action.triggered.connect(lambda: self._set_theme("light"))
        return menu

    def _logo_path(self) -> Path | None:
        for path in LOGO_CANDIDATES:
            if path.exists():
                return path
        return None

    def _load_header_logo(self) -> None:
        path = self._logo_path()
        if path is None:
            self.logo_label.setVisible(False)
            return
        pixmap = QPixmap(str(path))
        if pixmap.isNull():
            self.logo_label.setVisible(False)
            return
        self.logo_label.setPixmap(pixmap.scaled(42, 42, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        self.logo_label.setFixedSize(46, 46)
        self.logo_label.setVisible(True)

    def _apply_window_icon(self) -> None:
        path = self._logo_path()
        if path is not None:
            self.setWindowIcon(QIcon(str(path)))

    def _set_language(self, language: str) -> None:
        self.language = language
        self._apply_language()

    def _apply_language(self) -> None:
        text = TEXTS[self.language]
        self.setWindowTitle(f"{__app_name__} - {text['window']}")
        self.subtitle_label.setText(text["subtitle"])
        self.settings_button.setToolTip(text["settings_tip"])
        if self.language_menu:
            self.language_menu.setTitle(text["language"])
        if self.theme_menu:
            self.theme_menu.setTitle(text["theme"])
        if self.tr_action:
            self.tr_action.setText(text["turkish"])
            self.tr_action.setChecked(self.language == "tr")
        if self.en_action:
            self.en_action.setText(text["english"])
            self.en_action.setChecked(self.language == "en")
        if self.dark_action:
            self.dark_action.setText(text["dark"])
            self.dark_action.setChecked(self.theme_name == "dark")
        if self.light_action:
            self.light_action.setText(text["light"])
            self.light_action.setChecked(self.theme_name == "light")
        for index, title in enumerate(text["tabs"]):
            self.tabs.setTabText(index, title)
        for tab in [self.system_tab, self.network_tab, self.sniffer_tab, self.audit_tab, self.forensics_tab]:
            if hasattr(tab, "set_language"):
                tab.set_language(self.language)
            apply_widget_language(tab, self.language)

    def _set_theme(self, theme_name: str) -> None:
        self.theme_name = theme_name
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(LIGHT_STYLESHEET if theme_name == "light" else APP_STYLESHEET)
        self._apply_language()

    def _start_clock(self) -> None:
        self.clock_timer = QTimer(self)
        self.clock_timer.timeout.connect(self._update_clock)
        self.clock_timer.start(1000)
        self._update_clock()

    def _update_clock(self) -> None:
        self.clock_label.setText(dt.datetime.now(TURKEY_TZ).strftime("%H:%M"))

    def closeEvent(self, event) -> None:  # type: ignore[override]
        self.sniffer_tab.stop_sniffer()
        event.accept()


def run() -> None:
    app = QApplication(sys.argv)
    app.setApplicationName(__app_name__)
    app.setStyleSheet(APP_STYLESHEET)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())