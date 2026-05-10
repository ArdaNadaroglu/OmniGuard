APP_STYLESHEET = """
QMainWindow, QWidget {
    background: #07080b;
    color: #f4f5f7;
    font-family: Segoe UI, Inter, Arial;
    font-size: 13px;
}
QFrame#Header {
    background: #0c0d11;
    border-bottom: 1px solid #3b1017;
}
QLabel#Brand {
    color: #ffffff;
    font-size: 27px;
    font-weight: 800;
}
QLabel#Logo {
    background: transparent;
}
QLabel#Accent {
    color: #ff3347;
    font-weight: 700;
}
QLabel#Muted {
    color: #9ca3af;
}
QLabel#Clock {
    background: #151820;
    border: 1px solid #4a151f;
    border-radius: 8px;
    color: #ffffff;
    font-size: 28px;
    font-weight: 900;
    padding: 6px 16px;
    min-width: 98px;
}
QFrame#Panel, QGroupBox {
    background: #101116;
    border: 1px solid #281018;
    border-radius: 8px;
}
QFrame#MetricCard {
    background: #12141a;
    border: 1px solid #3a1119;
    border-radius: 8px;
}
QFrame#MetricCard:hover {
    border: 1px solid #e50914;
}
QLabel#MetricTitle {
    color: #a8afb8;
    font-size: 12px;
    font-weight: 600;
}
QLabel#MetricValue {
    color: #ffffff;
    font-size: 27px;
    font-weight: 800;
}
QLabel#MetricSub {
    color: #8f97a3;
    font-size: 11px;
}
QPushButton {
    background: #171921;
    border: 1px solid #4a151f;
    border-radius: 6px;
    color: #f5f5f5;
    padding: 8px 12px;
    font-weight: 700;
}
QPushButton:hover {
    background: #21131a;
    border-color: #ff3347;
}
QPushButton:pressed {
    background: #e50914;
}
QPushButton#HeaderButton {
    background: #151820;
    border-radius: 8px;
    font-size: 20px;
    padding: 0;
}
QPushButton#HeaderButton::menu-indicator {
    image: none;
    width: 0;
}
QPushButton:disabled {
    color: #68707b;
    border-color: #242832;
    background: #101219;
}
QLineEdit, QComboBox, QSpinBox {
    background: #090a0f;
    border: 1px solid #3d1320;
    border-radius: 6px;
    color: #ffffff;
    padding: 8px 10px;
}
QCheckBox {
    color: #f4f5f7;
    spacing: 8px;
    font-weight: 700;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border: 1px solid #4a151f;
    border-radius: 4px;
    background: #090a0f;
}
QCheckBox::indicator:checked {
    background: #e50914;
    border-color: #ff3347;
}
QComboBox::drop-down {
    border: 0;
    width: 24px;
}
QTabWidget::pane {
    border: 0;
}
QTabBar::tab {
    background: #101116;
    color: #aeb6c2;
    padding: 10px 18px;
    border: 1px solid #241019;
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
    margin-right: 4px;
}
QTabBar::tab:selected {
    color: #ffffff;
    background: #1a0f15;
    border-color: #e50914;
}
QTableWidget {
    background: #0b0c11;
    alternate-background-color: #101219;
    gridline-color: #242833;
    border: 1px solid #281018;
    border-radius: 8px;
    selection-background-color: #3b1017;
    selection-color: #ffffff;
    font-size: 14px;
}
QTableWidget::item {
    padding: 8px;
}
QHeaderView::section {
    background: #151820;
    color: #d6dae0;
    border: 0;
    border-bottom: 1px solid #3a1119;
    padding: 8px;
    font-weight: 700;
    font-size: 14px;
}
QScrollArea {
    border: 0;
}
QProgressBar {
    background: #0b0c11;
    border: 1px solid #3d1320;
    border-radius: 5px;
    color: #ffffff;
    text-align: center;
}
QProgressBar::chunk {
    background: #e50914;
    border-radius: 4px;
}
QTextEdit {
    background: #090a0f;
    border: 1px solid #281018;
    border-radius: 8px;
    color: #f4f5f7;
}
QMenu {
    background: #101116;
    border: 1px solid #3a1119;
    color: #f4f5f7;
}
QMenu::item {
    padding: 8px 30px 8px 14px;
}
QMenu::item:selected {
    background: #3b1017;
}
"""

LIGHT_STYLESHEET = """
QMainWindow, QWidget {
    background: #f2f4f7;
    color: #151922;
    font-family: Segoe UI, Inter, Arial;
    font-size: 13px;
}
QFrame#Header {
    background: #ffffff;
    border-bottom: 1px solid #e4e7ec;
}
QLabel#Brand {
    color: #151922;
    font-size: 27px;
    font-weight: 850;
}
QLabel#Logo {
    background: transparent;
}
QLabel#Accent {
    color: #c1121f;
    font-weight: 800;
}
QLabel#Muted {
    color: #56616f;
}
QLabel#Clock {
    background: #111827;
    border: 1px solid #ef233c;
    border-radius: 8px;
    color: #ffffff;
    font-size: 28px;
    font-weight: 900;
    padding: 6px 16px;
    min-width: 98px;
}
QFrame#Panel, QGroupBox {
    background: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 8px;
}
QFrame#MetricCard {
    background: #ffffff;
    border: 1px solid #e1e7ef;
    border-radius: 8px;
}
QFrame#MetricCard:hover {
    border: 1px solid #ef233c;
}
QLabel#MetricTitle {
    color: #5b6573;
    font-size: 12px;
    font-weight: 700;
}
QLabel#MetricValue {
    color: #111827;
    font-size: 27px;
    font-weight: 850;
}
QLabel#MetricSub {
    color: #6b7280;
    font-size: 11px;
}
QPushButton {
    background: #ffffff;
    border: 1px solid #d0d7e2;
    border-radius: 6px;
    color: #111827;
    padding: 8px 12px;
    font-weight: 750;
}
QPushButton:hover {
    background: #fff5f6;
    border-color: #ef233c;
    color: #990d1b;
}
QPushButton:pressed {
    background: #ef233c;
    color: #ffffff;
}
QPushButton#HeaderButton {
    background: #f8fafc;
    border: 1px solid #d7dee8;
    border-radius: 8px;
    font-size: 20px;
    padding: 0;
}
QPushButton#HeaderButton::menu-indicator {
    image: none;
    width: 0;
}
QPushButton:disabled {
    color: #a0a8b4;
    border-color: #e5e7eb;
    background: #f6f7f9;
}
QLineEdit, QComboBox, QSpinBox {
    background: #ffffff;
    border: 1px solid #cfd7e2;
    border-radius: 6px;
    color: #111827;
    padding: 8px 10px;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border-color: #ef233c;
}
QCheckBox {
    color: #151922;
    spacing: 8px;
    font-weight: 700;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border: 1px solid #c8d0dc;
    border-radius: 4px;
    background: #ffffff;
}
QCheckBox::indicator:checked {
    background: #ef233c;
    border-color: #ef233c;
}
QComboBox::drop-down {
    border: 0;
    width: 24px;
}
QTabWidget::pane {
    border: 0;
}
QTabBar::tab {
    background: #ffffff;
    color: #4b5563;
    padding: 10px 18px;
    border: 1px solid #e2e8f0;
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
    margin-right: 4px;
}
QTabBar::tab:selected {
    color: #111827;
    background: #fff7f8;
    border-color: #ef233c;
}
QTableWidget {
    background: #ffffff;
    alternate-background-color: #f8fafc;
    gridline-color: #e6eaf0;
    border: 1px solid #e1e7ef;
    border-radius: 8px;
    selection-background-color: #ffe4e8;
    selection-color: #111827;
    font-size: 14px;
}
QTableWidget::item {
    padding: 8px;
}
QHeaderView::section {
    background: #f1f5f9;
    color: #1f2937;
    border: 0;
    border-bottom: 1px solid #d7dee8;
    padding: 8px;
    font-weight: 800;
    font-size: 14px;
}
QScrollArea {
    border: 0;
}
QProgressBar {
    background: #ffffff;
    border: 1px solid #cfd7e2;
    border-radius: 5px;
    color: #111827;
    text-align: center;
}
QProgressBar::chunk {
    background: #ef233c;
    border-radius: 4px;
}
QTextEdit {
    background: #ffffff;
    border: 1px solid #e1e7ef;
    border-radius: 8px;
    color: #111827;
}
QMenu {
    background: #ffffff;
    border: 1px solid #d7dee8;
    color: #111827;
}
QMenu::item {
    padding: 8px 30px 8px 14px;
}
QMenu::item:selected {
    background: #fff1f3;
    color: #990d1b;
}
"""