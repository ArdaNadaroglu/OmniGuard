from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PyQt6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)


class MetricCard(QFrame):
    def __init__(self, title: str, value: str = "-", subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("MetricCard")
        self.setMinimumHeight(118)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        self.title_label = QLabel(title)
        self.title_label.setObjectName("MetricTitle")
        self.value_label = QLabel(value)
        self.value_label.setObjectName("MetricValue")
        self.value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.subtitle_label = QLabel(subtitle)
        self.subtitle_label.setObjectName("MetricSub")
        self.subtitle_label.setWordWrap(True)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)
        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)
        layout.addWidget(self.subtitle_label)

    def set_value(self, value: str, subtitle: str | None = None) -> None:
        self.value_label.setText(value)
        if subtitle is not None:
            self.subtitle_label.setText(subtitle)


class InfoSection(QFrame):
    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Panel")
        self._grid = QGridLayout()
        self._grid.setContentsMargins(0, 0, 0, 0)
        self._grid.setHorizontalSpacing(18)
        self._grid.setVerticalSpacing(10)

        title_label = QLabel(title)
        title_label.setObjectName("Accent")
        title_label.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)
        layout.addWidget(title_label)
        layout.addLayout(self._grid)

    def set_items(self, items: list[tuple[str, str]]) -> None:
        while self._grid.count():
            item = self._grid.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

        for row, (label, value) in enumerate(items):
            label_widget = QLabel(label)
            label_widget.setObjectName("Muted")
            label_widget.setMinimumWidth(170)
            value_widget = QLabel(value)
            value_widget.setWordWrap(True)
            value_widget.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self._grid.addWidget(label_widget, row, 0)
            self._grid.addWidget(value_widget, row, 1)


class SparklineWidget(QWidget):
    def __init__(self, title: str, color: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.title = title
        self.color = QColor(color)
        self.values: list[float] = []
        self.setMinimumHeight(175)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def push(self, value: float | None) -> None:
        if value is None:
            return
        self.values.append(max(0.0, min(100.0, float(value))))
        if len(self.values) > 80:
            self.values = self.values[-80:]
        self.update()

    def paintEvent(self, event) -> None:  # type: ignore[override]
        del event
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = self.rect().adjusted(12, 12, -12, -12)

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#101116"))
        painter.drawRoundedRect(rect, 8, 8)

        painter.setPen(QPen(QColor("#2a2e38"), 1))
        for idx in range(1, 4):
            y = rect.top() + rect.height() * idx / 4
            painter.drawLine(rect.left() + 10, int(y), rect.right() - 10, int(y))

        painter.setPen(QColor("#a8afb8"))
        painter.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
        painter.drawText(rect.adjusted(14, 10, -14, -10), Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft, self.title)

        if len(self.values) < 2:
            painter.setPen(QColor("#737b88"))
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, "Veri bekleniyor")
            return

        graph = rect.adjusted(16, 36, -16, -22)
        step = graph.width() / max(1, len(self.values) - 1)
        path = QPainterPath()
        for index, value in enumerate(self.values):
            x = graph.left() + index * step
            y = graph.bottom() - (value / 100.0) * graph.height()
            if index == 0:
                path.moveTo(x, y)
            else:
                path.lineTo(x, y)

        shadow_pen = QPen(QColor(229, 9, 20, 75), 5)
        shadow_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(shadow_pen)
        painter.drawPath(path)

        line_pen = QPen(self.color, 2)
        line_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(line_pen)
        painter.drawPath(path)

        latest = self.values[-1]
        painter.setPen(QColor("#ffffff"))
        painter.setFont(QFont("Segoe UI", 18, QFont.Weight.Bold))
        painter.drawText(rect.adjusted(14, 8, -14, -10), Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignRight, f"{latest:.1f}%")


def two_column_row(left: QWidget, right: QWidget) -> QWidget:
    wrapper = QWidget()
    layout = QHBoxLayout(wrapper)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(14)
    layout.addWidget(left)
    layout.addWidget(right)
    return wrapper
