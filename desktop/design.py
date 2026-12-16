"""Sentinel desktop design system. Local SVGs, bounded tables and painter charts."""

import json
import math
import re
from datetime import datetime
from html import escape
from pathlib import Path

from PySide6.QtCore import (
    QAbstractTableModel,
    QEvent,
    QItemSelectionModel,
    QPoint,
    QPointF,
    QRectF,
    QSignalBlocker,
    QSize,
    QSortFilterProxyModel,
    Qt,
    Signal,
)
from PySide6.QtGui import QColor, QFontMetricsF, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtSvg import QSvgRenderer
from shiboken6 import isValid
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTableView,
    QTextEdit,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from .presentation import CLASS_DESCRIPTIONS, CLASS_FULL, cell, number

DARK = dict(
    bg="#090e12",
    side="#0c141a",
    panel="#111a21",
    inset="#10191f",
    hover="#1b2b33",
    text="#e8efeb",
    muted="#a2b0b5",
    line="#24343d",
    accent="#52dfc1",
    selected="#17332f",
    good="#79d4a5",
    warn="#f1be69",
    bad="#ff9499",
    primary="#52dfc1",
    on="#09221d",
)
LIGHT = dict(
    bg="#f3f2ed",
    side="#eceee8",
    panel="#fbfaf6",
    inset="#f4f3ed",
    hover="#e5ece7",
    text="#182825",
    muted="#4f625c",
    line="#d5ddd7",
    accent="#006b60",
    selected="#dcebe5",
    good="#216c45",
    warn="#815608",
    bad="#af303d",
    primary="#006b60",
    on="#fafaf7",
)

PATHS = {
    "shield": "M12 3 21 7v6c0 5-9 9-9 9S3 18 3 13V7Z M8 12l3 3 5-6",
    "dashboard": "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    "analysis": "M5 3h9l5 5v13H5z M14 3v6h5 M8 13h8 M8 17h5",
    "live": "M3 8c5-5 13-5 18 0 M6 12c3-3 9-3 12 0 M9 16c2-2 4-2 6 0 M12 20h.01",
    "network": "M2 12h5l3-8 4 16 3-8h5",
    "alerts": "M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9 M10 21h4",
    "history": "M3 11a9 9 0 1 1 2 7 M3 4v7h7 M12 7v6l4 2",
    "model": "M8 3v3 M16 3v3 M8 18v3 M16 18v3 M3 8h3 M3 16h3 M18 8h3 M18 16h3 M6 6h12v12H6z M10 10h4v4h-4z",
    "reports": "M4 3h16v18H4z M8 15v3 M12 10v8 M16 7v11",
    "settings": "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8 M9 3h6l1 3 3 1 2 5-2 5-3 1-1 3H9l-1-3-3-1-2-5 2-5 3-1Z",
    "refresh": "M20 11a8 8 0 1 0-2 7 M20 4v7h-7",
    "chevron": "M9 5l7 7-7 7",
    "collapse": "M14 5l-7 7 7 7 M20 4v16",
    "expand": "M10 5l7 7-7 7 M4 4v16",
    "sun": "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8 M12 1v3 M12 20v3 M1 12h3 M20 12h3 M4 4l2 2 M18 18l2 2 M4 20l2-2 M18 6l2-2",
    "upload": "M12 16V3 M7 8l5-5 5 5 M4 15v6h16v-6",
    "download": "M12 3v13 M7 11l5 5 5-5 M4 17v4h16v-4",
    "play": "M8 4l12 8-12 8Z",
    "stop": "M5 5h14v14H5z",
    "edit": "M4 16l12-12 4 4L8 20H4z M14 6l4 4",
    "close": "M6 6l12 12 M6 18 18 6",
    "check": "M4 12l5 5L20 6",
    "info": "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18 M12 11v6 M12 7h.01",
    "trash": "M3 6h18 M9 6V3h6v3 M6 6l1 15h10l1-15 M10 10v7 M14 10v7",
    "filter": "M3 4h18l-7 8v7l-4 2v-9Z",
    "back": "M15 5l-7 7 7 7",
    "up": "M5 15l7-7 7 7",
    "list": "M8 5h13 M8 12h13 M8 19h13 M3 5h.01 M3 12h.01 M3 19h.01",
    "activity": "M2 12h5l3-8 4 16 3-8h5",
    "folder": "M3 5h7l2 3h9v13H3z",
}
_icons = {}


def icon(name, color="#98abc5", size=20):
    key = (name, color, size)
    if key not in _icons:
        path = PATHS.get(name, PATHS["info"])
        svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path d="{path}" fill="none" stroke="{color}" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/></svg>'
        pixmap = QPixmap(size * 2, size * 2)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        QSvgRenderer(svg.encode()).render(painter)
        painter.end()
        pixmap.setDevicePixelRatio(2)
        _icons[key] = QIcon(pixmap)
    return _icons[key]


def stylesheet(c, font=13):
    assets = (Path(__file__).resolve().parent / "assets").as_posix()
    arrow = assets + ("/chevron-dark.svg" if c is DARK else "/chevron-light.svg")
    up = assets + ("/up-dark.svg" if c is DARK else "/up-light.svg")
    dark = c["bg"] == DARK["bg"]
    primary_hover, primary_down = ("#42c8ad", "#36b49d") if dark else ("#00584f", "#004940")
    danger_hover, danger_down = ("#ff8189", "#f16e79") if dark else ("#992736", "#81202e")
    return f'''
    QWidget {{ color:{c["text"]}; font-family:"Segoe UI", "Noto Sans", "DejaVu Sans", sans-serif; font-size:{font}px; }}
    QMainWindow, #shell, #page {{ background:{c["bg"]}; }}
    QScrollArea, QScrollArea > QWidget > QWidget {{ background:transparent; border:0; }}
    #sidebar {{ background:{c["side"]}; border-right:1px solid {c["line"]}; }}
    #topbar {{ background:{c["side"]}; border-bottom:1px solid {c["line"]}; }}
    QLabel {{ background:transparent; border:0; }}
    QLabel[role="muted"] {{ color:{c["muted"]}; }}
    QLabel[role="eyebrow"] {{ color:{c["muted"]}; font-size:{max(12,font-1)}px; font-weight:500; padding:12px 12px 2px; }}
    QLabel[role="title"] {{ font-family:"Segoe UI", "Noto Sans", "DejaVu Sans", sans-serif; font-size:{font+9}px; font-weight:600; }}
    QLabel[role="section"] {{ font-size:{font+2}px; font-weight:600; }}
    QLabel[role="metric"] {{ font-size:{font+12}px; font-weight:600; }}
    QLabel[role="brand"] {{ font-family:"Segoe UI", "Noto Sans", "DejaVu Sans", sans-serif; font-size:17px; font-weight:600; }}
    QLabel[role="good"] {{ color:{c["good"]}; }} QLabel[role="warn"] {{ color:{c["warn"]}; }} QLabel[role="bad"] {{ color:{c["bad"]}; }}
    #card {{ background:{c["panel"]}; border:1px solid {c["line"]}; border-radius:8px; }}
    #inset {{ background:{c["inset"]}; border:1px solid {c["line"]}; border-radius:6px; }}
    #drop {{ background:{c["inset"]}; border:1px dashed {c["muted"]}; border-radius:10px; }}
    #drop[drag="true"], #drop:focus {{ border:2px solid {c["accent"]}; background:{c["selected"]}; }}
    QPushButton, QToolButton {{ background:{c["panel"]}; border:1px solid {c["line"]}; border-radius:6px; padding:8px 12px; font-weight:500; }}
    QPushButton:hover, QToolButton:hover {{ background:{c["hover"]}; border-color:{c["muted"]}; }}
    QPushButton:pressed {{ background:{c["selected"]}; padding-top:9px; padding-bottom:7px; }}
    QPushButton:focus, QToolButton:focus {{ border:2px solid {c["accent"]}; }}
    QPushButton:disabled, QToolButton:disabled {{ color:{c["muted"]}; background:{c["inset"]}; border-color:{c["line"]}; }}
    QPushButton#counter {{ padding:0; border:1px solid transparent; border-radius:4px; }}
    QPushButton#counter:focus {{ border-color:{c["accent"]}; }}
    #counterGroup {{ background:{c["panel"]}; border:1px solid {c["line"]}; border-radius:8px; }}
    QPushButton#counter:hover {{ border-color:{c["accent"]}; background:{c["hover"]}; }}
    QPushButton#counter:pressed {{ padding:0; background:{c["selected"]}; }}
    QPushButton[variant="primary"] {{ background:{c["primary"]}; border-color:{c["primary"]}; color:{c["on"]}; font-weight:600; }}
    QPushButton[variant="primary"]:hover {{ background:{c["accent"]}; border-color:{c["accent"]}; }}
    QPushButton[variant="primary"]:disabled {{ background:{c["inset"]}; color:{c["muted"]}; border-color:{c["line"]}; }}
    QPushButton[variant="danger"] {{ color:{c["bad"]}; }}
    QPushButton[variant="stop"] {{ background:#c2263d; color:white; border:2px solid #c2263d; padding:9px 18px; font-weight:700; }}
    QPushButton[variant="stop"]:hover {{ background:#ad1830; border-color:#ad1830; }}
    QPushButton[variant="stop"]:pressed {{ background:#8e1429; }}
    QPushButton[variant="stop"]:focus {{ border-color:{c["text"]}; }}
    QPushButton[variant="stop"]:disabled {{ background:{c["inset"]}; border-color:{c["line"]}; color:{c["muted"]}; }}
    QPushButton[variant="ghost"], QToolButton {{ background:transparent; border:0; }}
    QPushButton[nav="true"] {{ background:transparent; text-align:left; border:1px solid transparent; border-radius:6px; padding:7px 12px; color:{c["muted"]}; font-weight:500; }}
    QPushButton[nav="true"]:focus, QToolButton#disclosure:focus, QPushButton[variant="ghost"]:focus, QTableView:focus {{ border:1px solid {c["accent"]}; }}
    QPushButton[variant="primary"]:focus {{ border:2px solid {c["text"]}; }}
    QMenu {{ background:{c["panel"]}; border:1px solid {c["line"]}; }}
    QMenu::item {{ padding:7px 16px; }}
    QMenu::item:selected {{ background:{c["selected"]}; color:{c["accent"]}; }}
    QPushButton[nav="true"]:checked {{ background:{c["selected"]}; color:{c["accent"]}; font-weight:600; border-left:3px solid {c["accent"]}; padding-left:9px; }}
    QPushButton[nav="true"]:hover {{ background:{c["hover"]}; color:{c["text"]}; }}
    QToolButton#disclosure {{ background:transparent; border:0; text-align:left; padding:5px 4px; color:{c["text"]}; font-weight:600; }}
    QToolButton#disclosure:hover {{ background:{c["hover"]}; border-radius:4px; }}
    QToolButton#disclosure:disabled {{ color:{c["muted"]}; }}
    QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QDateTimeEdit {{ background:{c["inset"]}; border:1px solid {c["line"]}; border-radius:6px; padding:8px 10px; selection-background-color:{c["primary"]}; min-height:18px; }}
    QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus {{ border-color:{c["accent"]}; }}
    QComboBox::drop-down {{ border:0; width:22px; }}
    QComboBox::down-arrow {{ image:url("{arrow}"); width:14px; height:14px; }}
    QComboBox QAbstractItemView {{ background:{c["panel"]}; border:1px solid {c["line"]}; selection-background-color:{c["selected"]}; padding:5px; }}
    QSpinBox, QDoubleSpinBox {{ padding-right:28px; }}
    QSpinBox::up-button, QDoubleSpinBox::up-button {{ subcontrol-origin:border; subcontrol-position:top right; width:22px; border-left:1px solid {c["line"]}; border-bottom:1px solid {c["line"]}; background:{c["panel"]}; border-top-right-radius:6px; }}
    QSpinBox::down-button, QDoubleSpinBox::down-button {{ subcontrol-origin:border; subcontrol-position:bottom right; width:22px; border-left:1px solid {c["line"]}; background:{c["panel"]}; border-bottom-right-radius:6px; }}
    QSpinBox::up-arrow, QDoubleSpinBox::up-arrow, QHeaderView::up-arrow {{ image:url("{up}"); width:12px; height:12px; }}
    QSpinBox::down-arrow, QDoubleSpinBox::down-arrow, QHeaderView::down-arrow {{ image:url("{arrow}"); width:12px; height:12px; }}
    QAbstractItemView, QListView, QTreeView {{ background:{c["inset"]}; color:{c["text"]}; border:1px solid {c["line"]}; selection-background-color:{c["selected"]}; selection-color:{c["text"]}; outline:0; }}
    QTreeView::item, QListView::item {{ min-height:28px; padding:3px 6px; }}
    QTreeView::item:hover, QListView::item:hover {{ background:{c["hover"]}; }}
    QFileDialog QToolButton {{ background:{c["panel"]}; border:1px solid {c["line"]}; border-radius:5px; padding:5px; }}
    QFileDialog QFrame {{ color:{c["text"]}; }}
    QFileDialog QLineEdit {{ background:{c["inset"]}; color:{c["text"]}; border:1px solid {c["line"]}; border-radius:6px; padding:8px; }}
    QCheckBox {{ spacing:9px; }} QCheckBox::indicator, QGroupBox::indicator {{ width:16px; height:16px; border:1px solid {c["muted"]}; border-radius:4px; background:{c["inset"]}; }}
    #tableEditor > QPushButton {{ padding:8px 7px; }}
    QPushButton#pageButton {{ padding:8px 8px; }}
    QCheckBox#rowCheck {{ spacing:0; background:transparent; }}
    QCheckBox#rowCheck::indicator:indeterminate {{ background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0.39 {c["primary"]},stop:0.4 {c["on"]},stop:0.6 {c["on"]},stop:0.61 {c["primary"]}); border:4px solid {c["primary"]}; width:10px; height:10px; }}
    QCheckBox::indicator:checked, QGroupBox::indicator:checked {{ background:{c["primary"]}; border:1px solid {c["primary"]}; image:url("{assets}/check.svg"); }}
    QTabWidget::pane {{ border:0; }}
    QTabBar::tab {{ background:transparent; color:{c["muted"]}; padding:10px 16px; border-bottom:2px solid transparent; }}
    QTabBar::tab:selected {{ color:{c["accent"]}; border-bottom:2px solid {c["accent"]}; }}
    QTabBar::tab:hover {{ color:{c["text"]}; }}
    QTabBar#networkTabs::tab {{ padding:11px 8px; }}
    QTabBar#networkTabs::scroller {{ width:28px; }}
    QTabBar#networkTabs QToolButton {{ padding:0; background:{c["panel"]}; border:1px solid {c["line"]}; }}
    QTableView {{ background:{c["panel"]}; alternate-background-color:{c["panel"]}; border:0; gridline-color:{c["line"]}; selection-background-color:{c["selected"]}; selection-color:{c["text"]}; outline:0; }}
    QTableView::item {{ border-bottom:1px solid {c["line"]}; padding:5px 10px; }}
    QTableView::item:hover {{ background:{c["hover"]}; }}
    QHeaderView::section {{ background:{c["inset"]}; color:{c["muted"]}; padding:10px; border:0; border-bottom:1px solid {c["line"]}; font-size:{max(12,font-1)}px; font-weight:600; }}
    QTableView#liveFrames::item {{ border:0; padding:5px; }}
    QTableView#liveFrames QHeaderView::section:horizontal {{ padding:7px 8px; border-right:1px solid {c["line"]}; }}
    QTableView#results QHeaderView {{ border:0; }}
    QTableView#results QHeaderView::section:horizontal {{ padding:8px 6px; border-right:1px solid {c["line"]}; }}
    QTableView#results::item {{ padding:5px 7px; border-right:1px solid {c["line"]}; }}
    QTableCornerButton::section {{ background:{c["inset"]}; border:0; }}
    QScrollBar:vertical {{ width:7px; background:transparent; margin:2px; }}
    QScrollBar::handle:vertical {{ background:{c["line"]}; border-radius:3px; min-height:28px; }}
    QScrollBar::handle:vertical:hover {{ background:{c["muted"]}; }}
    QScrollBar:horizontal {{ height:7px; background:transparent; }}
    QScrollBar::handle:horizontal {{ background:{c["line"]}; border-radius:3px; min-width:28px; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ width:0; height:0; }}
    QScrollBar::add-page, QScrollBar::sub-page {{ background:transparent; }}
    QProgressBar {{ border:0; border-radius:2px; background:{c["line"]}; max-height:4px; min-height:4px; }}
    QProgressBar::chunk {{ background:{c["accent"]}; border-radius:2px; }}
    QTextEdit, QPlainTextEdit {{ background:{c["inset"]}; border:1px solid {c["line"]}; border-radius:6px; padding:10px; selection-background-color:{c["primary"]}; font-family:"DejaVu Sans Mono", "Consolas", monospace; }}
    QToolTip {{ color:{c["text"]}; background:{c["panel"]}; border:1px solid {c["line"]}; padding:6px; }}
    QDialog, QMessageBox, QFileDialog {{ background:{c["bg"]}; }}
    QDialog QPushButton {{
        min-height:{max(20, font + 6)}px; padding:8px 14px; border:2px solid {c["line"]};
        border-radius:7px; background:{c["panel"]}; color:{c["text"]};
    }}
    QDialogButtonBox QPushButton {{ min-width:64px; }}
    QDialog QPushButton:hover {{ background:{c["hover"]}; border-color:{c["muted"]}; }}
    QDialog QPushButton:pressed {{ background:{c["selected"]}; border-color:{c["accent"]}; padding:8px 14px; }}
    QDialog QPushButton[variant="primary"] {{ background:{c["accent"]}; border-color:{c["accent"]}; color:{c["on"]}; }}
    QDialog QPushButton[variant="primary"]:hover {{ background:{primary_hover}; border-color:{primary_hover}; }}
    QDialog QPushButton[variant="primary"]:pressed {{ background:{primary_down}; border-color:{primary_down}; }}
    QDialog QPushButton[variant="danger"] {{ background:{c["bad"]}; border-color:{c["bad"]}; color:{c["on"]}; }}
    QDialog QPushButton[variant="danger"]:hover {{ background:{danger_hover}; border-color:{danger_hover}; }}
    QDialog QPushButton[variant="danger"]:pressed {{ background:{danger_down}; border-color:{danger_down}; }}
    QDialog QPushButton:focus {{ border-color:{c["accent"]}; }}
    QDialog QPushButton[variant]:focus {{ border-color:{c["text"]}; }}
    QDialog QPushButton:disabled, QDialog QPushButton[variant]:disabled {{
        color:{c["muted"]}; background:{c["inset"]}; border-color:{c["line"]};
    }}
    QSplitter::handle {{ background:transparent; width:12px; height:12px; }}
    QGroupBox {{ border:1px solid {c["line"]}; border-radius:8px; margin-top:13px; padding:15px; }}
    QGroupBox::title {{ subcontrol-origin:margin; left:12px; padding:0 5px; }}
    #toast {{ background:{c["selected"]}; border:1px solid {c["primary"]}; border-radius:7px; }}
    '''


def text(value="", role=None, wrap=False):
    widget = QLabel(str(value))
    widget.setTextFormat(Qt.TextFormat.PlainText)
    if role:
        widget.setProperty("role", role)
    widget.setWordWrap(wrap)
    widget.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return widget


def button(title, action, glyph=None, variant=None):
    widget = QPushButton(title)
    widget.setAutoDefault(False)
    if not title:
        name = {"sun": "Đổi giao diện", "refresh": "Làm mới", "close": "Đóng thông báo",
                "back": "Quay lại", "chevron": "Mở chi tiết", "trash": "Xóa", "edit": "Chỉnh sửa"}.get(glyph, "Chi tiết")
        widget.setAccessibleName(name)
        widget.setToolTip(name)
    if glyph:
        widget.setIcon(icon(glyph, "#ffffff") if variant == "stop" else icon(glyph))
        widget.setProperty("glyph", glyph)
    if variant:
        widget.setProperty("variant", variant)
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    if action is not None:
        widget.clicked.connect(lambda _checked=False: action())
    return widget


def combo(items):
    widget = QComboBox()
    widget.setMinimumWidth(110)
    for label, value in items:
        widget.addItem(label, value)
    return widget


def field(layout, title, widget):
    box = QVBoxLayout()
    box.setSpacing(6)
    widget.setAccessibleName(title)
    box.addWidget(text(title, "muted"))
    box.addWidget(widget)
    if isinstance(layout, QGridLayout):
        cell = QWidget()
        cell.setLayout(box)
        layout.addWidget(cell)
    else:
        layout.addLayout(box)
    return widget


class ContentTab(QWidget):
    """Only the visible page should contribute to the enclosing scroll area's size."""

    def __init__(self):
        super().__init__()
        self.box = QVBoxLayout(self)
        self.box.setContentsMargins(0, 12, 0, 0)
        self.box.setSpacing(12)

    def sizeHint(self):
        return QSize(0, 0) if self.isHidden() else super().sizeHint()

    def minimumSizeHint(self):
        return QSize(0, 0) if self.isHidden() else super().minimumSizeHint()

    def heightForWidth(self, width):
        return 0 if self.isHidden() else super().heightForWidth(width)


class Card(QFrame):
    def __init__(self, title="", subtitle=""):
        super().__init__()
        self.setObjectName("card")
        self.setMinimumWidth(0)
        self.box = QVBoxLayout(self)
        self.box.setContentsMargins(16, 16, 16, 16)
        self.box.setSpacing(12)
        if title:
            heading = text(title, "section")
            heading.setToolTip(subtitle)
            self.box.addWidget(heading)


class CounterButton(QPushButton):
    """Qt sizes a regular button by its text, ignoring the two labels inside it."""

    def sizeHint(self):
        return self.layout().sizeHint() if self.layout() else super().sizeHint()

    def minimumSizeHint(self):
        return self.sizeHint()

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Enter, Qt.Key.Key_Return):
            self.click()
        else:
            super().keyPressEvent(event)


class Metrics(QWidget):
    def __init__(self, titles, notes=None, actions=None):
        super().__init__()
        self.grid = QGridLayout(self)
        self.grid.setContentsMargins(0, 0, 0, 0)
        self.grid.setSpacing(12)
        if actions:
            self.setObjectName("counterGroup")
            self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
            self.grid.setContentsMargins(4, 4, 4, 4)
            self.grid.setSpacing(4)
        self.titles = titles
        self.cards = []
        self.values = []
        self.columns = 0
        for i, title in enumerate(titles):
            if actions:
                card = CounterButton()
                card.setAutoDefault(False)
                card.setCursor(Qt.CursorShape.PointingHandCursor)
                card.clicked.connect(actions[i])
                card.setObjectName("counter")
                card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
                card.box = QVBoxLayout(card)
                card.box.setContentsMargins(12, 8, 12, 8)
                card.setAccessibleName(title)
            else:
                card = Card()
            card.box.setSpacing(4)
            card.box.addWidget(text(title + ("   ›" if actions else ""), "muted"))
            value = text("—", "metric")
            card.box.addWidget(value)
            if actions:
                for label in card.findChildren(QLabel):
                    label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            if notes:
                card.setToolTip(notes[i])
            self.cards.append(card)
            self.values.append(value)
        self.setMinimumWidth(0)

    def resizeEvent(self, event):
        minimum = max(card.minimumSizeHint().width() for card in self.cards)
        columns = 4 if self.width() >= max(680, 4 * minimum + 3 * self.grid.spacing() + 8) else 2
        if columns != self.columns:
            self.columns = columns
            for i, card in enumerate(self.cards):
                self.grid.addWidget(card, i // columns, i % columns)
        super().resizeEvent(event)

    def set(self, values):
        for title, card, widget, value in zip(self.titles, self.cards, self.values, values):
            widget.setText(number(value))
            if isinstance(card, QPushButton):
                card.setAccessibleName(f"{title} {number(value)}")
                card.setEnabled(value is not None)


def dig(row, key):
    if "." not in key:
        return row.get(key)
    for part in key.split("."):
        row = row.get(part) if isinstance(row, dict) else None
    return row


NUMERIC_COLUMNS = {
    "samples", "source_row", "sample_count", "prediction_score", "available_features",
    "support", "bytes", "packets", "count", "feature_coverage", "precision", "recall",
    "f1", "awid_index", "number", "length", "duration", "response_ms", "score", "queries",
    "baseline_bps", "latest_bps", "src_port", "dst_port", "normal", "flooding", "impersonation", "injection",
}


class Rows(QAbstractTableModel):
    def __init__(self, columns):
        super().__init__()
        self.columns = columns
        self.rows = []
        self.alignments = {
            key: Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight
            for key, *_ in columns if key in NUMERIC_COLUMNS
        }

    def rowCount(self, parent=None):
        return len(self.rows)

    def columnCount(self, parent=None):
        return len(self.columns)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        key = self.columns[index.column()][0]
        if role == Qt.ItemDataRole.TextAlignmentRole:
            return self.alignments.get(key)
        if role not in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole, Qt.ItemDataRole.UserRole):
            return None
        value = dig(self.rows[index.row()], key)
        if role == Qt.ItemDataRole.UserRole:
            if key == "created_date":
                return self.rows[index.row()].get("created_at")
            if key in ("session_date", "detected_date"):
                stamp_key = "session_at" if key == "session_date" else "detected_at"
                return self.rows[index.row()].get(stamp_key)
            return value
        if role == Qt.ItemDataRole.DisplayRole:
            if key == "format" and value:
                return value.upper()
            if key == "status" and value == "failed" and self.rows[index.row()].keys() & {"session_at", "created_at"}:
                return "Thất bại"
            if key == "scope" and (self.rows[index.row()].get("metadata") or {}).get("layout") == "summary":
                return "Tóm tắt kết quả"
            if key == "predicted_label" and value is None and self.rows[index.row()].get("status") == "insufficient_data":
                return "Chưa phân loại"
            if key == "label":
                return cell("predicted_label", value)
            if key in ("precision", "recall", "f1") and isinstance(value, (int, float)):
                return f"{value:.2%}"
            if key in ("created_at", "timestamp", "finished_at") and value:
                return str(value).replace("T", " ")[:19]
            return cell(key, value)
        if role == Qt.ItemDataRole.ToolTipRole:
            if key == "scope" and (self.rows[index.row()].get("metadata") or {}).get("layout") == "summary":
                return "Tóm tắt kết quả của toàn bộ phiên bằng tiếng Việt"
            if key == "prediction_score":
                return cell(key, value) + "\nĐiểm phân loại chưa hiệu chỉnh, không phải xác suất bị tấn công."
            if key in ("predicted_label", "label"):
                name = CLASS_FULL.get(value, cell("predicted_label", value))
                description = CLASS_DESCRIPTIONS.get(value)
                return name + "\n" + description if description else name
            if key == "title":
                for category in ("flooding", "impersonation", "injection"):
                    if value == category.title() + " prediction cluster":
                        return CLASS_FULL[category] + (
                            "\n" + CLASS_DESCRIPTIONS[category] if category in CLASS_DESCRIPTIONS else ""
                        )
            return cell(key, value)
        return None

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.columns[section][1]
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.TextAlignmentRole:
            return self.alignments.get(self.columns[section][0])
        return None

    def set(self, rows):
        # DataTable has already bounded the page and skipped identical snapshots.
        same_ids = (
            rows
            and len(rows) == len(self.rows)
            and all("id" in new and "id" in old and new["id"] == old["id"] for new, old in zip(rows, self.rows))
        )
        if same_ids:
            self.rows = rows
            self.dataChanged.emit(self.index(0, 0), self.index(len(rows) - 1, len(self.columns) - 1))
        else:
            self.beginResetModel()
            self.rows = rows
            self.endResetModel()


class SortRows(QSortFilterProxyModel):
    def lessThan(self, left, right):
        a = left.data(Qt.ItemDataRole.UserRole)
        b = right.data(Qt.ItemDataRole.UserRole)
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            return a < b
        return str(a or "").casefold() < str(b or "").casefold()


# Keep the whole row neutral so the only highlighted row is the current selection.
def row_colors(theme, ink):
    return theme["panel"], theme["hover"], theme["selected"], theme[ink]


PREDICTION_COLORS = {
    name: {label: row_colors(theme, ink) for label, ink in (
        ("normal", "good"), ("flooding", "warn"), ("impersonation", "warn"),
        ("injection", "warn"), (None, "muted"),
    )}
    for name, theme in (("dark", DARK), ("light", LIGHT))
}
SESSION_COLORS = {
    name: {status: row_colors(theme, ink) for status, ink in (
        ("complete", "good"), ("running", "accent"), ("failed", "bad"), (None, "muted"),
    )}
    for name, theme in (("dark", DARK), ("light", LIGHT))
}


class BadgeDelegate(QStyledItemDelegate):
    def __init__(self, parent, color_by=None):
        super().__init__(parent)
        self.color_by = color_by
        if color_by:
            self.hover_y = -1
            parent.setMouseTracking(True)
            self.viewport = parent.viewport()
            self.viewport.installEventFilter(self)

    def eventFilter(self, watched, event):
        if self.color_by and watched is self.viewport:
            if event.type() in (QEvent.Type.MouseMove, QEvent.Type.Leave) and isinstance(self.parent(), QTableView):
                table = self.parent()
                y = -1 if event.type() == QEvent.Type.Leave else int(event.position().y())
                previous = table.rowAt(self.hover_y) if self.hover_y >= 0 else -1
                current = table.rowAt(y) if y >= 0 else -1
                self.hover_y = y
                if previous != current:
                    for row in (previous, current):
                        if row >= 0:
                            watched.update(0, table.rowViewportPosition(row), watched.width(), table.rowHeight(row))
            return False
        return super().eventFilter(watched, event)

    def paint(self, painter, option, index):
        model = index.model()
        key = model.sourceModel().columns[index.column()][0]
        tone = None
        if self.color_by:
            row = model.sourceModel().rows[model.mapToSource(index).row()]
            light = option.palette.base().color().lightness() > 128
            palettes = SESSION_COLORS if self.color_by == "status" else PREDICTION_COLORS
            palette = palettes["light" if light else "dark"]
            c = LIGHT if light else DARK
            category = row.get(self.color_by)
            if self.color_by == "status":
                category = {"ready": "complete", "building": "running"}.get(category, category)
            tone = palette.get(category, palette[None])
            selected = option.state & QStyle.StateFlag.State_Selected
            hovered = 0 <= self.hover_y and option.rect.top() <= self.hover_y <= option.rect.bottom()
            painter.fillRect(option.rect, QColor(tone[2 if selected else 1 if hovered else 0]))
            if selected and index.column() == 0:
                painter.fillRect(option.rect.x(), option.rect.y(), 3, option.rect.height(), QColor(c["accent"]))
            # Keep Qt text layout and dividers without its opaque selection/hover fill.
            if selected or option.state & (QStyle.StateFlag.State_MouseOver | QStyle.StateFlag.State_HasFocus):
                option = QStyleOptionViewItem(option)
                option.state &= ~(
                    QStyle.StateFlag.State_Selected | QStyle.StateFlag.State_MouseOver | QStyle.StateFlag.State_HasFocus
                )
        if key not in ("status", "severity", "mode", "predicted_label", "evidence_status", "format", "verdict"):
            return super().paint(painter, option, index)
        if not self.color_by:
            c = getattr(self.parent().window(), "colors", DARK)
        raw = index.data(Qt.ItemDataRole.UserRole)
        color = (
            c["good"]
            if raw in ("normal", "complete", "valid", "resolved")
            else c["bad"]
            if raw in ("high", "failed", "invalidated")
            else c["warn"]
            if raw in ("flooding", "impersonation", "injection", "medium", "low_confidence", "provisional")
            else c["accent"]
        )
        if key in ("mode", "format") or raw in ("predicted", "low", "open"):
            color = c["text"]
        elif tone and key == self.color_by:
            color = tone[3]
        elif key == "verdict":
            color = c["good"] if raw == "Đúng" else c["muted"] if raw == "—" else c["warn"]
        elif key == "predicted_label" and model.sourceModel().rows[model.mapToSource(index).row()].get(
            "verdict"
        ) not in (None, "—"):
            color = c["text"]
        self.paint_badge(painter, option, index, color, c)

    def paint_badge(self, painter, option, index, color, c):
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(option.rect, QColor(c["selected"]))
        caption = index.data()
        width = min(option.rect.width() - 14, painter.fontMetrics().horizontalAdvance(caption) + 18)
        rect = QRectF(option.rect.x() + 8, option.rect.center().y() - 11, width, 23)
        bg = QColor(color)
        bg.setAlpha(22)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(bg)
        painter.drawRoundedRect(rect, 5, 5)
        painter.setPen(QColor(color))
        painter.drawText(rect.adjusted(7, 0, -5, 0), Qt.AlignmentFlag.AlignVCenter, caption)
        painter.restore()


def wrap_long_words(value):
    """Give Qt soft line breaks for unbroken filenames without altering stored values."""
    return re.sub(r"(\S{32})(?=\S)", r"\1" + "\u200b", value)


class ResultsDelegate(BadgeDelegate):
    def initStyleOption(self, option, index):
        super().initStyleOption(option, index)
        if index.model().sourceModel().columns[index.column()][0] == "filename":
            option.textElideMode = Qt.TextElideMode.ElideMiddle

    def helpEvent(self, event, view, option, index):
        if event.type() == QEvent.Type.ToolTip and index.isValid():
            value = index.data(Qt.ItemDataRole.ToolTipRole)
            if value:
                # Rich text lets Qt wrap the tooltip at the screen edge.
                body = escape(wrap_long_words(value)).replace("\n", "<br>")
                QToolTip.showText(event.globalPos(), f"<qt>{body}</qt>", view.viewport(), option.rect)
                return True
        return super().helpEvent(event, view, option, index)

    def paint_badge(self, painter, option, index, color, colors):
        # Keep the style's hover, selection and bottom border, replacing only the text.
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        caption, opt.text = opt.text, ""
        opt.widget.style().drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)
        metrics = opt.fontMetrics
        rect = opt.rect.adjusted(6, 0, -6, 0)
        if index.model().sourceModel().columns[index.column()][0] == "mode" and metrics.horizontalAdvance(caption) > rect.width():
            # The tooltip and the searchable model retain the bilingual name.
            caption = caption.partition(" (")[0]
        caption = metrics.elidedText(caption, Qt.TextElideMode.ElideRight, max(0, rect.width()))
        painter.save()
        painter.setFont(opt.font)
        painter.setPen(QColor(color))
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, caption)
        painter.restore()


class DataTable(QWidget):
    selected = Signal(dict)
    delegate = BadgeDelegate

    def __init__(self, columns, empty="Chưa có dữ liệu", height=270, *, compact_empty=False, color_by=None, local_search=True):
        super().__init__()
        self.setMinimumWidth(0)
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(0)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Tìm trong trang hiện tại…")
        self.search.setToolTip("Chỉ tìm trong các dòng đang hiển thị trên trang này.")
        self.search.setClearButtonEnabled(True)
        box.addWidget(self.search)
        self.stack = QStackedWidget()
        box.addWidget(self.stack)
        self.model = Rows(columns)
        self.proxy = SortRows()
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(Qt.ItemDataRole.UserRole)
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setItemDelegate(self.delegate(self.table, color_by))
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(42)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(-1, Qt.SortOrder.AscendingOrder)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setMinimumSectionSize(65)
        self.table.horizontalHeader().setToolTip("Bấm để sắp xếp các dòng trên trang hiện tại")
        self.proxy.setFilterKeyColumn(-1)
        self.proxy.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        if local_search:
            self.search.textChanged.connect(self.proxy.setFilterFixedString)
        self.table.selectionModel().selectionChanged.connect(self.selection_changed)
        self.stack.addWidget(self.table)
        empty_widget = QWidget()
        empty_box = QVBoxLayout(empty_widget)
        empty_box.setAlignment(Qt.AlignmentFlag.AlignCenter)
        marker = QLabel()
        marker.setPixmap(icon("folder", size=30).pixmap(30, 30))
        marker.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty_box.addWidget(marker)
        self.empty_label = text(empty, "muted", True)
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty_box.addWidget(self.empty_label)
        self.stack.addWidget(empty_widget)
        self.stack.setCurrentIndex(1)
        self.setMinimumHeight(height)
        if compact_empty:
            full_height = self.stack.maximumHeight()

            def resize_empty(index):
                # The hidden table still contributes its size hint to the stack.
                self.setMinimumHeight(height if index == 0 else 0)
                self.stack.setMaximumHeight(full_height if index == 0 else 104)

            self.stack.currentChanged.connect(resize_empty)
            resize_empty(self.stack.currentIndex())

    def set(self, rows):
        rows = rows[:200]
        if rows == self.model.rows:
            return False
        selected = self.current()
        old_ids = {item["id"] for item in self.selected_rows() if "id" in item}
        vertical = self.table.verticalScrollBar().value()
        horizontal = self.table.horizontalScrollBar().value()
        autoscroll = self.table.hasAutoScroll()
        self.table.setAutoScroll(False)
        blocker = QSignalBlocker(self.table.selectionModel())
        try:
            self.model.set(rows)
            self.stack.setCurrentIndex(0 if rows else 1)
            if old_ids and not self.table.selectionModel().hasSelection():
                flags = QItemSelectionModel.SelectionFlag
                for i, row in enumerate(self.model.rows):
                    if row.get("id") in old_ids:
                        index = self.proxy.mapFromSource(self.model.index(i, 0))
                        if index.isValid():
                            self.table.selectionModel().select(index, flags.Select | flags.Rows)
            self.table.doItemsLayout()
            self.table.verticalScrollBar().setValue(vertical)
            self.table.horizontalScrollBar().setValue(horizontal)
        finally:
            blocker.unblock()
            self.table.setAutoScroll(autoscroll)
        current = self.current()
        if current and current != selected:
            self.selected.emit(current)
        return True

    def selected_rows(self):
        return [self.model.rows[self.proxy.mapToSource(index).row()]
                for index in self.table.selectionModel().selectedRows()]

    def current(self):
        selected = self.table.selectionModel().selectedRows()
        return self.model.rows[self.proxy.mapToSource(selected[0]).row()] if selected else {}

    def selection_changed(self, *args):
        row = self.current()
        if row:
            self.selected.emit(row)


class ResultsTable(DataTable):
    """Paged lists with single-line cells and space for whole rows only."""

    delegate = ResultsDelegate

    def __init__(self, columns, empty, page_viewport, *, color_by="predicted_label", visible_rows=None, local_search=True):
        super().__init__(
            [(key, title) for key, title, _, _ in columns], empty, height=0,
            color_by=color_by, local_search=local_search,
        )
        self.visible_rows = visible_rows
        self.columns = columns
        self.page_viewport = page_viewport
        self.pager_bounds = None
        self.layout().setSpacing(6)
        self.stack.widget(1).layout().setAlignment(Qt.AlignmentFlag.AlignVCenter)
        self.model.alignments.update({
            key: Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
            if key in ("title", "filename", "report_content") or (key == "ssid" and color_by == "status")
            else Qt.AlignmentFlag.AlignCenter
            for key, *_ in columns if key not in NUMERIC_COLUMNS
        })
        self.table.setObjectName("results")
        self.table.setWordWrap(False)
        self.table.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.table.setVerticalScrollMode(QTableView.ScrollMode.ScrollPerItem)
        self.table.setHorizontalScrollMode(QTableView.ScrollMode.ScrollPerPixel)
        self.table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.table.viewport().installEventFilter(self)
        self.stack.widget(1).installEventFilter(self)
        self.page_viewport.installEventFilter(self)
        self.table.horizontalHeader().geometriesChanged.connect(self.fit_rows)
        self.table.horizontalScrollBar().rangeChanged.connect(self.fit_rows)
        self.proxy.rowsInserted.connect(self.fit_rows)
        self.proxy.rowsRemoved.connect(self.fit_rows)
        self.fit_rows()

    def set(self, rows):
        if super().set(rows):
            self.fit_rows()

    def keep_pager_visible(self, content, pager):
        self.pager_bounds = content, pager
        content.installEventFilter(self)
        self.stack.installEventFilter(self)

    def fit_rows(self, *_):
        if not isValid(self.proxy):
            return
        count = self.proxy.rowCount()
        self.stack.setCurrentIndex(0 if count else 1)
        if not count:
            self.stack.setFixedHeight(self.stack.widget(1).heightForWidth(self.width()))
            return
        row_height = max(38, self.table.fontMetrics().height() + 18)
        self.table.verticalHeader().setDefaultSectionSize(row_height)
        height = self.table.horizontalHeader().sizeHint().height() + 2 * self.table.frameWidth()
        bar = self.table.horizontalScrollBar()
        if bar.maximum() > 0:
            height += bar.sizeHint().height()
        # Leave the filters and pager in view on short windows.
        limit = self.visible_rows or max(4, self.page_viewport.height() // (3 * row_height))
        if self.pager_bounds:
            content, pager = self.pager_bounds
            top = self.stack.mapTo(content, QPoint(0, 0)).y()
            available = self.page_viewport.height() - top - height - pager.sizeHint().height() - 16
            limit = max(2, available // row_height)
        self.stack.setFixedHeight(height + min(count, limit) * row_height)

    def eventFilter(self, watched, event):
        if self.pager_bounds and event.type() in (QEvent.Type.LayoutRequest, QEvent.Type.Move):
            self.fit_rows()
        if event.type() in (QEvent.Type.Resize, QEvent.Type.FontChange, QEvent.Type.Show):
            if watched is self.table.viewport():
                self.fit_columns(watched.width())
            self.fit_rows()
        return super().eventFilter(watched, event)

    def fit_columns(self, width):
        # Each column has a readable minimum and a share of the remaining width.
        metrics = self.table.fontMetrics()
        # The compact widths are specified at the desktop's default 13 px font.
        scale = max(1, self.table.font().pixelSize() / 13)
        visible = [(i, column) for i, column in enumerate(self.columns) if not self.table.isColumnHidden(i)]
        minimums = [
            max(round(base * scale), metrics.horizontalAdvance(title) + 18)
            for _, (_, title, base, _) in visible
        ]
        extra = max(0, width - sum(minimums))
        total = sum(column[3] for _, column in visible)
        used = share = 0
        for (index, (_, _, _, weight)), minimum in zip(visible, minimums):
            share += weight
            boundary = round(extra * share / total)
            self.table.setColumnWidth(index, minimum + boundary - used)
            used = boundary


class Details(QTextEdit):
    def __init__(self, height=150):
        super().__init__()
        self.setReadOnly(True)
        self.setMinimumHeight(height)
        self.setMaximumHeight(height + 50)

    def set(self, value):
        content = (
            json.dumps(value, ensure_ascii=False, indent=2, default=str)[:24000]
            if isinstance(value, (dict, list))
            else str(value or "Chọn một mục để xem chi tiết.")
        )
        if content == self.toPlainText():
            return
        vertical = self.verticalScrollBar().value()
        horizontal = self.horizontalScrollBar().value()
        self.setPlainText(content)
        self.verticalScrollBar().setValue(vertical)
        self.horizontalScrollBar().setValue(horizontal)


class FittedImage(QLabel):
    """Keep saved figures inside the viewport without changing the source PNG."""

    def __init__(self, path):
        super().__init__()
        self.original = QPixmap(str(path))
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setMinimumSize(0, 300)
        self.setMaximumHeight(420)
        if self.original.isNull():
            self.setText("Chưa có ảnh kết quả được lưu.")

    def sizeHint(self):
        return QSize(640, 380)

    def resizeEvent(self, event):
        if not self.original.isNull():
            self.setPixmap(
                self.original.scaled(
                    self.size(), Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
                )
            )
        super().resizeEvent(event)


class DropZone(QFrame):
    dropped = Signal(object)
    clicked = Signal()

    def __init__(self, compact=False):
        super().__init__()
        self.setObjectName("drop")
        self.setAcceptDrops(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.caption = text("Thả tệp hoặc chọn tệp" if compact else "Thả tệp vào đây hoặc nhấn để chọn",
                            "section" if compact else "section", True)
        self.hint = text("CSV, PCAP, PCAPNG" if compact else "CSV, PCAP hoặc PCAPNG", "muted", True)
        if compact:
            # A single tappable strip leaves the height to the result table.
            box = QHBoxLayout(self)
            box.setContentsMargins(14, 10, 14, 10)
            box.setSpacing(12)
            self.caption.setWordWrap(False)
        else:
            box = QVBoxLayout(self)
            box.setContentsMargins(18, 20, 18, 20)
            box.setAlignment(Qt.AlignmentFlag.AlignVCenter)
        image = QLabel()
        image.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        image.setPixmap(icon("upload", size=20 if compact else 28).pixmap(20 if compact else 28, 20 if compact else 28))
        image.setAlignment(Qt.AlignmentFlag.AlignCenter)
        box.addWidget(image)
        for label in (self.caption, self.hint):
            label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            if not compact:
                label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            box.addWidget(label)
        if compact:
            box.addStretch(1)
        self.setAccessibleName(self.caption.text())
        self.setAccessibleDescription(self.hint.text())
        self.setToolTip("Chọn một hoặc nhiều tệp để kiểm tra trước khi phân tích.")
        if compact:
            self.setMinimumHeight(0)
            self.setMaximumHeight(64)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()
            event.accept()
        else:
            super().mouseReleaseEvent(event)

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            event.accept()
        else:
            super().mousePressEvent(event)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit()
            event.accept()
        else:
            super().keyPressEvent(event)

    def path_from(self, event):
        urls = event.mimeData().urls()
        if not urls or any(not item.isLocalFile() for item in urls):
            return None
        # Route invalid filenames through the same validation as the file picker
        # so a failed drop gives a reason and clears the previous selection.
        return [Path(item.toLocalFile()) for item in urls]

    def dragEnterEvent(self, event):
        if self.path_from(event):
            event.acceptProposedAction()
            self.setProperty("drag", True)
            self.style().polish(self)

    def dragLeaveEvent(self, event):
        self.setProperty("drag", False)
        self.style().polish(self)

    def dropEvent(self, event):
        self.setProperty("drag", False)
        self.style().polish(self)
        path = self.path_from(event)
        if path:
            event.acceptProposedAction()
            self.dropped.emit(path)


class Chart(QWidget):
    def __init__(self, kind="line", empty="Chưa có dữ liệu quan sát"):
        super().__init__()
        self.kind = kind
        self.values = []
        self.labels = []
        self.empty = empty
        self.setMinimumHeight(280 if kind == "donut" else 140)
        self.segments = []
        self.hovered = None
        if kind == "donut":
            self.setMouseTracking(True)
        self.setMinimumWidth(260 if kind == "donut" else 0)

    def set(self, values, labels=None):
        values = values[-300:]
        # Keep a missing observation distinct from a measured zero.
        if any(not isinstance(v, (int, float)) or not math.isfinite(v) for v in values):
            values, labels = [], []
        labels = (labels or [])[-300:]
        if values != self.values or labels != self.labels:
            if self.kind == "donut":
                self.segments.clear()
                self.hovered = None
                if self.underMouse():
                    QToolTip.hideText()
            self.values = values
            self.labels = labels
            self.update()

    def draw_donut(self, painter, theme, values):
        total = sum(values)
        colors = (("#27865a", "#c69c12", "#ce4654", "#e37828") if theme["bg"] == LIGHT["bg"]
                  else ("#69cca0", "#e7cd60", "#ef7883", "#f39b56"))
        labels = [self.labels[i] if i < len(self.labels) else str(i) for i in range(len(values))]
        counts = [number(v) for v in values]
        shares = ["<0,1%" if 0 < v / total < .001 else f"{v / total:.1%}".replace(".", ",") for v in values]
        font = painter.font()
        font.setPixelSize(max(12, min(16, self.font().pixelSize())))
        metrics = QFontMetricsF(font)
        widths = [max(metrics.horizontalAdvance(t) for t in column) + 2 for column in (labels, counts, shares)]
        legend_width = sum(widths) + 48
        width, height = self.width(), self.height()
        stacked = width < legend_width + min(204, height * .75)
        gap = 12 if stacked else min(48, width * .055)
        line = min(32, max(24, metrics.height() + 8)) if stacked else min(44, height / 5)
        legend_height = line * len(values)
        if stacked:
            diameter = min(width - 8, height - legend_height - gap - 4)
            top = (height - diameter - legend_height - gap) / 2
            ring = QRectF((width - diameter) / 2, top, diameter, diameter)
            lx, ly = (width - legend_width) / 2, ring.bottom() + gap
        else:
            diameter = min(height - 8, width - legend_width - gap - 8)
            left = (width - diameter - gap - legend_width) / 2
            ring = QRectF(left, (height - diameter) / 2, diameter, diameter)
            lx, ly = ring.right() + gap, (height - legend_height) / 2
        thickness = diameter * .135
        inner = ring.adjusted(thickness, thickness, -thickness, -thickness)
        self.segments.clear()
        cumulative = 0
        for i, value in enumerate(values):
            start = 90 - 360 * cumulative / total
            cumulative += value
            end = 90 - 360 * cumulative / total
            if not value:
                continue
            path = QPainterPath()
            path.arcMoveTo(ring, start)
            path.arcTo(ring, start, end - start)
            path.arcTo(inner, end, start - end)
            path.closeSubpath()
            color = QColor(colors[i % len(colors)])
            painter.fillPath(path, color.lighter(112) if self.hovered == i else color)
            self.segments.append((i, path, f"{labels[i]} · {counts[i]} · {shares[i]}"))

        caption = number(total)
        title = painter.font()
        title.setBold(True)
        title.setPixelSize(30)
        natural = QFontMetricsF(title).horizontalAdvance(caption)
        title.setPixelSize(max(1, int(min(32, diameter * .17, 30 * inner.width() * .86 / natural))))
        painter.setFont(title)
        painter.setPen(QColor(theme["text"]))
        painter.drawText(inner, Qt.AlignmentFlag.AlignCenter, caption)

        painter.save()
        scale = min(1, max(0, width - 8) / legend_width)
        if scale < 1:
            lx = (width - legend_width * scale) / 2
        painter.translate(lx, ly)
        painter.scale(scale, 1)
        painter.setFont(font)
        for i, entries in enumerate(zip(labels, counts, shares)):
            y = i * line
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(colors[i % len(colors)]))
            painter.drawEllipse(QPointF(5, y + line / 2), 4.5, 4.5)
            x = 18
            for col, (label, size) in enumerate(zip(entries, widths)):
                painter.setPen(QColor(theme["muted" if col == 2 else "text"]))
                align = Qt.AlignmentFlag.AlignRight if col else Qt.AlignmentFlag.AlignLeft
                painter.drawText(QRectF(x, y, size, line), align | Qt.AlignmentFlag.AlignVCenter, label)
                x += size + 15
        painter.restore()

    def mouseMoveEvent(self, event):
        if self.kind != "donut":
            return super().mouseMoveEvent(event)
        hit = next((item for item in self.segments if item[1].contains(event.position())), None)
        index = hit[0] if hit else None
        if index != self.hovered or (hit and not QToolTip.isVisible()):
            self.hovered = index
            self.update()
            if hit:
                QToolTip.showText(event.globalPosition().toPoint(), hit[2], self)
            else:
                QToolTip.hideText()

    def leaveEvent(self, event):
        if self.hovered is not None:
            self.hovered = None
            QToolTip.hideText()
            self.update()
        super().leaveEvent(event)

    def paintEvent(self, event):
        c = getattr(self.window(), "colors", DARK)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QColor(c["muted"]))
        values = [float(x) for x in self.values if x is not None and math.isfinite(float(x))]
        if not values or (self.kind == "donut" and not sum(values)):
            p.drawText(
                self.rect().adjusted(14, 10, -14, -10),
                Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap,
                self.empty,
            )
            p.end()
            return
        if self.kind == "donut":
            self.draw_donut(p, c, values)
        else:
            maximum = max(max(values), 1)
            steps = min(3, int(maximum))
            ticks = [round(maximum * (1 - i / steps)) for i in range(steps + 1)]
            labels = [number(value) for value in ticks]
            width = max(QFontMetricsF(p.font()).horizontalAdvance(label) for label in labels) + 5
            area = QRectF(width + 8, 15, max(1, self.width() - width - 22), self.height() - 48)
            for tick, label in zip(ticks, labels):
                y = area.bottom() - area.height() * tick / maximum
                p.setPen(QPen(QColor(c["line"]), 1))
                p.drawLine(QPointF(area.left(), y), QPointF(area.right(), y))
                p.setPen(QColor(c["muted"]))
                p.drawText(
                    QRectF(0, y - 10, width, 20), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, label
                )
            points = [
                QPointF(
                    area.left() + (i + 0.5) * area.width() / len(values)
                    if self.kind == "bars"
                    else area.left() + i * area.width() / max(len(values) - 1, 1),
                    area.bottom() - value / maximum * area.height(),
                )
                for i, value in enumerate(values)
            ]
            if self.kind == "bars":
                width = min(28, area.width() / max(len(values), 1) * 0.65)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor(c["accent"]))
                for point in points:
                    if point.y() >= area.bottom():
                        continue
                    p.drawRoundedRect(
                        QRectF(point.x() - width / 2, point.y(), width, max(2, area.bottom() - point.y())), 3, 3
                    )
            else:
                path = QPainterPath(points[0])
                for point in points[1:]:
                    path.lineTo(point)
                fill = QPainterPath(path)
                fill.lineTo(points[-1].x(), area.bottom())
                fill.lineTo(points[0].x(), area.bottom())
                fill.closeSubpath()
                color = QColor(c["accent"])
                color.setAlpha(18)
                p.fillPath(fill, color)
                p.setPen(QPen(QColor(c["accent"]), 2))
                p.drawPath(path)
                if len(points) == 1:
                    p.setBrush(QColor(c["accent"]))
                    p.drawEllipse(points[0], 3, 3)
            p.setPen(QColor(c["muted"]))
            if self.labels:

                def caption(value):
                    try:
                        return datetime.fromisoformat(str(value)).astimezone().strftime("%H:%M:%S")
                    except ValueError:
                        return str(value)[-14:]

                if len(self.labels) == 1:
                    p.drawText(QRectF(area.left(), area.bottom() + 9, area.width(), 20),
                               Qt.AlignmentFlag.AlignHCenter, caption(self.labels[0]))
                else:
                    p.drawText(QRectF(area.left(), area.bottom() + 9, area.width() / 2, 20),
                               Qt.AlignmentFlag.AlignLeft, caption(self.labels[0]))
                    p.drawText(QRectF(area.center().x(), area.bottom() + 9, area.width() / 2, 20),
                               Qt.AlignmentFlag.AlignRight, caption(self.labels[-1]))
        p.end()


class Bar(QStyledItemDelegate):
    """Zero-centered when signed. Values in the previous column keep their units."""

    def paint(self, painter, option, index):
        fraction = index.data(Qt.ItemDataRole.UserRole)
        if not isinstance(fraction, (float, int)):
            return
        palette = getattr(self.parent().window(), "colors", DARK)
        rect = option.rect.adjusted(7, 10, -7, -10)
        zero = rect.center().x()
        end = zero + rect.width() * 0.5 * fraction
        painter.save()
        painter.setPen(QColor(palette["muted"]))
        painter.drawLine(zero, rect.top(), zero, rect.bottom())
        painter.fillRect(
            QRectF(min(zero, end), rect.y(), abs(end - zero), rect.height()),
            QColor(palette["accent" if fraction >= 0 else "warn"]),
        )
        painter.restore()


class PacketRateChart(Chart):
    """Show the newest 120 distinct samples from the same session."""

    def __init__(self, empty, *, timestamps=False):
        super().__init__(empty=empty)
        self.timestamps = timestamps
        self.last_sample = None

    def sample(self, state):
        if not state or state.get("packet_rate") is None:
            return
        sample = (state.get("session_id"), state.get("rate_sampled_at"))
        if sample == self.last_sample:
            return
        same_session = self.last_sample and sample[0] == self.last_sample[0]
        values = self.values[-119:] if same_session else []
        labels = self.labels[-119:] if same_session else []
        values.append(state["packet_rate"])
        if self.timestamps:
            labels.append(sample[1] or "")
        self.last_sample = sample
        self.set(values, labels)
