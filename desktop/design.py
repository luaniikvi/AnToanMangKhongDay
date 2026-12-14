"""Sentinel desktop design system. Local SVGs, bounded tables and painter charts."""

import json
import math
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QSize, QRectF, QPointF, QAbstractTableModel, QSortFilterProxyModel, Signal,QSignalBlocker
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap, QFont
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (QWidget, QFrame, QLabel, QPushButton, QVBoxLayout, QHBoxLayout,
    QGridLayout, QLineEdit, QComboBox, QTableView, QHeaderView, QStackedWidget,
    QProgressBar, QTextEdit, QToolButton, QStyledItemDelegate, QStyle,QSizePolicy)

from .presentation import cell, number,CLASS_COMPACT,CLASS_FULL,CLASS_DESCRIPTIONS

DARK = dict(bg='#0b111d', side='#0e1624', panel='#121d2e', inset='#0e1828', hover='#1b2a40',
            text='#e7eef8', muted='#98abc5', line='#26364d', accent='#42cee5', selected='#173449',
            good='#56d6a1', warn='#f4c165', bad='#ff7f91', primary='#087f97', on='#ffffff')
LIGHT = dict(bg='#f2f5fa', side='#ffffff', panel='#ffffff', inset='#f7f9fc', hover='#eaf0f8',
             text='#192c46', muted='#566984', line='#dbe3ef', accent='#08758c', selected='#e0f1f5',
             good='#177a57', warn='#926015', bad='#be3452', primary='#08788e', on='#ffffff')

PATHS = {
    'shield':'M12 3 21 7v6c0 5-9 9-9 9S3 18 3 13V7Z M8 12l3 3 5-6',
    'dashboard':'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
    'analysis':'M5 3h9l5 5v13H5z M14 3v6h5 M8 13h8 M8 17h5',
    'live':'M3 8c5-5 13-5 18 0 M6 12c3-3 9-3 12 0 M9 16c2-2 4-2 6 0 M12 20h.01',
    'alerts':'M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9 M10 21h4',
    'history':'M3 11a9 9 0 1 1 2 7 M3 4v7h7 M12 7v6l4 2',
    'model':'M8 3v3 M16 3v3 M8 18v3 M16 18v3 M3 8h3 M3 16h3 M18 8h3 M18 16h3 M6 6h12v12H6z M10 10h4v4h-4z',
    'reports':'M4 3h16v18H4z M8 15v3 M12 10v8 M16 7v11',
    'settings':'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8 M9 3h6l1 3 3 1 2 5-2 5-3 1-1 3H9l-1-3-3-1-2-5 2-5 3-1Z',
    'search':'M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14 M15 15l6 6',
    'refresh':'M20 11a8 8 0 1 0-2 7 M20 4v7h-7',
    'chevron':'M9 5l7 7-7 7', 'collapse':'M14 5l-7 7 7 7 M20 4v16',
    'sun':'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8 M12 1v3 M12 20v3 M1 12h3 M20 12h3 M4 4l2 2 M18 18l2 2 M4 20l2-2 M18 6l2-2',
    'upload':'M12 16V3 M7 8l5-5 5 5 M4 15v6h16v-6',
    'download':'M12 3v13 M7 11l5 5 5-5 M4 17v4h16v-4',
    'play':'M8 4l12 8-12 8Z', 'stop':'M5 5h14v14H5z',
    'close':'M6 6l12 12 M6 18 18 6', 'check':'M4 12l5 5L20 6',
    'info':'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18 M12 11v6 M12 7h.01',
    'trash':'M3 6h18 M9 6V3h6v3 M6 6l1 15h10l1-15 M10 10v7 M14 10v7',
    'filter':'M3 4h18l-7 8v7l-4 2v-9Z',
    'back':'M15 5l-7 7 7 7', 'up':'M5 15l7-7 7 7',
    'list':'M8 5h13 M8 12h13 M8 19h13 M3 5h.01 M3 12h.01 M3 19h.01',
    'activity':'M2 12h5l3-8 4 16 3-8h5',
    'folder':'M3 5h7l2 3h9v13H3z',
}
_icons = {}


def icon(name, color='#98abc5', size=20):
    key = (name, color, size)
    if key not in _icons:
        path = PATHS.get(name, PATHS['info'])
        svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path d="{path}" fill="none" stroke="{color}" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/></svg>'
        pixmap = QPixmap(size*2, size*2); pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap); QSvgRenderer(svg.encode()).render(painter); painter.end()
        pixmap.setDevicePixelRatio(2)
        _icons[key] = QIcon(pixmap)
    return _icons[key]


def stylesheet(c, font=13):
    assets=(Path(__file__).resolve().parent/'assets').as_posix()
    arrow=assets+('/chevron-dark.svg' if c is DARK else '/chevron-light.svg')
    up=assets+('/up-dark.svg' if c is DARK else '/up-light.svg')
    return f'''
    QWidget {{ color:{c['text']}; font-family:"Segoe UI"; font-size:{font}px; }}
    QMainWindow, #shell, #page {{ background:{c['bg']}; }}
    QScrollArea, QScrollArea > QWidget > QWidget {{ background:transparent; border:0; }}
    #sidebar {{ background:{c['side']}; border-right:1px solid {c['line']}; }}
    #topbar {{ background:{c['side']}; border-bottom:1px solid {c['line']}; }}
    QLabel {{ background:transparent; border:0; }}
    QLabel[role="muted"] {{ color:{c['muted']}; }}
    QLabel[role="eyebrow"] {{ color:{c['muted']}; font-size:10px; font-weight:600; letter-spacing:1.2px; }}
    QLabel[role="title"] {{ font-size:24px; font-weight:650; }}
    QLabel[role="section"] {{ font-size:14px; font-weight:650; }}
    QLabel[role="metric"] {{ font-size:29px; font-weight:650; }}
    QLabel[role="brand"] {{ font-size:17px; font-weight:700; }}
    QLabel[role="good"] {{ color:{c['good']}; }} QLabel[role="warn"] {{ color:{c['warn']}; }} QLabel[role="bad"] {{ color:{c['bad']}; }}
    #card {{ background:{c['panel']}; border:1px solid {c['line']}; border-radius:10px; }}
    #inset {{ background:{c['inset']}; border:1px solid {c['line']}; border-radius:8px; }}
    #drop {{ background:{c['inset']}; border:1px dashed {c['muted']}; border-radius:10px; }}
    #drop[drag="true"] {{ border:2px solid {c['accent']}; background:{c['selected']}; }}
    QPushButton, QToolButton {{ background:{c['panel']}; border:1px solid {c['line']}; border-radius:6px; padding:8px 13px; font-weight:600; }}
    QPushButton:hover, QToolButton:hover {{ background:{c['hover']}; border-color:{c['muted']}; }}
    QPushButton:pressed {{ background:{c['selected']}; }}
    QPushButton:disabled, QToolButton:disabled {{ color:{c['muted']}; background:{c['inset']}; border-color:{c['line']}; }}
    QPushButton[variant="primary"] {{ background:{c['primary']}; border-color:{c['primary']}; color:white; }}
    QPushButton[variant="primary"]:hover {{ background:#0c94ac; }}
    QPushButton[variant="primary"]:disabled {{ background:{c['inset']}; color:{c['muted']}; border-color:{c['line']}; }}
    QPushButton[variant="danger"] {{ color:{c['bad']}; }}
    QPushButton[variant="ghost"], QToolButton {{ background:transparent; border:0; }}
    QPushButton[nav="true"] {{ background:transparent; text-align:left; border:0; border-radius:7px; padding:11px 14px; color:{c['muted']}; font-weight:500; }}
    QPushButton[nav="true"]:checked {{ background:{c['selected']}; color:{c['accent']}; font-weight:650; }}
    QPushButton[nav="true"]:hover {{ background:{c['hover']}; color:{c['text']}; }}
    QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QDateTimeEdit {{ background:{c['inset']}; border:1px solid {c['line']}; border-radius:6px; padding:8px 10px; selection-background-color:{c['primary']}; min-height:18px; }}
    QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus {{ border-color:{c['accent']}; }}
    QComboBox::drop-down {{ border:0; width:22px; }}
    QComboBox::down-arrow {{ image:url("{arrow}"); width:14px; height:14px; }}
    QComboBox QAbstractItemView {{ background:{c['panel']}; border:1px solid {c['line']}; selection-background-color:{c['selected']}; padding:5px; }}
    QSpinBox, QDoubleSpinBox {{ padding-right:28px; }}
    QSpinBox::up-button, QDoubleSpinBox::up-button {{ subcontrol-origin:border; subcontrol-position:top right; width:22px; border-left:1px solid {c['line']}; border-bottom:1px solid {c['line']}; background:{c['panel']}; border-top-right-radius:6px; }}
    QSpinBox::down-button, QDoubleSpinBox::down-button {{ subcontrol-origin:border; subcontrol-position:bottom right; width:22px; border-left:1px solid {c['line']}; background:{c['panel']}; border-bottom-right-radius:6px; }}
    QSpinBox::up-arrow, QDoubleSpinBox::up-arrow, QHeaderView::up-arrow {{ image:url("{up}"); width:12px; height:12px; }}
    QSpinBox::down-arrow, QDoubleSpinBox::down-arrow, QHeaderView::down-arrow {{ image:url("{arrow}"); width:12px; height:12px; }}
    QAbstractItemView, QListView, QTreeView {{ background:{c['inset']}; color:{c['text']}; border:1px solid {c['line']}; selection-background-color:{c['selected']}; selection-color:{c['text']}; outline:0; }}
    QTreeView::item, QListView::item {{ min-height:28px; padding:3px 6px; }}
    QTreeView::item:hover, QListView::item:hover {{ background:{c['hover']}; }}
    QFileDialog QToolButton {{ background:{c['panel']}; border:1px solid {c['line']}; border-radius:5px; padding:5px; }}
    QFileDialog QFrame {{ color:{c['text']}; }}
    QFileDialog QLineEdit {{ background:{c['inset']}; color:{c['text']}; border:1px solid {c['line']}; border-radius:6px; padding:8px; }}
    QCheckBox {{ spacing:9px; }} QCheckBox::indicator, QGroupBox::indicator {{ width:16px; height:16px; border:1px solid {c['muted']}; border-radius:4px; background:{c['inset']}; }}
    QCheckBox::indicator:checked, QGroupBox::indicator:checked {{ background:{c['primary']}; border:1px solid {c['primary']}; image:url("{assets}/check.svg"); }}
    QTabWidget::pane {{ border:0; }}
    QTabBar::tab {{ background:transparent; color:{c['muted']}; padding:11px 18px; border-bottom:2px solid transparent; }}
    QTabBar::tab:selected {{ color:{c['accent']}; border-bottom:2px solid {c['accent']}; }}
    QTabBar::tab:hover {{ color:{c['text']}; }}
    QTableView {{ background:{c['panel']}; alternate-background-color:{c['panel']}; border:0; gridline-color:{c['line']}; selection-background-color:{c['selected']}; selection-color:{c['text']}; outline:0; }}
    QTableView::item {{ border-bottom:1px solid {c['line']}; padding:5px 10px; }}
    QTableView::item:hover {{ background:{c['hover']}; }}
    QHeaderView::section {{ background:{c['inset']}; color:{c['muted']}; padding:10px; border:0; border-bottom:1px solid {c['line']}; font-size:11px; font-weight:650; }}
    QTableCornerButton::section {{ background:{c['inset']}; border:0; }}
    QScrollBar:vertical {{ width:7px; background:transparent; margin:2px; }}
    QScrollBar::handle:vertical {{ background:{c['line']}; border-radius:3px; min-height:28px; }}
    QScrollBar::handle:vertical:hover {{ background:{c['muted']}; }}
    QScrollBar:horizontal {{ height:7px; background:transparent; }}
    QScrollBar::handle:horizontal {{ background:{c['line']}; border-radius:3px; min-width:28px; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ width:0; height:0; }}
    QScrollBar::add-page, QScrollBar::sub-page {{ background:transparent; }}
    QProgressBar {{ border:0; border-radius:2px; background:{c['line']}; max-height:4px; min-height:4px; }}
    QProgressBar::chunk {{ background:{c['accent']}; border-radius:2px; }}
    QTextEdit, QPlainTextEdit {{ background:{c['inset']}; border:1px solid {c['line']}; border-radius:7px; padding:10px; selection-background-color:{c['primary']}; }}
    QToolTip {{ color:{c['text']}; background:{c['panel']}; border:1px solid {c['line']}; padding:6px; }}
    QDialog, QMessageBox, QFileDialog {{ background:{c['bg']}; }}
    QSplitter::handle {{ background:transparent; width:12px; height:12px; }}
    QGroupBox {{ border:1px solid {c['line']}; border-radius:8px; margin-top:13px; padding:15px; }}
    QGroupBox::title {{ subcontrol-origin:margin; left:12px; padding:0 5px; }}
    #toast {{ background:{c['selected']}; border:1px solid {c['primary']}; border-radius:7px; }}
    '''


def text(value='', role=None, wrap=False):
    widget = QLabel(str(value))
    if role: widget.setProperty('role', role)
    widget.setWordWrap(wrap)
    widget.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return widget


def button(title, action, glyph=None, variant=None):
    widget = QPushButton(title)
    if glyph: widget.setIcon(icon(glyph));widget.setProperty('glyph',glyph)
    if variant: widget.setProperty('variant', variant)
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    widget.clicked.connect(lambda checked=False: action())
    return widget


def combo(items):
    widget = QComboBox(); widget.setMinimumWidth(110)
    for label, value in items: widget.addItem(label, value)
    return widget


def field(layout, title, widget):
    box = QVBoxLayout(); box.setSpacing(6); box.addWidget(text(title, 'muted')); box.addWidget(widget)
    layout.addLayout(box)
    return widget


class Card(QFrame):
    def __init__(self, title='', subtitle=''):
        super().__init__(); self.setObjectName('card'); self.setMinimumWidth(0)
        self.box = QVBoxLayout(self); self.box.setContentsMargins(20,18,20,18); self.box.setSpacing(14)
        if title: self.box.addWidget(text(title,'section'))
        if subtitle: self.box.addWidget(text(subtitle,'muted',True))


class Metrics(QWidget):
    def __init__(self, titles, colors=None, notes=None):
        super().__init__(); self.grid = QGridLayout(self); self.grid.setContentsMargins(0,0,0,0); self.grid.setSpacing(14)
        self.cards=[]; self.values=[]; self.columns=0
        for i,title in enumerate(titles):
            card=Card(); card.box.setSpacing(9)
            card.box.addWidget(text(title,'muted'))
            value=text('—','metric'); card.box.addWidget(value)
            note=text(notes[i] if notes else 'Dữ liệu từ các phiên đã lưu','muted',True); note.setStyleSheet('font-size:11px')
            card.box.addWidget(note); self.cards.append(card); self.values.append(value)
        self.setMinimumWidth(0)

    def resizeEvent(self,event):
        columns=4 if self.width()>=850 else 2
        if columns!=self.columns:
            self.columns=columns
            for i,card in enumerate(self.cards): self.grid.addWidget(card,i//columns,i%columns)
        super().resizeEvent(event)

    def set(self,values):
        for widget,value in zip(self.values,values): widget.setText(number(value))


def dig(row,key):
    for part in key.split('.'):
        row=row.get(part) if isinstance(row,dict) else None
    return row


class Rows(QAbstractTableModel):
    def __init__(self,columns): super().__init__(); self.columns=columns; self.rows=[]
    def rowCount(self,parent=None): return len(self.rows)
    def columnCount(self,parent=None): return len(self.columns)
    def data(self,index,role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid(): return None
        key=self.columns[index.column()][0];value=dig(self.rows[index.row()],key)
        if role==Qt.ItemDataRole.UserRole: return value
        if role==Qt.ItemDataRole.DisplayRole:
            if key=='scope' and (self.rows[index.row()].get('metadata') or {}).get('layout')=='summary':return 'Tóm tắt kết quả'
            if key=='predicted_label':return CLASS_COMPACT.get(value,cell(key,value))
            if key=='label':return cell('predicted_label',value)
            if key in ('precision','recall','f1') and isinstance(value,(int,float)):return f'{value:.2%}'
            if key in ('created_at','timestamp','finished_at') and value: return str(value).replace('T',' ')[:19]
            return cell(key,value)
        if role==Qt.ItemDataRole.ToolTipRole:
            if key=='scope' and (self.rows[index.row()].get('metadata') or {}).get('layout')=='summary':return 'Tóm tắt kết quả của toàn bộ phiên bằng tiếng Việt'
            if key=='prediction_score':return 'Điểm phân loại chưa hiệu chỉnh, không phải xác suất bị tấn công.'
            if key in ('predicted_label','label'):
                name=CLASS_FULL.get(value,cell('predicted_label',value));description=CLASS_DESCRIPTIONS.get(value)
                return name+'\n'+description if description else name
            if key=='title':
                for category in ('flooding','impersonation','injection'):
                    if value==category.title()+' prediction cluster':
                        return CLASS_FULL[category]+('\n'+CLASS_DESCRIPTIONS[category] if category in CLASS_DESCRIPTIONS else '')
            return cell(key,value)
        return None
    def headerData(self,section,orientation,role=Qt.ItemDataRole.DisplayRole):
        if orientation==Qt.Orientation.Horizontal and role==Qt.ItemDataRole.DisplayRole: return self.columns[section][1]
        return None
    def set(self,rows):
        rows=list(rows[:200])
        if rows==self.rows:return False
        if rows and len(rows)==len(self.rows) and all('id' in row for row in rows+self.rows) and [row['id'] for row in rows]==[row['id'] for row in self.rows]:
            self.rows=rows;self.dataChanged.emit(self.index(0,0),self.index(len(rows)-1,len(self.columns)-1))
        else:self.beginResetModel();self.rows=rows;self.endResetModel()
        return True


class SortRows(QSortFilterProxyModel):
    def lessThan(self,left,right):
        a=left.data(Qt.ItemDataRole.UserRole);b=right.data(Qt.ItemDataRole.UserRole)
        if isinstance(a,(int,float)) and isinstance(b,(int,float)): return a<b
        return str(a or '').casefold()<str(b or '').casefold()


class BadgeDelegate(QStyledItemDelegate):
    def __init__(self,parent): super().__init__(parent)
    def paint(self,painter,option,index):
        model=index.model(); key=model.sourceModel().columns[index.column()][0]
        if key not in ('status','severity','mode','predicted_label','evidence_status','format','verdict'):
            return super().paint(painter,option,index)
        c=getattr(self.parent().window(),'colors',DARK)
        raw=index.data(Qt.ItemDataRole.UserRole)
        color=c['good'] if raw in ('normal','complete','valid','resolved') else c['bad'] if raw in ('high','failed','invalidated') else c['warn'] if raw in ('flooding','impersonation','injection','medium','low_confidence','provisional') else c['accent']
        if key=='verdict':
            color=c['good'] if raw=='Đúng' else c['muted'] if raw=='—' else c['warn']
        elif key=='predicted_label' and model.sourceModel().rows[model.mapToSource(index).row()].get('verdict') not in (None,'—'):
            color=c['text']
        painter.save();painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if option.state & QStyle.StateFlag.State_Selected: painter.fillRect(option.rect,QColor(c['selected']))
        caption=index.data();width=min(option.rect.width()-14,painter.fontMetrics().horizontalAdvance(caption)+18)
        rect=QRectF(option.rect.x()+8,option.rect.center().y()-11,width,23)
        bg=QColor(color);bg.setAlpha(22);painter.setPen(Qt.PenStyle.NoPen);painter.setBrush(bg);painter.drawRoundedRect(rect,5,5)
        painter.setPen(QColor(color));caption=painter.fontMetrics().elidedText(caption,Qt.TextElideMode.ElideRight,int(width-12))
        painter.drawText(rect.adjusted(7,0,-5,0),Qt.AlignmentFlag.AlignVCenter,caption);painter.restore()


class DataTable(QWidget):
    selected = Signal(dict)
    def __init__(self,columns,empty='Chưa có dữ liệu',height=270):
        super().__init__();self.setMinimumWidth(0)
        box=QVBoxLayout(self);box.setContentsMargins(0,0,0,0);box.setSpacing(0)
        self.search=QLineEdit();self.search.setPlaceholderText('Tìm trong trang hiện tại…');self.search.setToolTip('Lọc các dòng đang hiển thị; dùng bộ lọc của trang để tìm toàn bộ dữ liệu.');self.search.setClearButtonEnabled(True);box.addWidget(self.search)
        self.stack=QStackedWidget();box.addWidget(self.stack)
        self.model=Rows(columns);self.proxy=SortRows();self.proxy.setSourceModel(self.model);self.proxy.setSortRole(Qt.ItemDataRole.UserRole)
        self.table=QTableView();self.table.setModel(self.proxy);self.table.setItemDelegate(BadgeDelegate(self.table))
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows);self.table.setSelectionMode(QTableView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableView.EditTrigger.NoEditTriggers);self.table.setShowGrid(False);self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(42);self.table.setSortingEnabled(True);self.table.sortByColumn(-1,Qt.SortOrder.AscendingOrder)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setMinimumSectionSize(65);self.table.horizontalHeader().setToolTip('Bấm để sắp xếp các dòng trên trang hiện tại')
        self.proxy.setFilterKeyColumn(-1);self.proxy.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive);self.search.textChanged.connect(self.proxy.setFilterFixedString)
        self.table.selectionModel().selectionChanged.connect(self.selection_changed)
        self.stack.addWidget(self.table)
        empty_widget=QWidget();empty_box=QVBoxLayout(empty_widget);empty_box.setAlignment(Qt.AlignmentFlag.AlignCenter)
        marker=QLabel();marker.setPixmap(icon('folder',size=30).pixmap(30,30));marker.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty_box.addWidget(marker);self.empty_label=text(empty,'muted',True);self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter);empty_box.addWidget(self.empty_label)
        self.stack.addWidget(empty_widget);self.stack.setCurrentIndex(1);self.setMinimumHeight(height)
    def set(self,rows):
        rows=list(rows[:200])
        if rows==self.model.rows:return
        selected=self.current();old=selected.get('id');vertical=self.table.verticalScrollBar().value();horizontal=self.table.horizontalScrollBar().value()
        autoscroll=self.table.hasAutoScroll();self.table.setAutoScroll(False)
        blocker=QSignalBlocker(self.table.selectionModel())
        try:
            self.model.set(rows);self.stack.setCurrentIndex(0 if rows else 1)
            if old is not None and self.current().get('id')!=old:
                for i,row in enumerate(self.model.rows):
                    if row.get('id')==old:self.table.selectRow(self.proxy.mapFromSource(self.model.index(i,0)).row());break
            self.table.doItemsLayout();self.table.verticalScrollBar().setValue(vertical);self.table.horizontalScrollBar().setValue(horizontal)
        finally:blocker.unblock();self.table.setAutoScroll(autoscroll)
        current=self.current()
        if current and current!=selected:self.selected.emit(current)
    def current(self):
        selected=self.table.selectionModel().selectedRows()
        return self.model.rows[self.proxy.mapToSource(selected[0]).row()] if selected else {}
    def selection_changed(self,*args):
        row=self.current()
        if row:self.selected.emit(row)


class Details(QTextEdit):
    def __init__(self,height=150):
        super().__init__();self.setReadOnly(True);self.setMinimumHeight(height);self.setMaximumHeight(height+50)
    def set(self,value):
        content=json.dumps(value,ensure_ascii=False,indent=2,default=str)[:24000] if isinstance(value,(dict,list)) else str(value or 'Chọn một mục để xem chi tiết.')
        if content==self.toPlainText():return
        vertical=self.verticalScrollBar().value();horizontal=self.horizontalScrollBar().value()
        self.setPlainText(content);self.verticalScrollBar().setValue(vertical);self.horizontalScrollBar().setValue(horizontal)


class FittedImage(QLabel):
    """Keep saved figures inside the viewport without changing the source PNG."""
    def __init__(self,path):
        super().__init__();self.original=QPixmap(str(path));self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
        self.setMinimumSize(0,300);self.setMaximumHeight(420)
        if self.original.isNull():self.setText('Chưa có ảnh kết quả được lưu.')
    def sizeHint(self):return QSize(640,380)
    def resizeEvent(self,event):
        if not self.original.isNull():self.setPixmap(self.original.scaled(self.size(),Qt.AspectRatioMode.KeepAspectRatio,Qt.TransformationMode.SmoothTransformation))
        super().resizeEvent(event)


class DropZone(QFrame):
    dropped=Signal(str)
    def __init__(self):
        super().__init__();self.setObjectName('drop');self.setAcceptDrops(True)
        box=QVBoxLayout(self);box.setContentsMargins(18,20,18,20);box.setAlignment(Qt.AlignmentFlag.AlignCenter)
        image=QLabel();image.setPixmap(icon('upload','#42cee5',28).pixmap(28,28));image.setAlignment(Qt.AlignmentFlag.AlignCenter)
        box.addWidget(image);self.caption=text('Kéo thả file vào đây','section');self.caption.setAlignment(Qt.AlignmentFlag.AlignCenter);box.addWidget(self.caption)
        self.subtitle=text('PCAP · PCAPNG · CSV AWID','muted',True);self.subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter);box.addWidget(self.subtitle)
        self.subtitle.setMinimumWidth(250);self.subtitle.setMinimumHeight(24)
    def path_from(self,event):
        urls=event.mimeData().urls()
        if len(urls)==1 and urls[0].isLocalFile():
            p=Path(urls[0].toLocalFile())
            if p.suffix.lower() in ('.csv','.pcap','.pcapng') and p.is_file():return str(p)
        return None
    def dragEnterEvent(self,event):
        if self.path_from(event):event.acceptProposedAction();self.setProperty('drag',True);self.style().polish(self)
    def dragLeaveEvent(self,event): self.setProperty('drag',False);self.style().polish(self)
    def dropEvent(self,event):
        self.setProperty('drag',False);self.style().polish(self)
        path=self.path_from(event)
        if path:event.acceptProposedAction();self.dropped.emit(path)


class Chart(QWidget):
    def __init__(self,kind='line',empty='Chưa có dữ liệu quan sát'):
        super().__init__();self.kind=kind;self.values=[];self.labels=[];self.empty=empty;self.setMinimumHeight(140);self.setMinimumWidth(0)
    def set(self,values,labels=None):self.values=list(values[-300:]);self.labels=list(labels or [])[-300:];self.update()
    def paintEvent(self,event):
        c=getattr(self.window(),'colors',DARK);p=QPainter(self);p.setRenderHint(QPainter.RenderHint.Antialiasing);p.setPen(QColor(c['muted']))
        values=[float(x) for x in self.values if x is not None and math.isfinite(float(x))]
        if not values or (self.kind=='donut' and not sum(values)):
            p.drawText(self.rect().adjusted(14,10,-14,-10),Qt.AlignmentFlag.AlignCenter|Qt.TextFlag.TextWordWrap,self.empty);p.end();return
        if self.kind=='donut':
            colors=[c['good'],c['bad'],c['warn'],c['accent']];total=sum(values);diameter=min(self.height()-25,self.width()*.47);r=QRectF(8,(self.height()-diameter)/2,diameter,diameter)
            angle=90*16
            for i,value in enumerate(values):
                span=-round(value/total*360*16);p.setPen(QPen(QColor(colors[i%4]),19));p.drawArc(r.adjusted(13,13,-13,-13),angle,span);angle+=span
            p.setPen(QColor(c['text']));font=p.font();font.setPixelSize(22);font.setBold(True);p.setFont(font);p.drawText(r,Qt.AlignmentFlag.AlignCenter,number(int(total)))
            font.setPixelSize(11);font.setBold(False);p.setFont(font)
            for i,value in enumerate(values):
                y=30+i*34;x=diameter+28;p.setBrush(QColor(colors[i%4]));p.setPen(Qt.PenStyle.NoPen);p.drawEllipse(QPointF(x,y),3,3);p.setPen(QColor(c['muted']))
                label=self.labels[i] if i<len(self.labels) else str(i);p.drawText(QRectF(x+12,y-10,self.width()-x-18,25),Qt.AlignmentFlag.AlignVCenter,f'{label}   {number(int(value))}')
        else:
            area=QRectF(38,15,self.width()-52,self.height()-48);maximum=max(max(values),1)
            for tick in range(4):
                y=area.top()+area.height()*tick/3;p.setPen(QPen(QColor(c['line']),1));p.drawLine(QPointF(area.left(),y),QPointF(area.right(),y));p.setPen(QColor(c['muted']));p.drawText(QRectF(0,y-8,30,17),Qt.AlignmentFlag.AlignRight,str(round(maximum*(1-tick/3))))
            points=[QPointF(area.left()+(i+.5)*area.width()/len(values) if self.kind=='bars' else area.left()+i*area.width()/max(len(values)-1,1),area.bottom()-value/maximum*area.height()) for i,value in enumerate(values)]
            if self.kind=='bars':
                width=min(28,area.width()/max(len(values),1)*.65);p.setPen(Qt.PenStyle.NoPen);p.setBrush(QColor(c['accent']))
                for point in points:p.drawRoundedRect(QRectF(point.x()-width/2,point.y(),width,max(2,area.bottom()-point.y())),3,3)
            else:
                path=QPainterPath(points[0])
                for point in points[1:]:path.lineTo(point)
                fill=QPainterPath(path);fill.lineTo(points[-1].x(),area.bottom());fill.lineTo(points[0].x(),area.bottom());fill.closeSubpath();color=QColor(c['accent']);color.setAlpha(18);p.fillPath(fill,color);p.setPen(QPen(QColor(c['accent']),2));p.drawPath(path)
                if len(points)==1:p.setBrush(QColor(c['accent']));p.drawEllipse(points[0],3,3)
            p.setPen(QColor(c['muted']))
            if self.labels:
                def caption(value):
                    try:return datetime.fromisoformat(str(value)).astimezone().strftime('%H:%M:%S')
                    except ValueError:return str(value)[-14:]
                p.drawText(QRectF(area.left(),area.bottom()+9,area.width()/2,20),Qt.AlignmentFlag.AlignLeft,caption(self.labels[0]))
                p.drawText(QRectF(area.center().x(),area.bottom()+9,area.width()/2,20),Qt.AlignmentFlag.AlignRight,caption(self.labels[-1]))
        p.end()
