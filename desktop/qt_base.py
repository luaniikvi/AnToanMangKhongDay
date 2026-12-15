"""Shared page layout, pagination and local dialogs for the Qt desktop."""

from pathlib import Path

from PySide6.QtCore import QSize, Qt, QTimer, QUrl
from PySide6.QtGui import QPalette
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QListView,
    QProgressBar,
    QScrollArea,
    QSplitter,
    QToolButton,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from .design import Details, button, icon, stylesheet, text


def row(*widgets):
    box = QHBoxLayout()
    box.setSpacing(12)
    for widget in widgets:
        if isinstance(widget, QWidget):
            box.addWidget(widget)
        else:
            box.addLayout(widget)
    return box


def split(*widgets):
    value = QSplitter(Qt.Orientation.Horizontal)
    value.setChildrenCollapsible(False)
    for widget in widgets:
        value.addWidget(widget)
    return value


def technical(layout, title="Chi tiết kỹ thuật", height=150):
    box = QWidget()
    inside = QVBoxLayout(box)
    inside.setContentsMargins(0, 0, 0, 0)
    inside.setSpacing(4)
    toggle = QToolButton()
    toggle.setObjectName("disclosure")
    toggle.setText("▸  " + title)
    toggle.setCheckable(True)
    toggle.setChecked(False)
    toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextOnly)
    body = Details(height)
    body.hide()
    toggle.toggled.connect(
        lambda opened: (toggle.setText(("▾  " if opened else "▸  ") + title), body.setVisible(opened))
    )
    inside.addWidget(toggle)
    inside.addWidget(body)
    layout.addWidget(box)
    return body


def select_value(widget, value):
    index = widget.findData(value)
    if index >= 0:
        widget.setCurrentIndex(index)


class FileHeaders(QHeaderView):
    def paintSection(self, painter, rect, section):
        if not rect.isValid():
            return
        painter.save()
        painter.fillRect(rect, self.palette().color(QPalette.ColorRole.Base))
        painter.setPen(self.palette().color(QPalette.ColorRole.Text))
        caption = ["Tên file", "Dung lượng", "Loại file", "Ngày sửa"][section] if 0 <= section < 4 else ""
        painter.drawText(rect.adjusted(10, 0, -10, 0), Qt.AlignmentFlag.AlignVCenter, caption)
        painter.restore()


def style_file_dialog(dialog, parent, save=False):
    window = parent.window()
    dialog.setStyleSheet(stylesheet(window.colors, window.font_size))
    dialog.setPalette(QApplication.instance().palette())
    dialog.setLabelText(QFileDialog.DialogLabel.LookIn, "Thư mục:")
    dialog.setLabelText(QFileDialog.DialogLabel.FileName, "Tên file:")
    dialog.setLabelText(QFileDialog.DialogLabel.FileType, "Loại dữ liệu:")
    dialog.setLabelText(QFileDialog.DialogLabel.Accept, "Lưu file" if save else "Mở file")
    dialog.setLabelText(QFileDialog.DialogLabel.Reject, "Hủy")
    dialog.setViewMode(QFileDialog.ViewMode.Detail)
    dialog.resize(980, 650)
    dialog.setSidebarUrls([QUrl.fromLocalFile("D:/"), QUrl.fromLocalFile(str(Path.cwd() / "work"))])
    sidebar = dialog.findChild(QListView, "sidebar")
    if sidebar:
        sidebar.setMinimumWidth(150)
    splitter = dialog.findChild(QSplitter)
    if splitter:
        splitter.setSizes([165, 750])
    tree = dialog.findChild(QTreeView)
    if tree:
        header = FileHeaders(Qt.Orientation.Horizontal, tree)
        tree.setHeader(header)
        header.setSectionsClickable(True)
        tree.header().setStretchLastSection(False)
        tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for column, width in ((1, 100), (2, 130), (3, 170)):
            tree.setColumnWidth(column, width)
    for name, title, glyph in [
        ("backButton", "Thư mục trước", "back"),
        ("forwardButton", "Thư mục tiếp", "chevron"),
        ("toParentButton", "Thư mục cha", "up"),
        ("newFolderButton", "Tạo thư mục", "folder"),
        ("listModeButton", "Xem danh sách", "dashboard"),
        ("detailModeButton", "Xem chi tiết", "list"),
    ]:
        widget = dialog.findChild(QToolButton, name)
        if widget:
            widget.setToolTip(title)
            widget.setIcon(icon(glyph, window.colors["muted"]))
            widget.setIconSize(QSize(19, 19))


def choose_file(parent, title="Chọn dữ liệu phân tích", capture=False):
    dialog = QFileDialog(parent, title, str(Path.cwd() / "work"))
    dialog.setOption(QFileDialog.Option.DontUseNativeDialog, True)
    dialog.setFileMode(QFileDialog.FileMode.ExistingFile)
    dialog.setNameFilter(
        "Wi-Fi capture (*.pcap *.pcapng)" if capture else "Dữ liệu Wi-Fi (*.csv *.pcap *.pcapng)"
    )
    style_file_dialog(dialog, parent)
    return dialog.selectedFiles()[0] if dialog.exec() else None


def save_file(parent, name):
    directory = Path.cwd() / "work/exports"
    directory.mkdir(parents=True, exist_ok=True)
    dialog = QFileDialog(parent, "Lưu báo cáo", str(directory / name))
    dialog.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
    dialog.setOption(QFileDialog.Option.DontUseNativeDialog, True)
    dialog.setDefaultSuffix(Path(name).suffix.lstrip("."))
    style_file_dialog(dialog, parent, True)
    return dialog.selectedFiles()[0] if dialog.exec() else None


class Page(QScrollArea):
    def __init__(self, app, name, title, description):
        super().__init__()
        self.app = app
        self.name = name
        self.loaded = False
        self.busy = False
        self.setWidgetResizable(True)
        self.setFrameShape(QScrollArea.Shape.NoFrame)
        self.setMinimumWidth(0)
        self.content = QWidget()
        self.content.setObjectName("page")
        self.setWidget(self.content)
        self.box = QVBoxLayout(self.content)
        self.box.setContentsMargins(26, 24, 26, 24)
        self.box.setSpacing(20)
        heading = row(text(title, "title"))
        heading.addStretch()
        self.box.addLayout(heading)
        self.box.addWidget(text(description, "muted", True))
        self.loading = QProgressBar()
        self.loading.setTextVisible(False)
        self.loading.setRange(0, 0)
        policy = self.loading.sizePolicy()
        policy.setRetainSizeWhenHidden(True)
        self.loading.setSizePolicy(policy)
        self.loading.hide()
        self.box.addWidget(self.loading)
        self.pending_requests = set()
        self.loading_delay = QTimer(self)
        self.loading_delay.setSingleShot(True)
        self.loading_delay.setInterval(150)
        self.loading_delay.timeout.connect(lambda: self.loading.setVisible(self.busy))
        self.splits = []

    def request(self, key, function, callback=None):
        if key in self.pending_requests:
            return False

        def finished():
            self.pending_requests.discard(key)
            self.busy = bool(self.pending_requests)
            if not self.busy:
                self.loading_delay.stop()
                self.loading.hide()

        def done(value):
            finished()
            (callback or self.received)(value)

        def error(exc):
            finished()
            self.app.error(exc)

        accepted = self.app.work(self.name + ":" + key, function, done, error)
        if accepted:
            self.pending_requests.add(key)
            if not self.busy:
                self.busy = True
                self.loading_delay.start()
        return accepted

    def add_split(self, *widgets):
        widget = split(*widgets)
        self.splits.append(widget)
        self.box.addWidget(widget)
        return widget

    def finish(self):
        self.box.addStretch(1)

    def refresh(self):
        pass

    def received(self, value):
        pass

    def resizeEvent(self, event):
        orientation = Qt.Orientation.Horizontal if self.viewport().width() >= 920 else Qt.Orientation.Vertical
        for widget in self.splits:
            if widget.orientation() != orientation:
                widget.setOrientation(orientation)
        super().resizeEvent(event)

    def debounce(self, edit, action):
        timer = QTimer(self)
        timer.setSingleShot(True)
        timer.setInterval(400)
        timer.timeout.connect(action)
        edit.textChanged.connect(lambda: timer.start())
        return timer


class PaginatedPage(Page):
    """Fetch a snapshot of the current filters and page on the worker thread."""

    def __init__(self, app, name, title, description):
        super().__init__(app, name, title, description)
        self.offset = 0

    def page_parameters(self):
        return dict(limit=self.app.page_size, offset=self.offset)

    def refresh(self):
        params = self.page_parameters()

        def receive(value):
            if params == self.page_parameters():
                self.received(value)
            else:
                # The worker coalesces requests by key. Fetch the newest selection
                # once if the user changed filters or pages while it was busy.
                self.refresh()

        self.request("refresh", lambda: self.load_page(**params), receive)

    def page(self, step):
        self.offset = max(0, self.offset + step * self.app.page_size)
        self.refresh()

    def pager(self, layout, action):
        bar = QHBoxLayout()
        self.paging = text("Chưa có dữ liệu", "muted")
        bar.addWidget(self.paging)
        bar.addStretch()
        self.previous = button("Trước", lambda: action(-1))
        self.next = button("Sau", lambda: action(1))
        bar.addWidget(self.previous)
        bar.addWidget(self.next)
        layout.addLayout(bar)

    def page_info(self, data):
        total = data["total"]
        offset = data["offset"]
        limit = data["limit"]
        self.paging.setText(f"{offset + 1 if total else 0}–{min(offset + limit, total):,} / {total:,}")
        self.previous.setEnabled(offset > 0)
        self.next.setEnabled(offset + limit < total)


def confirm(parent, title, message, danger=False):
    dialog = QDialog(parent)
    dialog.setWindowTitle(title)
    dialog.setMinimumWidth(420)
    box = QVBoxLayout(dialog)
    box.setContentsMargins(24, 24, 24, 24)
    box.setSpacing(18)
    box.addWidget(text(title, "section"))
    box.addWidget(text(message, "muted", True))
    actions = QHBoxLayout()
    actions.addStretch()
    actions.addWidget(button("Hủy", dialog.reject))
    actions.addWidget(button("Xác nhận", dialog.accept, variant="danger" if danger else "primary"))
    box.addLayout(actions)
    return dialog.exec() == QDialog.DialogCode.Accepted
