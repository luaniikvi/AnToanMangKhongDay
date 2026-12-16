"""Shared page layout, pagination and local dialogs for the Qt desktop."""

import os
from http.client import HTTPException
from pathlib import Path

from PySide6.QtCore import QEvent, QObject, QSize, QStandardPaths, Qt, QTimer, QUrl
from PySide6.QtGui import QPalette
from PySide6.QtWidgets import (
    QApplication,
    QAbstractItemView,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QListView,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QScrollArea,
    QSplitter,
    QTextEdit,
    QToolButton,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from .api import ApiError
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


def disclosure(title, body):
    toggle = QToolButton()
    toggle.setObjectName("disclosure")
    toggle.setText("▸  " + title)
    toggle.setCheckable(True)
    toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextOnly)
    body.hide()
    toggle.toggled.connect(
        lambda opened: (toggle.setText(("▾  " if opened else "▸  ") + title), body.setVisible(opened))
    )
    return toggle


def technical(layout, title="Chi tiết kỹ thuật", height=150):
    box = QWidget()
    inside = QVBoxLayout(box)
    inside.setContentsMargins(0, 0, 0, 0)
    inside.setSpacing(4)
    body = Details(height)
    inside.addWidget(disclosure(title, body))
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


def size_dialog(dialog, width, height):
    available = dialog.screen().availableGeometry()
    dialog.resize(min(width, available.width() - 40), min(height, available.height() - 72))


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
    size_dialog(dialog, 900, 580)
    places = [Path.cwd() / "work", Path.cwd()]
    if os.name == "nt" and Path("D:/").is_dir():
        places.insert(0, Path("D:/"))
    dialog.setSidebarUrls([QUrl.fromLocalFile(str(path)) for path in places if path.is_dir()])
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


def choose_file(parent, title="Chọn dữ liệu phân tích", capture=False, multiple=False):
    dialog = QFileDialog(parent, title, str(Path.cwd() / "work"))
    dialog.setOption(QFileDialog.Option.DontUseNativeDialog, True)
    dialog.setFileMode(QFileDialog.FileMode.ExistingFiles if multiple else QFileDialog.FileMode.ExistingFile)
    dialog.setNameFilter(
        "Capture (*.pcap *.pcapng)" if capture else "Dữ liệu mạng (*.csv *.pcap *.pcapng)"
    )
    style_file_dialog(dialog, parent)
    if not dialog.exec():
        return None
    return dialog.selectedFiles() if multiple else dialog.selectedFiles()[0]


def save_file(parent, name):
    folder = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)
    directory = Path(folder).expanduser() if folder else Path.home() / "Downloads"
    if not directory.is_absolute() or directory == directory.parent:
        directory = Path.home() / "Downloads"
    try:
        directory.mkdir(parents=True, exist_ok=True)
        if not os.access(directory, os.W_OK | os.X_OK):
            directory = Path.home()
    except OSError:
        directory = Path.home()
    suffix = Path(name).suffix.lower()
    filename, _ = QFileDialog.getSaveFileName(
        parent, "Lưu báo cáo", str(directory / Path(name).name), f"{suffix[1:].upper()} (*{suffix})",
        options=QFileDialog.Option.DontUseNativeDialog | QFileDialog.Option.DontConfirmOverwrite
    )
    if not filename:
        return None
    target = Path(filename).expanduser()
    if not target.is_absolute():
        target = directory / target
    if not target.suffix:
        target = target.with_suffix(suffix)
    if target.exists() or target.is_symlink():
        raise ValueError("Tên tệp đã tồn tại. Hãy chọn tên khác để giữ nguyên bản cũ.")
    if target.suffix.lower() != suffix:
        raise ValueError(f"Chọn tên file có đuôi {suffix} cho báo cáo này.")
    return str(target)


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
        self.box.setContentsMargins(20, 16, 20, 20)
        self.box.setSpacing(16)
        heading = text(title, "title")
        heading.setToolTip(description)
        self.page_heading = heading
        self.setAccessibleName(title)
        self.setAccessibleDescription(description)
        header = row(heading)
        header.addStretch()
        self.box.addLayout(header)
        self.loading = QProgressBar()
        self.loading.setFixedWidth(96)
        self.loading.setTextVisible(False)
        self.loading.setRange(0, 0)
        self.loading.hide()
        header.addWidget(self.loading)
        self.pending_requests = set()
        self.loading_delay = QTimer(self)
        self.loading_delay.setSingleShot(True)
        self.loading_delay.setInterval(150)
        self.loading_delay.timeout.connect(lambda: self.loading.setVisible(self.busy))
        self.splits = []

    def request(self, key, function, callback=None, on_error=None):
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
            (on_error or self.app.error)(exc)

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


class TableEditor(QWidget):
    """Keep checks by record identity. The fixed row header follows the proxy view."""

    def __init__(self, grid, remove, *, key=lambda item: item["id"], normal_controls=()):
        super().__init__()
        self.setObjectName("tableEditor")
        self.grid, self.key = grid, key
        self.normal_controls = normal_controls
        self.checked = set()
        self.editing = False
        self.page_keys = set()
        self.view = grid.table
        self.normal_mode = self.view.selectionMode()
        self.header = self.view.verticalHeader()
        self.header.setFixedWidth(40)
        self.header.setSectionsClickable(False)
        self.view.setCornerButtonEnabled(False)
        self.master = QCheckBox(self.view)
        self.master.setObjectName("rowCheck")
        self.master.setAccessibleName("Chọn tất cả trên trang")
        self.master.setToolTip("Chọn hoặc bỏ chọn các hàng đang hiển thị trên trang này")
        self.master.clicked.connect(self.toggle_page)
        self.master.hide()
        self.boxes = []
        self.edit = button("Sửa", lambda: self.set_editing(True), "edit")
        self.delete_selected = button("Xóa các mục đã chọn", lambda: remove(set(self.checked)), "trash", "danger")
        self.delete_all = button("Xóa tất cả", lambda: remove(None), variant="danger")
        self.cancel = button("Hủy", lambda: self.set_editing(False))
        self.count = text("", "muted")
        self.controls = (self.delete_selected, self.delete_all, self.cancel, self.count)
        bar = row(self.edit, *self.controls)
        bar.setContentsMargins(0, 0, 0, 0)
        bar.setSpacing(8)
        self.setLayout(bar)
        for widget in self.controls:
            widget.hide()
        self.edit.setEnabled(False)
        self.delete_selected.setEnabled(False)
        self.header.viewport().installEventFilter(self)
        self.view.horizontalHeader().installEventFilter(self)
        self.view.verticalScrollBar().valueChanged.connect(self.position_checks)
        self.header.sectionResized.connect(self.position_checks)
        for signal in (grid.proxy.modelReset, grid.proxy.rowsInserted, grid.proxy.rowsRemoved,
                       grid.proxy.layoutChanged, grid.proxy.dataChanged):
            signal.connect(self.sync)

    def set_editing(self, editing):
        self.editing = editing
        self.checked.clear()
        self.view.clearSelection()
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection if editing else self.normal_mode)
        self.header.setVisible(editing)
        self.master.setVisible(editing)
        if not editing:
            for box in self.boxes:
                box.setChecked(False)
            self.master.setCheckState(Qt.CheckState.Unchecked)
        for widget in (self.edit, *self.normal_controls):
            widget.setVisible(not editing)
        for widget in self.controls:
            widget.setVisible(editing)
        self.sync()

    def eventFilter(self, watched, event):
        if self.editing and event.type() in (QEvent.Type.Resize, QEvent.Type.Move, QEvent.Type.Show):
            self.position_checks()
        return False

    def position_checks(self, *_):
        if not self.editing:
            return
        header = self.view.horizontalHeader()
        self.master.move(self.header.x() + (self.header.width()-self.master.width())//2,
                         header.y() + (header.height()-self.master.height())//2)
        self.master.raise_()
        for i, box in enumerate(self.boxes):
            if i >= self.grid.proxy.rowCount():
                break
            box.move((self.header.width()-box.width())//2,
                     self.header.sectionViewportPosition(i) + (self.header.sectionSize(i)-box.height())//2)

    def sync(self, *_):
        if not self.editing:
            return
        proxy = self.grid.proxy
        keys = [self.key(self.grid.model.rows[proxy.mapToSource(proxy.index(i, 0)).row()])
                for i in range(proxy.rowCount())]
        while len(self.boxes) < len(keys):
            box = QCheckBox(self.header.viewport())
            box.setObjectName("rowCheck")
            box.clicked.connect(lambda checked, widget=box: self.toggle(widget.record_key, checked))
            self.boxes.append(box)
        for i, box in enumerate(self.boxes):
            box.setVisible(i < len(keys))
            if i < len(keys):
                box.record_key = keys[i]
                box.setAccessibleName(f"Chọn hàng {i+1}")
                box.setChecked(keys[i] in self.checked)
                box.adjustSize()
        self.page_keys = set(keys)
        selected = self.checked & self.page_keys
        state = Qt.CheckState
        self.master.setCheckState(state.Unchecked if not selected else
                                  state.Checked if selected == self.page_keys else state.PartiallyChecked)
        self.master.setEnabled(bool(keys) and self.isEnabled())
        self.master.adjustSize()
        self.count.setText(f"Đã chọn {len(self.checked)}")
        self.delete_selected.setEnabled(bool(self.checked))
        self.position_checks()

    def set_busy(self, busy):
        self.setEnabled(not busy)
        self.grid.setEnabled(not busy)
        if not busy:
            self.sync()

    def toggle(self, key, checked):
        (self.checked.add if checked else self.checked.discard)(key)
        self.sync()

    def toggle_page(self):
        if self.page_keys <= self.checked:
            self.checked.difference_update(self.page_keys)
        else:
            self.checked.update(self.page_keys)
        self.sync()


class PaginatedPage(Page):
    """Fetch a snapshot of the current filters and page on the worker thread."""

    def __init__(self, app, name, title, description):
        super().__init__(app, name, title, description)
        self.offset = 0

    def delete_items(self, keys, *, endpoint, noun, finished, extra=()):
        editor = self.editor
        if not editor.editing or not editor.isEnabled():
            return
        all_items = keys is None
        editor.set_busy(True)

        def failed(exc):
            editor.set_busy(False)
            self.app.error(exc)

        def collect():
            ids = set(extra)
            offset = 0
            params = {"session_list": "true"} if self.name == "analysis" else {}
            while True:
                data = self.app.api.get(endpoint, limit=200, offset=offset, **params)
                ids.update(item["id"] for item in data["items"])
                offset += len(data["items"])
                if not data["items"] or offset >= data["total"]:
                    return ids

        def done(result):
            deleted, missing, error = result
            editor.set_busy(False)
            editor.set_editing(False)
            finished(deleted | missing)
            message = f"Đã xóa {len(deleted)} {noun}."
            if error:
                self.app.error(RuntimeError(f"{message} {error}"))
                return
            protected = len(targets) - len(deleted) - len(missing)
            if protected:
                message += f" Giữ lại {protected} {noun} đang được sử dụng hoặc được bảo vệ."
            if missing:
                message += f" {len(missing)} {noun} không còn tồn tại."
            self.app.notify(message)

        def remove():
            if self.name == "analysis":
                result = self.app.api.request("POST", endpoint + "/delete", {"ids": sorted(targets)})
                warning = ("Một số file đang chờ dọn dẹp. Ứng dụng sẽ tự thử lại."
                           if result.get("cleanup_pending") else None)
                return set(result["deleted"]), set(result["missing"]), warning
            deleted, missing = set(), set()
            for key in targets:
                try:
                    if key not in extra:
                        self.app.api.request("DELETE", endpoint + "/" + key)
                    deleted.add(key)
                except ApiError as exc:
                    if exc.status == 404:
                        missing.add(key)
                    elif exc.code not in ("report_in_use", "report_busy"):
                        return deleted, missing, str(exc)
                except (OSError, HTTPException) as exc:
                    return deleted, missing, str(exc)
            return deleted, missing, None

        targets = set()

        def ask(ids):
            targets.update(ids)
            scope = f"{len(ids)} {noun} đã chọn"
            if all_items:
                scope = f"tất cả {len(ids)} {noun} trên mọi trang, kể cả ngoài bộ lọc"
            title = "Xóa tất cả" if all_items else "Xóa các mục đã chọn"
            note = ("Kết quả AI, lịch sử, cảnh báo, bằng chứng, báo cáo PDF/CSV/XLSX và bản capture "
                    "LIVE/REPLAY nội bộ không còn được phiên khác sử dụng sẽ bị xóa vĩnh viễn. "
                    "Giữ lại file gốc bên ngoài và phiên đang chạy." if self.name == "analysis"
                    else "Các file đã lưu về máy sẽ được giữ nguyên.")
            if not ids or not self.isVisible() or not confirm(self, title, f"Xóa {scope}? {note} Thao tác này không thể hoàn tác.", True):
                editor.set_busy(False)
                return
            if not self.app.work(self.name + ":delete", remove, done, failed):
                failed(RuntimeError("Chưa thể xóa. Vui lòng thử lại."))

        if all_items:
            if not self.app.work(self.name + ":delete-list", collect, ask, failed):
                failed(RuntimeError("Không thể tải danh sách để xóa."))
        else:
            ask(keys)

    def page_parameters(self):
        return dict(limit=self.app.page_size, offset=self.offset)

    def refresh(self):
        if hasattr(self, "editor") and not self.editor.isEnabled():
            return
        params = self.page_parameters()

        def receive(value):
            if params == self.page_parameters():
                self.received(value)
            else:
                # The worker coalesces requests by key. Fetch the newest selection
                # once if the user changed filters or pages while it was busy.
                self.refresh()

        def failed(exc):
            if params != self.page_parameters():
                self.refresh()
            else:
                self.refresh_failed(exc)

        self.request("refresh", lambda: self.load_page(**params), receive, failed)

    def refresh_failed(self, exc):
        self.app.error(exc)

    def page(self, step):
        self.offset = max(0, self.offset + step * self.app.page_size)
        self.refresh()

    def pager(self, layout, action):
        bar = QHBoxLayout()
        bar.addStretch()
        self.previous, self.next = page_buttons(bar, action)
        layout.addLayout(bar)

    def page_info(self, data):
        update_pager(self.previous, self.next, data["offset"], data["limit"], data["total"])


def page_buttons(layout, action):
    previous = button("Trước", lambda: action(-1))
    following = button("Sau", lambda: action(1))
    for control in (previous, following):
        control.setObjectName("pageButton")
        control.hide()
        layout.addWidget(control)
    return previous, following


def update_pager(previous, following, offset, limit, total):
    for control in (previous, following):
        control.setVisible(total > limit)
    previous.setEnabled(offset > 0)
    following.setEnabled(offset + limit < total)


def style_dialog_buttons(box):
    role = QDialogButtonBox.ButtonRole
    box.layout().setSpacing(10)
    for control in box.buttons():
        if not isinstance(control, QPushButton):
            continue
        kind = box.buttonRole(control)
        if not control.property("variant"):
            if kind in (role.AcceptRole, role.YesRole, role.ApplyRole):
                control.setProperty("variant", "primary")
            elif kind == role.DestructiveRole:
                control.setProperty("variant", "danger")
        control.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Fixed)
        control.setCursor(Qt.CursorShape.PointingHandCursor)
        control.style().unpolish(control)
        control.style().polish(control)
        control.setMinimumWidth(max(control.minimumWidth(), control.sizeHint().width()))
        control.updateGeometry()


class StandardDialogStyle(QObject):
    """Qt creates the buttons for static file pickers and message boxes internally."""

    def eventFilter(self, widget, event):
        if isinstance(widget, (QFileDialog, QMessageBox)) and event.type() == QEvent.Type.Show:
            if isinstance(widget, QFileDialog):
                saving = widget.acceptMode() == QFileDialog.AcceptMode.AcceptSave
                widget.setLabelText(QFileDialog.DialogLabel.Accept, "Lưu file" if saving else "Mở file")
                widget.setLabelText(QFileDialog.DialogLabel.Reject, "Hủy")
            else:
                standard = QMessageBox.StandardButton
                for key, title in ((standard.Ok, "Xác nhận"), (standard.Cancel, "Hủy"),
                                   (standard.Close, "Đóng"), (standard.Yes, "Có"), (standard.No, "Không")):
                    control = widget.button(key)
                    if control:
                        control.setText(title)
            for box in widget.findChildren(QDialogButtonBox):
                style_dialog_buttons(box)
        return False


def dialog_footer(dialog, action="Đóng", *, cancel=False, danger=False):
    box = QDialogButtonBox(dialog)
    role = QDialogButtonBox.ButtonRole
    submit = box.addButton(action, role.AcceptRole)
    if danger:
        submit.setProperty("variant", "danger")
    submit.setAutoDefault(False)
    if cancel:
        back = box.addButton("Hủy", role.RejectRole)
        back.setDefault(True)
        back.setFocus()
    box.accepted.connect(dialog.accept)
    box.rejected.connect(dialog.reject)
    style_dialog_buttons(box)
    return box


def confirm(parent, title, message, danger=False, action=None):
    dialog = QDialog(parent)
    dialog.setWindowTitle(title)
    box = QVBoxLayout(dialog)
    box.setContentsMargins(22, 20, 22, 20)
    box.setSpacing(14)
    box.addWidget(text(title, "section", True))
    body = text(message, "muted", True)
    body.setTextFormat(Qt.TextFormat.PlainText)
    box.addWidget(body)
    box.addWidget(dialog_footer(dialog, action or ("Xóa" if danger else "Xác nhận"), cancel=True, danger=danger))
    dialog.ensurePolished()
    metrics = body.fontMetrics()
    width = min(max(390, metrics.horizontalAdvance(message) + 46), 36 * metrics.height(),
                dialog.screen().availableGeometry().width() - 48)
    # A single unbroken filename can force QLabel wider than the screen.
    if body.minimumSizeHint().width() > width - 44:
        details = QTextEdit(dialog)
        details.setReadOnly(True)
        details.ensurePolished()
        details.resize(width - 44, 120)
        details.setPlainText(message)
        details.document().setTextWidth(width - 76)
        details.setFixedHeight(min(int(details.document().size().height()) + 26,
                                     dialog.screen().availableGeometry().height() // 3))
        box.replaceWidget(body, details)
        body.hide()
    width = max(width, box.minimumSize().width())
    dialog.resize(width, box.totalHeightForWidth(width))
    try:
        return dialog.exec() == QDialog.DialogCode.Accepted
    finally:
        dialog.deleteLater()
