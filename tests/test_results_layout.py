"""Offscreen checks for the results grids and report downloads. No API calls are made."""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QEvent, QPoint, Qt
from PySide6.QtGui import QHelpEvent
from PySide6.QtWidgets import QApplication, QToolTip

from desktop.design import DARK, LIGHT, stylesheet
from desktop.qt_pages import Alerts, History


def records(count, offset=0, total=100):
    items = [
        dict(
            id=str(i),
            title="Sự kiện",
            filename=f"file_{i}.pcapng",
            source_row=i,
            mode="replay",
            sample_count=i,
            severity="high",
            evidence_status="valid",
            status="open",
            predicted_label="normal",
            prediction_score=0.92,
        )
        for i in range(offset, offset + count)
    ]
    return dict(items=items, offset=offset, total=total, limit=50)


class ResultsLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def settle(self):
        for _ in range(5):
            self.app.processEvents()

    def test_dialog_buttons_fit_and_keep_their_roles(self):
        from PySide6.QtWidgets import QDialog, QPushButton, QWidget
        from desktop.qt_base import confirm

        parent = QWidget()
        parent.setObjectName("tableEditor")
        for theme in (DARK, LIGHT):
            for font in range(12, 17):
                parent.setStyleSheet(stylesheet(theme, font))
                for danger, title in ((False, "Xác nhận"), (True, "Xóa")):
                    def inspect(dialog):
                        dialog.show()
                        self.settle()
                        controls = {b.text(): b for b in dialog.findChildren(QPushButton)}
                        back, submit = controls["Hủy"], controls[title]
                        self.assertTrue(back.isDefault())
                        self.assertEqual(back.height(), submit.height())
                        for button in controls.values():
                            self.assertGreaterEqual(button.width(), button.fontMetrics().horizontalAdvance(button.text()) + 28)
                            self.assertGreaterEqual(button.height(), button.fontMetrics().height() + 16)
                            self.assertTrue(dialog.rect().contains(button.mapTo(dialog, button.rect().bottomRight())))
                        def fill():
                            return submit.grab().toImage().pixelColor(8, 10).name()
                        self.assertEqual(fill(), theme["bad" if danger else "accent"])
                        submit.setEnabled(False)
                        self.assertEqual(fill(), theme["inset"])
                        submit.setEnabled(True)
                        submit.click()
                        return dialog.result()

                    with patch.object(QDialog, "exec", inspect):
                        self.assertTrue(confirm(parent, "Báo cáo", "Thao tác này không thể hoàn tác.", danger))
        parent.deleteLater()

    def make_page(self, kind):
        page = kind(Mock(page_size=50))
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.close)
        page.setStyleSheet(stylesheet(DARK, 13))
        page.resize(1204, 888)
        page.show()
        page.received(records(50))
        self.settle()
        return page

    def test_scroll_to_last_row_and_switch_pages(self):
        for kind in (Alerts, History):
            page = self.make_page(kind)
            table = page.table.table
            for width, height, font in ((1204, 888, 13), (764, 608, 16), (1684, 1008, 12)):
                with self.subTest(page=kind.__name__, width=width):
                    page.setStyleSheet(stylesheet(LIGHT, font))
                    page.resize(width, height)
                    self.settle()
                    scroll = table.verticalScrollBar()
                    scroll.setValue(scroll.maximum())
                    self.settle()
                    count, remainder = divmod(table.viewport().height(), table.rowHeight(0))
                    self.assertEqual(remainder, 0)
                    self.assertEqual(table.rowViewportPosition(50 - count), 0)
                    self.assertEqual(
                        table.rowViewportPosition(49) + table.rowHeight(49), table.viewport().height()
                    )
                    self.assertLessEqual(
                        page.next.mapTo(page.content, QPoint(0, page.next.height())).y(),
                        page.viewport().height(),
                    )
                    if width >= 1204:
                        self.assertEqual(table.horizontalHeader().length(), table.viewport().width())
                        self.assertFalse(table.horizontalScrollBar().isVisible())
            page.received(records(50, offset=50, total=102))
            self.settle()
            self.assertEqual(table.verticalScrollBar().value(), 0)
            page.received(records(2, offset=100, total=102))
            self.settle()
            self.assertEqual(table.viewport().height(), 2 * table.rowHeight(0))
            self.assertTrue(page.previous.isEnabled())
            self.assertFalse(page.next.isEnabled())
            self.assertEqual(page.previous.y() - page.table.geometry().bottom() - 1, 10)

    def test_first_columns_and_distinct_search_scopes(self):
        from PySide6.QtTest import QTest

        for kind, primary in (
            (History, {"source_row", "predicted_label", "prediction_score", "status", "mode"}),
            (Alerts, {"title", "severity", "status", "sample_count", "evidence_status"}),
        ):
            page = self.make_page(kind)
            grid = page.table
            self.assertFalse(grid.search.isVisible())
            self.assertFalse(page.review.isVisible())
            page.setStyleSheet(stylesheet(LIGHT, 16))
            page.resize(760, 628)
            page.activateWindow()
            page.query.setFocus()
            self.settle()
            for i, (key, *_) in enumerate(grid.columns):
                if key in primary:
                    self.assertLessEqual(grid.table.columnViewportPosition(i) + grid.table.columnWidth(i),
                                         grid.table.viewport().width(), key)
            QTest.keyClick(page.query, Qt.Key.Key_F, Qt.KeyboardModifier.ControlModifier)
            self.settle()
            self.assertTrue(grid.search.hasFocus())
            grid.search.setText("file_12.pcapng")
            self.assertEqual(grid.proxy.rowCount(), 1)
            self.assertIn("1 dòng", page.range_note.text())
            self.assertIn("100 kết quả", page.range_note.text())
            page.filter_toggle.click()
            # The chip now reports how many secondary filters are active instead of a generic label.
            self.assertIn("Lọc thêm (1)", page.filter_toggle.text())
            page.reset_filters()
            self.assertEqual(grid.proxy.rowCount(), 50)
            self.assertFalse(page.more_filters.isVisible())
            page.mode.setCurrentIndex(2)
            page.mode.activated.emit(2)
            self.assertEqual(page.filters["mode"], "replay")
            self.assertEqual(page.offset, 0)

    def test_explanation_and_review_follow_the_selected_sample(self):
        page = self.make_page(History)
        data = records(2, total=2)
        data["items"][0].update(status="predicted", class_id=1, predicted_label="flooding")
        page.received(data)
        self.assertFalse(page.explain_button.isEnabled())
        page.table.table.selectRow(0)
        self.assertTrue(page.explain_button.isEnabled())
        page.review_toggle.click()
        self.assertTrue(page.review_fields.isVisible())
        page.review_title.setText("Dòng thứ nhất")
        page.table.table.selectRow(1)
        self.assertTrue(page.review_fields.isHidden())
        self.assertFalse(page.review_button.isEnabled())
        self.assertFalse(page.review_title.text())
        page.table.table.clearSelection()
        self.assertTrue(page.review.isHidden())
        self.assertFalse(page.explain_button.isEnabled())

    def test_default_policy_notice_is_not_an_editable_user_note(self):
        from backend.app.services.report_summary import AUTO_NOTE

        page = self.make_page(Alerts)
        item = dict(records(1)["items"][0], origin="automatic_policy", note=AUTO_NOTE)
        page.selected(item)
        self.assertTrue(page.review.isVisible())
        self.assertEqual(page.note.text(), "")
        self.assertIn("Nhóm tự động", page.description.text())
        page.save()
        page.app.work.call_args.args[1]()
        self.assertNotIn("note", page.app.api.request.call_args.args[-1])
        page.selected(dict(item, id="another", note="Đã hỏi người trực"))
        self.assertEqual(page.note.text(), "Đã hỏi người trực")
        page.selected(dict(item, id="manual", origin="manual_review"))
        self.assertEqual(page.note.text(), AUTO_NOTE)

    def test_alignment_and_continuous_divider_under_selected_badges(self):
        for kind in (Alerts, History):
            page = self.make_page(kind)
            table = page.table.table
            table.selectRow(0)
            self.settle()
            image = table.viewport().grab().toImage()
            role = Qt.ItemDataRole.TextAlignmentRole
            for col, (key, _) in enumerate(page.table.model.columns):
                with self.subTest(page=kind.__name__, field=key):
                    index = table.model().index(0, col)
                    header = table.model().headerData(col, Qt.Orientation.Horizontal, role)
                    self.assertEqual(header, index.data(role))
                    if key in ("sample_count", "source_row", "prediction_score"):
                        self.assertEqual(header, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight)
                    elif key not in ("title", "filename"):
                        self.assertEqual(header, Qt.AlignmentFlag.AlignCenter)
                    rect = table.visualRect(index)
                    pixel = QPoint(rect.center().x(), rect.bottom())
                    self.assertEqual(image.pixelColor(pixel * image.devicePixelRatio()).name(), DARK["line"])

    def test_filter_and_long_names_preserve_full_values(self):
        for kind in (Alerts, History):
            page = self.make_page(kind)
            data = records(3, total=3)
            filename = "capture_" + "x" * 180 + "_final.pcapng"
            data["items"][0]["filename"] = filename
            page.received(data)
            if kind == Alerts:
                page.selected(dict(data["items"][0], created_at="2026-12-01"))
            page.table.search.setText("_final")
            self.settle()
            table = page.table.table
            col = next(i for i, (key, _) in enumerate(page.table.model.columns) if key == "filename")
            index = table.model().index(0, col)
            self.assertEqual(index.data(Qt.ItemDataRole.ToolTipRole), filename)
            self.assertEqual(index.data(Qt.ItemDataRole.UserRole), filename)
            viewport = table.viewport()
            point = table.visualRect(index).center()
            hover = QHelpEvent(QEvent.Type.ToolTip, point, viewport.mapToGlobal(point))
            with patch.object(QToolTip, "showText") as tooltip:
                self.app.sendEvent(viewport, hover)
                self.assertIn(filename, tooltip.call_args.args[1].replace("\u200b", ""))
            self.assertEqual(page.horizontalScrollBar().maximum(), 0)
            self.assertEqual(table.viewport().height(), table.rowHeight(0))
            self.assertFalse(page.next.isVisible())
            page.table.search.setText("no matches")
            self.settle()
            self.assertTrue(page.table.empty_label.isVisible())
            page.table.search.clear()
            self.settle()
            self.assertEqual(table.viewport().height(), 3 * table.rowHeight(0))

    def test_dashboard_recent_rows_and_donut_tooltips(self):
        from PySide6.QtCore import QPointF
        from PySide6.QtWidgets import QTabBar
        from desktop.design import PacketRateChart
        from desktop.qt_pages import Dashboard, CLASSES

        page = Dashboard(Mock())
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.close)
        page.show()
        recent = records(8)
        for item in recent["items"]:
            item.update(ssid="UTE_WIFI", detected_at="2026-12-15T14:00:00+00:00",
                        session_at="2026-12-15T14:00:00+00:00")
        counts = dict.fromkeys(CLASSES, 123456789)
        points = [dict(samples=n, timestamp=item["session_at"]) for n, item in enumerate(recent["items"], 1)]
        page.received((dict(completed_sessions=8, class_counts=counts, timeline=points), recent, recent))
        # Charts start collapsed so the counters and newest sessions fit; open them
        # here because this test measures chart geometry.
        # Chart bar and card are siblings now, so the measurement opens both.
        page.chart_bar_widget.show()
        page.charts.show()
        page.graphs.show()
        self.assertIsNone(page.graphs.findChild(QTabBar))
        self.assertIsNone(page.graphs.findChild(PacketRateChart))
        self.assertEqual(page.timeline.values, list(range(1, 9)))
        for width, colors, font in ((1204, DARK, 13), (764, LIGHT, 16), (2200, LIGHT, 13)):
            page.colors = colors
            page.setStyleSheet(stylesheet(colors, font))
            page.resize(width, 850)
            self.settle()
            self.assertEqual(page.horizontalScrollBar().maximum(), 0)
            if page.graphs.orientation() == Qt.Orientation.Horizontal:
                self.assertEqual(page.timeline.height(), page.classes.height())
            else:
                self.assertGreaterEqual(page.timeline.height(), 220)
            self.assertEqual(page.timeline.width(), page.timeline.parentWidget().box.contentsRect().width())
            self.assertEqual(page.jobs.proxy.rowCount(), 6)
            self.assertEqual(page.jobs.table.viewport().height(), page.jobs.table.rowHeight(0) * 6)
            self.assertTrue(page.jobs.search.isVisible())
            self.assertEqual(page.jobs.model.rows[0]["ssid"], "UTE_WIFI")
            # Alerts collapse to one summary strip so the session table fits without scrolling.
            self.assertTrue(page.alert_card.isVisible())
            self.assertIn("cảnh báo", page.alert_text.text())
            chart = page.classes
            chart.grab()
            self.assertEqual(len(chart.segments), 4)
            with patch.object(QToolTip, "showText") as tooltip:
                for i, path, caption in chart.segments:
                    point = path.pointAtPercent(.20)
                    for k in range(1, 100):
                        candidate = path.boundingRect().center() * (k / 100) + point * (1 - k / 100)
                        if path.contains(candidate):
                            break
                    event = Mock()
                    event.position.return_value = candidate
                    event.globalPosition.return_value = QPointF(50, 50)
                    chart.mouseMoveEvent(event)
                    self.assertEqual(chart.hovered, i)
                    self.assertEqual(tooltip.call_args.args[1], caption)
                    self.assertIn("25,0%", caption)
        chart.set([10, 0, 0, 0], list(CLASSES.values()))
        chart.grab()
        self.assertEqual(len(chart.segments), 1)
        chart.set([0] * 4, list(CLASSES.values()))
        self.assertFalse(chart.segments)

    def test_analysis_detail_rows_and_ai_filter(self):
        from desktop.design import PREDICTION_COLORS
        from desktop.inspection import Analysis

        page = Analysis(Mock(page_size=50, colors=DARK))
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.close)
        grid = page.records
        table = grid.table
        labels = ("normal", "flooding", "impersonation", "injection", None)
        rows = [dict(id=i, source_row=i + 1, class_id=i % 5 if i % 5 < 4 else None,
                     predicted_label=labels[i % 5], expected_class_id=1, mode="offline",
                     status="predicted" if i % 5 < 4 else "insufficient_data") for i in range(26)]
        page.show()
        page.tabs.show()
        for theme, colors, font in (("dark", DARK, 13), ("light", LIGHT, 16)):
            page.setStyleSheet(stylesheet(colors, font))
            page.resize(1204, 850)
            for labeled in (True, False):
                page.set_result_controls(True, labeled)
                page.tabs.setCurrentIndex(0)
                page.set_records(rows)
                self.settle()
                self.assertEqual(table.viewport().height(), table.rowHeight(0) * 20)
                self.assertEqual(table.horizontalHeader().length(), table.viewport().width())
                table.selectRow(3)
                self.settle()
                image = table.viewport().grab().toImage()
                for i, label in enumerate(labels):
                    tones = PREDICTION_COLORS[theme][label]
                    for j in range(grid.model.columnCount()):
                        if table.isColumnHidden(j):
                            continue
                        index = grid.proxy.index(i, j)
                        role = Qt.ItemDataRole.TextAlignmentRole
                        self.assertEqual(index.data(role), grid.proxy.headerData(j, Qt.Orientation.Horizontal, role))
                        rect = table.visualRect(index)
                        point = rect.topLeft() + QPoint(5, 3)
                        color = image.pixelColor(point * image.devicePixelRatio()).name()
                        self.assertIn(color, tones[2:3] if i == 3 else tones[:2])
                        for point in (QPoint(rect.right(), rect.center().y()), QPoint(rect.center().x(), rect.bottom())):
                            self.assertEqual(image.pixelColor(point * image.devicePixelRatio()).name(), colors["line"])
                page.set_records(rows[:3])
                self.settle()
                self.assertEqual(table.viewport().height(), table.rowHeight(0) * 3)

        page.offset = 50
        page.predicted.setCurrentText("Injection")
        page.predicted.activated.emit(page.predicted.currentIndex())
        self.assertEqual(page.offset, 0)
        self.assertEqual(grid.proxy.rowCount(), 0)
        self.assertEqual(page.criteria["class_id"], 3)
        self.assertIsNone(page.criteria["expected_class_id"])

    def test_session_grid_status_colors_dividers_and_whole_rows(self):
        from desktop.inspection import Analysis
        from desktop.design import SESSION_COLORS

        page = Analysis(Mock(page_size=50, colors=DARK))
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.close)
        page.show()
        statuses = ("complete", "running", "cancelled", "failed")
        rows = [dict(id=str(i), filename="UTE_WIFI_2026-12-16_00-15-30.pcap", ssid="UTE_WIFI",
                     mode="live", status=statuses[i % 4], samples=1234,
                     session_at="2026-12-16T00:15:30+07:00") for i in range(27)]
        grid = page.jobs
        table = grid.table
        for theme, colors, width, font in (("dark", DARK, 1204, 13), ("light", LIGHT, 764, 16)):
            page.resize(width, 860)
            page.setStyleSheet(stylesheet(colors, font))
            page.received((dict(items=rows, total=70), None, None))
            page.tabs.setCurrentIndex(2)
            self.settle()
            self.assertEqual(table.viewport().height(), table.rowHeight(0) * 20)
            self.assertEqual(page.horizontalScrollBar().maximum(), 0)
            self.assertLess(page.job_next.width(), 100)
            self.assertFalse(page.job_previous.isEnabled())
            self.assertTrue(page.job_next.isEnabled())
            image = table.viewport().grab().toImage()
            for i, status in enumerate(statuses):
                tones = SESSION_COLORS[theme]
                for j in range(7):
                    rect = table.visualRect(grid.proxy.index(i, j))
                    if rect.right() >= table.viewport().width():
                        continue
                    for point in (QPoint(rect.right(), rect.center().y()), QPoint(rect.center().x(), rect.bottom())):
                        self.assertEqual(image.pixelColor(point * image.devicePixelRatio()).name(), colors["line"])
                    point = rect.topLeft() + QPoint(5, 3)
                    self.assertIn(image.pixelColor(point * image.devicePixelRatio()).name(), tones.get(status, tones[None])[:2])
            page.received((dict(items=rows[:3], total=3), None, None))
            self.settle()
            self.assertEqual(table.viewport().height(), table.rowHeight(0) * 3)
            self.assertFalse(page.job_next.isEnabled())

    def test_multi_select_sessions_and_cancel_delete(self):
        from PySide6.QtTest import QTest
        from desktop.inspection import Analysis

        page = Analysis(Mock(page_size=50, colors=DARK))
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.close)
        page.resize(1200, 900)
        page.show()
        rows = [dict(id=str(i), filename=f"{i}.csv", status="complete") for i in range(5)]
        page.received((dict(items=rows, total=5), None, None))
        self.settle()
        self.assertTrue(page.job_previous.isHidden() and page.job_next.isHidden())
        editor = page.editor
        self.assertEqual(editor.edit.text(), "Sửa")
        self.assertFalse(editor.master.isVisible())
        grid = page.jobs
        grid.table.sortByColumn(0, Qt.SortOrder.DescendingOrder)

        def click(i, modifier=Qt.NoModifier):
            point = grid.table.visualRect(grid.proxy.index(i, 0)).center()
            QTest.mouseClick(grid.table.viewport(), Qt.LeftButton, modifier, point)

        click(0)
        click(2, Qt.ControlModifier)
        self.assertEqual({r["id"] for r in grid.selected_rows()}, {"4", "2"})
        click(1)
        click(3, Qt.ShiftModifier)
        page.received((dict(items=rows[::-1], total=5), None, None))
        self.assertEqual({r["id"] for r in grid.selected_rows()}, {"3", "2", "1"})
        editor.edit.click()
        self.settle()
        self.assertFalse(editor.delete_selected.isEnabled())
        self.assertTrue(editor.master.isVisible())
        self.assertFalse(grid.selected_rows())
        QTest.mouseClick(editor.boxes[1], Qt.LeftButton)
        QTest.mouseClick(editor.boxes[3], Qt.LeftButton)
        self.assertEqual(editor.checked, {"3", "1"})
        self.assertEqual(editor.master.checkState(), Qt.PartiallyChecked)
        table = grid.table
        table.sortByColumn(0, Qt.AscendingOrder)
        self.settle()
        self.assertEqual({b.record_key for b in editor.boxes if b.isChecked()}, {"3", "1"})
        with patch("desktop.qt_base.confirm", return_value=False) as confirm:
            editor.delete_selected.click()
            self.assertIn("2 phiên đã chọn", confirm.call_args.args[2])
        self.assertEqual(editor.checked, {"3", "1"})
        page.app.api.request.assert_not_called()
        editor.cancel.click()
        self.assertFalse(editor.checked)
        self.assertTrue(editor.header.isHidden())
        self.assertTrue(editor.edit.isVisible())

    def test_edit_checks_across_pages_and_scrolling(self):
        from desktop.inspection import Analysis
        from desktop.qt_pages import Reports

        for cls in (Analysis, Reports):
            page = cls(Mock(page_size=50, colors=DARK))
            self.addCleanup(page.deleteLater)
            self.addCleanup(page.close)
            page.resize(764, 850)
            page.show()
            editor = page.editor
            def load(offset):
                rows = [dict(id=str(i+offset), filename=f"{i}.csv", mode="offline", status="complete",
                             created_at="2026-12-15T12:30:10+00:00", format="csv", scope="retained_detections")
                        for i in range(50)]
                data = dict(items=rows, offset=offset, total=100, limit=50)
                page.received((data, None, None) if cls is Analysis else (data, dict(items=[]), dict(pdf=True)))
                self.settle()
            load(0)
            editor.edit.click()
            self.settle()
            editor.master.click()
            self.assertEqual(len(editor.checked), 50)
            load(50)
            self.assertEqual(editor.master.checkState(), Qt.Unchecked)
            editor.boxes[49].click()
            self.assertEqual(editor.count.text(), "Đã chọn 51")
            for colors in (DARK, LIGHT):
                page.setStyleSheet(stylesheet(colors, 16))
                self.settle()
                bar = editor.view.verticalScrollBar()
                bar.setValue(bar.maximum())
                self.settle()
                self.assertEqual(page.horizontalScrollBar().maximum(), 0)
                self.assertEqual(editor.boxes[49].y(), editor.view.rowViewportPosition(49)
                                 + (editor.view.rowHeight(49) - editor.boxes[49].height()) // 2)
            load(0)
            self.assertEqual(editor.master.checkState(), Qt.Checked)
            editor.master.click()
            self.assertEqual(editor.checked, {"99"})
            editor.cancel.click()
            self.assertFalse(editor.checked)

    def test_detection_time_range_includes_the_whole_last_second(self):
        from datetime import datetime, timezone
        from desktop.qt_pages import detection_bound

        for kind in (Alerts, History):
            page = self.make_page(kind)
            page.from_time.setText("16/12/2026 00:15:30")
            page.to_time.setText("16/12/2026 00:15:30")
            page.apply()
            start = datetime(2026, 12, 16, 0, 15, 30).astimezone(timezone.utc)
            self.assertEqual(datetime.fromisoformat(page.filters["from_time"]), start)
            self.assertEqual(datetime.fromisoformat(page.filters["to_time"]), start.replace(microsecond=999000))
            self.assertEqual(detection_bound("16/12/2026", True), detection_bound("16/12/2026 23:59", True))

    def test_history_coalesces_filters_while_a_request_is_pending(self):
        page = self.make_page(History)
        pending = []

        def enqueue(key, load, receive, error):
            pending.append((load, receive))
            return True

        page.app.work.side_effect = enqueue
        page.app.api.get.return_value = records(4)
        page.refresh()
        page.query.setText("first")
        page.apply()
        page.query.setText("last")
        page.apply()
        self.assertEqual(len(pending), 1)
        load, receive = pending.pop()
        receive(load())
        self.assertEqual(len(page.table.model.rows), 50)  # ignore outdated page
        load, receive = pending.pop()
        receive(load())
        self.assertFalse(pending)
        self.assertEqual(len(page.table.model.rows), 4)
        self.assertEqual(page.app.api.get.call_count, 2)
        self.assertEqual(page.app.api.get.call_args.kwargs["q"], "last")
        self.assertFalse(page.busy)

    def test_worker_dispatches_results_on_gui_thread_and_coalesces_keys(self):
        import threading

        from PySide6.QtCore import QEventLoop, QTimer

        from desktop.qt_app import Worker

        loop = QEventLoop()
        timer = QTimer(loop)
        timer.setSingleShot(True)
        timer.timeout.connect(loop.quit)
        worker = Worker()
        self.addCleanup(worker.close)
        results, errors = [], []

        def receive(thread_id):
            results.append((thread_id, threading.get_ident()))

        def failed(error):
            errors.append((error, threading.get_ident()))
            loop.quit()

        self.assertTrue(worker.submit("same", threading.get_ident, receive, failed))
        self.assertFalse(worker.submit("same", threading.get_ident, receive, failed))
        self.assertTrue(worker.submit("bad", lambda: int("bad"), receive, failed))
        timer.start(3000)
        loop.exec()
        self.assertEqual(len(results), 1)
        self.assertNotEqual(results[0][0], threading.get_ident())
        self.assertEqual(results[0][1], threading.get_ident())
        self.assertIsInstance(errors[0][0], ValueError)
        self.assertEqual(errors[0][1], threading.get_ident())
        self.assertFalse(worker.pending)

    def test_one_refresh_per_tick_during_event_bursts_with_idle_fallback(self):
        from functools import partial
        from threading import Event
        from types import SimpleNamespace

        from desktop.qt_app import SentinelWindow

        page = Mock()
        window = SimpleNamespace(
            closing=False,
            ready=True,
            page="history",
            pages={"history": page},
            events=SimpleNamespace(changed=Event()),
            work=Mock(),
            health_received=Mock(),
            poll_tick=0,
            refresh_at=0,
        )
        window.refresh = partial(SentinelWindow.refresh, window)
        for _ in range(12):
            for _ in range(10):
                window.events.changed.set()
            SentinelWindow.tick(window)
        self.assertEqual(page.refresh.call_count, 12)
        for _ in range(6):
            SentinelWindow.tick(window)
        self.assertEqual(page.refresh.call_count, 14)
        self.assertEqual(window.work.call_count, 4)  # health at 0, 5, 10, 15 seconds


class ReportTests(unittest.TestCase):
    def test_save_dialog_default_cancel_and_relative_name(self):
        from desktop.qt_base import save_file

        with TemporaryDirectory() as folder, patch(
            "desktop.qt_base.QStandardPaths.writableLocation", return_value=folder
        ), patch("desktop.qt_base.QFileDialog.getSaveFileName") as dialog:
            dialog.return_value = ("", "")
            self.assertIsNone(save_file(None, "report.csv"))
            self.assertEqual(Path(dialog.call_args.args[2]), Path(folder) / "report.csv")
            dialog.return_value = ("custom", "")
            self.assertEqual(Path(save_file(None, "report.pdf")), Path(folder) / "custom.pdf")
            dialog.return_value = ("wrong.csv", "")
            with self.assertRaises(ValueError):
                save_file(None, "report.pdf")

    def test_partial_download_keeps_destination(self):
        from desktop.api import ApiError, LocalClient

        with TemporaryDirectory() as folder, patch("desktop.api.http.client.HTTPConnection") as connection:
            response = connection.return_value.getresponse.return_value
            response.status = 200
            response.getheader.return_value = "10"
            response.read.side_effect = [b"partial", b""]
            target = Path(folder) / "report.csv"
            target.write_bytes(b"original")
            with self.assertRaisesRegex(ApiError, "chưa đầy đủ"):
                LocalClient(8000).download("a" * 32, target)
            self.assertEqual(target.read_bytes(), b"original")
            self.assertEqual(list(target.parent.iterdir()), [target])

    def test_report_grid(self):
        from desktop.qt_pages import Reports

        app = QApplication.instance() or QApplication([])
        page = Reports(Mock(page_size=50))
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.close)
        page.show()
        record = dict(created_at="2026-12-16T00:15:30+00:00", format="csv", scope="retained_detections",
                      metadata={"layout": "summary"}, ssid="Nhà/A")
        for theme, width in ((LIGHT, 1360), (DARK, 780)):
            page.setStyleSheet(stylesheet(theme, 13))
            page.resize(width, 800)
            page.report_rows = []
            heights = []
            for i, (status, label) in enumerate((("ready", "Sẵn sàng"), ("building", "Đang tạo"),
                                                   ("failed", "Thất bại"))):
                page.report_rows.append(dict(record, id=str(i), status=status))
                page.show_reports()
                for _ in range(5):
                    app.processEvents()
                heights.append(page.table.height())
                model = page.table.model
                self.assertEqual(model.index(i, 4).data(), label)
                self.assertTrue(model.index(i, 0).data().startswith("Nhà_A_TomTatKetQua_"))
                self.assertEqual(model.index(i, 1).data(), "Nhà/A")
                page.table.table.selectRow(i)
                self.assertEqual(page.download_button.isEnabled(), status == "ready")
            self.assertEqual(heights[2] - heights[0], 2 * page.table.table.rowHeight(0))

    def test_summary_denominators_and_missing_evidence(self):
        from backend.app.services.report_summary import analyze, summary_rows

        summary = dict(samples=10, predicted_samples=8, insufficient_samples=2,
                       class_counts=dict(normal=6, flooding=2, impersonation=0, injection=0))
        job = dict(summary=summary, filename="file.csv", mode="offline", kind="csv",
                   retained_rows=0, created_at="2026-12-15T12:00:00+00:00")
        stats = dict(scores={}, addresses=[], priorities=[])
        report = analyze(job, dict(total_alerts=0), stats)
        self.assertEqual(report["distribution"][1], ("flooding", 2, .25, None, 0))
        self.assertIn("Không còn điểm", str(list(summary_rows(report))))
        self.assertIsNone(report["timeline"])
        summary.update(predicted_samples=0, insufficient_samples=10, class_counts=dict.fromkeys(summary["class_counts"], 0))
        report = analyze(job, dict(total_alerts=0), stats)
        self.assertIsNone(report["distribution"][0][2])
        self.assertIn("Chưa thể đánh giá", str(report["sections"]))

    def test_report_migration_preserves_existing_formats(self):
        import sqlite3
        from backend.app.database.threats import migrate_schema

        schema = (Path(__file__).resolve().parents[1] / "backend/app/database/schema.sql").read_text()
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.executescript(schema.replace(",'xlsx'", "") + "\nPRAGMA user_version=3;")
        for fmt in ("pdf", "csv"):
            conn.execute("INSERT INTO reports VALUES (?, 'j', ?, 120, '2026-12-15', 'ready', 'threat_events', '{}', ?)",
                         (fmt, "report." + fmt, fmt))
        conn.commit()
        before = conn.execute("SELECT * FROM reports ORDER BY id").fetchall()
        migrate_schema(conn, schema)
        migrate_schema(conn, schema)
        self.assertEqual(conn.execute("SELECT * FROM reports ORDER BY id").fetchall(), before)
        self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 5)
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"awid_vectors", "network_records", "network_config"} <= tables)

    def test_spreadsheet_export_encoding_and_styles(self):
        import csv
        import io
        import zipfile
        from backend.app.services.reports import Reports, SUMMARY, LimitedOutput

        rows = [(("Phân bố AI", "=Test", 2, .25, .85, 2), "flooding")]
        output = io.BytesIO()
        Reports._csv(LimitedOutput(output, 100000), SUMMARY, rows)
        self.assertTrue(output.getvalue().startswith(b"\xef\xbb\xbf"))
        content = list(csv.reader(io.StringIO(output.getvalue().decode("utf-8-sig"))))
        self.assertEqual(content[1][1:4], ["'=Test", "2", "25,00%"])
        with TemporaryDirectory() as folder:
            output = io.BytesIO()
            service = Reports(None, None, Mock(reports=Path(folder)), None)
            service._excel(LimitedOutput(output, 100000), SUMMARY, rows)
            with zipfile.ZipFile(output) as book:
                xml = book.read("xl/worksheets/sheet1.xml")
                self.assertIn(b'state="frozen"', xml)
                self.assertIn(b'autoFilter ref="A1:F2"', xml)
                self.assertNotIn(b"<f>", xml)
                self.assertIn(b"FBF6DC", book.read("xl/styles.xml"))
            self.assertEqual(list(Path(folder).iterdir()), [])
