"""Exercise the native monitoring layouts without starting a capture or API client."""
import json
import os
import unittest
from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from PySide6.QtCore import QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPlainTextEdit, QPushButton, QToolButton

from desktop.design import DARK, LIGHT, stylesheet
from desktop.wireless import Monitoring


class MonitoringLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        self.page = Monitoring(Mock())
        self.addCleanup(self.page.deleteLater)
        self.addCleanup(self.page.close)
        self.page.setStyleSheet(stylesheet(DARK, 13))
        self.page.resize(1204, 888)
        self.page.show()
        self.settle()

    def settle(self):
        # A change in the scroll range can queue another layout pass.
        for _ in range(5):
            self.qt.processEvents()

    def test_live_columns_follow_viewport_and_scrollbar(self):
        page = self.page
        table = page.frame_table.table
        header = table.horizontalHeader()
        frames = [dict(source_row=i, fields={'wlan.sa': '02:00:00:00:00:01'})
                  for i in range(1, 51)]
        for width, count in ((1204, 3), (1204, 50), (1684, 50), (900, 50), (1204, 3)):
            with self.subTest(width=width, count=count):
                page.resize(width, 888)
                page.show_frames('sample', frames[:count])
                self.settle()
                self.assertEqual(header.length(), table.viewport().width())
                self.assertEqual(table.horizontalScrollBar().maximum(), 0)
                self.assertEqual(table.verticalScrollBar().isVisible(), count > 3)
                self.assertLess(table.columnWidth(0), table.columnWidth(2))
                self.assertLessEqual(abs(table.columnWidth(2) - table.columnWidth(3)), 1)
                self.assertEqual(table.rowHeight(0), table.rowHeight(count - 1))
        self.assertTrue(header.defaultAlignment() & Qt.AlignmentFlag.AlignLeft)
        self.assertFalse(table.wordWrap())

    def test_side_panels_and_frame_popup(self):
        page = self.page
        frames = [dict(source_row=i, fields={'wlan.sa': 'mock', 'note': 'x' * 26000})
                  for i in range(1, 26)]
        grid = page.frame_table
        table = grid.table
        for colors, width, font in ((DARK, 1204, 13), (LIGHT, 764, 16)):
            page.resize(width, 850)
            page.setStyleSheet(stylesheet(colors, font))
            self.settle()
            for panel in (page.hardware, page.details):
                toggle = panel.parentWidget().findChild(QToolButton)
                self.assertTrue(panel.placeholderText())
                toggle.click()
                self.settle()
                self.assertTrue(panel.isVisible())
                self.assertGreater(panel.x(), toggle.geometry().right())
                self.assertEqual(page.horizontalScrollBar().maximum(), 0)
                toggle.click()
                self.settle()
                self.assertFalse(panel.isVisible())

            page.show_frames('sample', frames)
            table.sortByColumn(0, Qt.SortOrder.DescendingOrder)
            self.settle()
            self.assertEqual(table.viewport().height(), 20 * table.rowHeight(0))
            grid.search.setText('mock')
            for col in (0, 2):
                index = grid.proxy.index(1, col)
                expected = grid.model.rows[grid.proxy.mapToSource(index).row()]['source_row']
                QTest.mouseClick(table.viewport(), Qt.MouseButton.LeftButton,
                                 pos=table.visualRect(index).center())
                self.settle()
                dialog = self.qt.activeModalWidget()
                self.assertIsNotNone(dialog)
                content = dialog.findChild(QPlainTextEdit)
                page.show_frames('sample', frames[1:])
                data = json.loads(content.toPlainText())
                self.assertEqual(data['source_row'], expected)
                self.assertEqual(len(data['fields']['note']), 26000)
                self.assertGreater(content.verticalScrollBar().maximum(), 0)
                dialog.findChild(QPushButton).click()
                self.settle()
                self.assertIsNone(self.qt.activeModalWidget())
            grid.search.setText('absent')
            self.settle()
            self.assertTrue(grid.empty_label.isVisible())
            grid.search.clear()
            self.settle()
            self.assertEqual(table.viewport().height(), 20 * table.rowHeight(0))

    def test_manual_column_resize_survives_horizontal_scrollbar(self):
        page = self.page
        page.show_frames('sample', [dict(source_row=1, fields={})])
        self.settle()
        table = page.frame_table.table
        wider = table.columnWidth(2) + 100
        table.setColumnWidth(2, wider)
        self.settle()
        self.assertEqual(table.columnWidth(2), wider)
        self.assertGreater(table.horizontalScrollBar().maximum(), 0)
        page.resize(1600, 888)
        self.settle()
        self.assertEqual(table.horizontalHeader().length(), table.viewport().width())

    def test_replay_does_not_reserve_hidden_live_height(self):
        page = self.page
        page.hardware.parentWidget().findChild(QToolButton).click()
        self.settle()
        for width, font in ((1204, 13), (764, 16), (1684, 12)):
            with self.subTest(width=width, font=font):
                page.resize(width, 888)
                page.setStyleSheet(stylesheet(LIGHT, font))
                page.tabs.setCurrentIndex(1)
                self.settle()
                card = page.source.parentWidget()
                bottom = card.mapTo(page.content, QPoint(0, card.height())).y()
                gap = page.splits[0].y() - bottom
                self.assertGreaterEqual(gap, 0)
                self.assertLessEqual(gap, page.box.spacing() + 2)
                self.assertEqual(page.horizontalScrollBar().maximum(), 0)
                page.tabs.setCurrentIndex(0)
                self.settle()
                self.assertTrue(page.hardware.isVisible())

    def test_wrapped_session_message_grows_and_shrinks(self):
        page = self.page
        page.tabs.setCurrentIndex(1)
        page.setStyleSheet(stylesheet(LIGHT, 16))
        page.resize(1000, 800)
        page.status.setText('Không thể đọc dữ liệu từ tệp đã chọn. ' * 40)
        self.settle()
        self.assertGreaterEqual(page.status.height(), page.status.heightForWidth(page.status.width()))
        expanded = page.splits[0].height()
        page.status.setText('Chưa có phiên hoạt động')
        self.settle()
        self.assertLess(page.splits[0].height(), expanded)
