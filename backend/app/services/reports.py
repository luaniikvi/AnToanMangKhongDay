"""Bounded local CSV, XLSX and PDF reports of completed sessions."""

import csv
import json
import math
import struct
import os
from pathlib import Path
import threading
from collections import Counter, defaultdict
from tempfile import TemporaryDirectory
import uuid

from ..core.analysis_export import BoundedOutput
from ..core.wireless import number, timestamp
from ..core.frame_view import saved_frame
from ..database.store import now
from .errors import ServiceError
from .storage import file_bytes
from . import ai_summary, network_report, pdf_report
from .report_summary import (AUTO_NOTE, LABELS, MODES, PRIORITY, STATES, UNKNOWN, analyze, date_text,
                             percent, summary_rows)

SUMMARY = ("Nhóm", "Chỉ tiêu", "Giá trị", "Tỷ lệ theo lớp", "Điểm AI trung bình", "Mẫu có điểm")
DETAIL = ("Thời gian phát hiện", "Thời gian nguồn", "Mốc thời gian nguồn (gốc)", "Tên Wi-Fi", "BSSID", "Kênh",
          "Tín hiệu (dBm)", "Nguồn", "Dòng / khung", "Loại khung", "Địa chỉ nguồn", "Địa chỉ đích",
          "Dự đoán AI", "Điểm AI", "Trạng thái", "Số đặc trưng", "Độ phủ đặc trưng", "Mã lớp gốc",
          "Mã lớp AI", "Điểm từng lớp (JSON)", "SHA-256 mô hình", "SHA-256 cấu trúc đặc trưng")
EVENTS = ("Phát hiện", "Quan sát cuối", "Tạo cảnh báo", "Tên Wi-Fi", "BSSID", "Nguồn", "Từ dòng / khung",
          "Đến dòng / khung", "Số mẫu", "Dự đoán AI", "Điểm AI trung bình", "Ưu tiên", "Trạng thái",
          "Xác minh", "Tiêu đề", "Ghi chú", "Nguồn cảnh báo", "Trạng thái bằng chứng", "Ưu tiên chính sách",
          "Hoạt động mới sau rà soát", "Cơ sở đánh giá", "Phiên bản chính sách", "Mã lớp AI",
          "Bằng chứng (JSON)", "Khuyến nghị (JSON)", "Mã cảnh báo", "Mã phiên")
PERCENT = {"Tỷ lệ theo lớp", "Điểm AI trung bình", "Điểm AI", "Độ phủ đặc trưng"}


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False) if value is not None else None


def spreadsheet_text(value):
    # CSV quoting alone does not prevent spreadsheet formula evaluation.
    if isinstance(value, str) and (
        value.startswith(("\t", "\r", "\n")) or value.lstrip().lstrip("\ufeff").lstrip().startswith(
            ("=", "+", "-", "@", "＝", "＋", "－", "＠")
        )
    ):
        return "'"+value
    return value


class LimitedOutput(BoundedOutput):
    cancelled = None

    def write(self, block):
        check_export(self.cancelled)
        return super().write(block)

    def flush(self):
        self.output.flush()

    def __init__(self, output, budget):
        super().__init__(output, budget, ServiceError(
            'report_quota', 'Report byte quota reached; partial export discarded', 507))


def check_export(cancelled):
    if cancelled is not None and cancelled.is_set():
        raise ServiceError("report_cancelled", "Đã hủy xuất báo cáo.", 409)


class Reports:
    def __init__(self, config, db, storage, events, evidence=None):
        self.evidence = evidence
        self.config, self.db, self.storage, self.events = config, db, storage, events
        self._lock = threading.Lock()

    def recover(self, unfinished):
        for path in unfinished:
            final = Path(path)
            self.storage.remove_report(final)
            final.with_suffix('.part').unlink(missing_ok=True)
        if self.storage._previous_managed:
            for part in self.storage.reports.glob('.sentinel-report-*.part'):
                self.storage.remove_report(part.with_suffix('.csv'))
                part.unlink(missing_ok=True)

    def create(self, job_id, scope='retained_detections', format='csv', layout='technical',
               *, redact_network=False, example=None, model=None, cancelled=None):
        if not self._lock.acquire(blocking=False):
            raise ServiceError('report_busy', 'One report export is already active', 429)
        report_id = uuid.uuid4().hex
        target = self.storage.reports / f'.sentinel-report-{report_id}.{format}'
        part = target.with_suffix('.part')
        registered = part_created = published = False
        try:
            check_export(cancelled)
            presentation = layout == "ai_summary"
            if ((presentation and scope != "retained_detections") or
                    (not presentation and (redact_network or example is not None))):
                raise ServiceError("report_layout", "Nội dung không phù hợp với định dạng báo cáo.", 422)
            if scope not in ('retained_detections','threat_events') or format not in ('csv','pdf','xlsx'):
                raise ServiceError('report_format', 'Unsupported report scope or format', 422)
            if layout == "analysis" and (format != "csv" or scope != "retained_detections"):
                raise ServiceError("report_layout", "Dữ liệu phân tích lại chỉ hỗ trợ CSV đặc trưng AWID 2.", 422)
            if layout not in ('technical','summary','analysis','ai_summary') or (layout=='summary' and (format=='pdf' or scope!='retained_detections')):
                raise ServiceError('report_layout', 'Readable summary requires a CSV or XLSX detection report', 422)
            if format == 'pdf' and scope != 'threat_events' and not presentation:
                raise ServiceError('report_scope', 'PDF is an event summary; use CSV for retained detection details', 422)
            if format == 'pdf' and not pdf_report.capabilities()['pdf']:
                raise ServiceError('pdf_unavailable', 'PDF requires ReportLab and local Unicode fonts; CSV is available', 503)
            if format == "xlsx" and not pdf_report.capabilities()["xlsx"]:
                raise ServiceError("xlsx_unavailable", "Thiếu XlsxWriter để tạo bảng Excel.", 503)
            job = self.db.read('job', {'id':job_id})
            if job['status'] != 'complete':
                raise ServiceError('job_state', 'Reports require a successfully completed analysis', 409)
            budget = self.config.report_storage_bytes - file_bytes(self.storage.reports)
            if budget <= 0:
                raise ServiceError('report_quota', 'Report storage is full; existing files are not silently deleted', 507)
            boundary = self.db.read('alert_boundary', {'job_id':job_id})
            total_alerts = boundary['total']
            included_alerts = min(total_alerts, pdf_report.PDF_EVENT_LIMIT) if format == 'pdf' else total_alerts
            stats = self.db.read("report_stats", {"job_id": job_id, "max_rowid": boundary["max_rowid"]})
            metadata = {
                "analysis_version": 2,
                "ssid": stats["ssid"] or (job["summary"].get("network_observation") or {}).get("ssid"),
                'layout':layout,
                'mode':job['mode'], 'scope':scope, 'format':format, 'retained_rows':job['retained_rows'],
                'input_provenance':job['summary'].get('provenance','offline_user_file'),
                'source_id':job['summary'].get('source_id'), 'source_sha256':job['source_sha256'],
                'recording_id':job['summary'].get('recording_id'), 'recording_sha256':job['summary'].get('recording_sha256'),
                'input_samples':job['summary'].get('samples',0),
                'all_input_results_included':scope=='retained_detections' and job['retained_rows']==job['summary'].get('samples',0),
                'scope_items_total':job['retained_rows'] if scope=='retained_detections' else total_alerts,
                'scope_items_included':job['retained_rows'] if scope=='retained_detections' else included_alerts,
                'all_scope_items_included':scope=='retained_detections' or included_alerts==total_alerts,
                'total_alerts':total_alerts, 'included_alerts':included_alerts,
                'alert_rowid_boundary':boundary['max_rowid'], 'export_started_at':now(),
                'review_state_scope':'Latest observed per page during export, not a transactional review-state snapshot',
                'model_checksum':job['summary'].get('model_checksum'),
                'feature_schema_checksum':job['summary'].get('feature_schema_checksum'),
                'score_semantics':'Uncalibrated classifier score, not probability of compromise',
            }
            net = job["summary"].get("network")
            if net:
                metadata.update(analysis_version=3, analysis_mode=job["summary"].get("analysis_mode"),
                                network_retained=net.get("retained", {}))
                retained = metadata["network_retained"]
                # Automatic Wi-Fi alerts also appear in the correlation stream.
                # Export the canonical, reviewable alert once, with its current status.
                counts = net.get("alerts", {})
                mirrors = counts.get("Wi-Fi", 0)
                network_total = sum(counts.values()) - mirrors
                network_rows = max(0, retained.get("events", 0) - mirrors)
                network_included = min(10, network_rows) if format == "pdf" else network_rows
                if format == "pdf":
                    included_alerts = min(total_alerts, pdf_report.PDF_EVENT_LIMIT - network_included)
                metadata.update(network_events_total=network_total, network_events_included=network_included,
                                included_alerts=included_alerts, unique_alerts=total_alerts + network_total)
                if scope == "retained_detections":
                    count = retained.get("packets", 0)
                    metadata.update(scope_items_total=net["packets"], scope_items_included=count,
                                    all_input_results_included=count == net["packets"],
                                    all_scope_items_included=count == net["packets"])
                else:
                    metadata.update(
                        scope_items_total=network_total + total_alerts,
                        scope_items_included=network_included + included_alerts,
                        all_scope_items_included=(
                            included_alerts == total_alerts and network_total == network_included
                        ),
                    )
            if layout == "analysis":
                count = job["summary"].get("samples" if job["kind"] == "csv" else "wireless_samples", 0)
                if not count:
                    raise ServiceError("analysis_unavailable", "Phiên không có mẫu Wi-Fi AWID 2 để phân tích lại.", 409)
                included = job["summary"].get("retained_vectors", count)
                metadata.update(scope_items_total=count, scope_items_included=included,
                                all_scope_items_included=included == count,
                                all_input_results_included=included == metadata["input_samples"])
            if presentation:
                metadata.update(redact_network=redact_network,
                                network_only=job["summary"].get("analysis_mode") in ("network", "insufficient")
                                or bool(net and job["summary"].get("wireless_samples") == 0),
                                included_alerts=0, network_events_included=0)
                if redact_network:
                    metadata["ssid"] = None
                if example:
                    metadata["detection_id"] = example["detection"]["id"]
            if layout=='summary' or presentation:
                metadata.update(all_input_results_included=False,scope_items_included=0,all_scope_items_included=False,
                                summary_covers_all_input=True,technical_rows_included=0)
            self.db.write('report', {'id':report_id, 'job_id':job_id, 'path':str(target),
                                    'metadata':metadata, 'scope':scope, 'format':format})
            registered = True  # Protects the source job from retention/deletion.
            with part.open('xb') as output:
                part_created = True
                bounded = LimitedOutput(output, budget)
                bounded.cancelled = cancelled
                if presentation:
                    analysis = ai_summary.build(job, metadata, stats, model, example)
                elif layout != "analysis" and (layout == "summary" or format == "pdf" or net):
                    self._observations(job, stats)
                    if net:
                        analysis = network_report.analyze_network(
                            job, metadata, stats, list(self._network(job_id, "events", 10)),
                            list(self._network(job_id, "incidents", 5)), list(self._network(job_id, "flows", 3)),
                        )
                    else:
                        analysis = analyze(job, metadata, stats)
                if layout == "analysis":
                    if self.config.csv_upload_bytes < budget:
                        bounded.budget = self.config.csv_upload_bytes
                        bounded.quota_error = ServiceError(
                            "analysis_size", "CSV vượt giới hạn nhập lại của dịch vụ. Hãy chọn phiên ngắn hơn.", 413)
                    self._analysis_csv(bounded, job, metadata["scope_items_included"])
                elif format == "pdf":
                    metadata["pages"] = pdf_report.render(bounded, job, metadata, analysis,
                        () if presentation else self._alerts(job_id, boundary["max_rowid"], included_alerts))
                elif net and not presentation:
                    groups = self._groups(job, analysis, metadata)
                    if format == "xlsx":
                        self._workbook(bounded, groups)
                    else:
                        self._group_csv(bounded, groups)
                else:
                    if layout == "summary" or presentation:
                        headers, rows = SUMMARY, summary_rows(analysis)
                    elif scope == "threat_events":
                        headers, rows = EVENTS, self._events(job_id, boundary["max_rowid"])
                    else:
                        headers, rows = DETAIL, self._details(job)
                    if format == "xlsx":
                        if presentation:
                            self._workbook(bounded, [(analysis["title"], headers, rows)])
                        else:
                            self._excel(bounded, headers, rows)
                    else:
                        self._csv(bounded, headers, rows)
                written = bounded.written
            check_export(cancelled)
            metadata['export_finished_at'] = now()
            os.link(part, target)
            published = True
            self.db.write('report_ready', {'id':report_id, 'bytes':written, 'metadata':metadata})
            self.events.offer('report.ready', {'report_id':report_id, 'job_id':job_id}, key=report_id, mode=job['mode'])
            return self.db.read('report', {'id':report_id})
        except Exception:
            if published: target.unlink(missing_ok=True)
            if registered: self.db.write('delete_report', {'id':report_id})
            raise
        finally:
            if part_created: part.unlink(missing_ok=True)
            self._lock.release()

    def _analysis_csv(self, output, job, expected):
        """Round-trip the actual model input, never approximated packet features."""
        from ..core.inference import get_inference_engine

        schema = get_inference_engine().schema
        if job["summary"].get("feature_schema_checksum") != schema.checksum:
            raise ServiceError("analysis_schema", "Phiên thiếu lược đồ AWID 2 tương thích để xuất lại.", 409)
        vector = struct.Struct(f"<{len(schema.names)}f")
        writer = csv.writer(output, lineterminator="\r\n")
        writer.writerow(schema.names)
        after = exported = 0
        while True:
            rows = self.db.read("analysis_vectors", {"job_id": job["id"], "after": after, "limit": 200})
            if not rows:
                break
            for index, raw in rows:
                if index <= after or not raw or len(raw) != vector.size or exported >= expected:
                    raise ServiceError("analysis_vectors", "Dữ liệu đặc trưng lưu theo phiên không nhất quán.", 409)
                values = vector.unpack(raw)
                if any(map(math.isinf, values)):
                    raise ServiceError("analysis_vectors", "Vector AWID 2 chứa giá trị vô hạn.", 409)
                writer.writerow("?" if math.isnan(value) else format(value, ".9g") for value in values)
                after = index
                exported += 1
        if not exported or exported != expected:
            raise ServiceError("analysis_incomplete",
                               f"Chỉ còn {exported}/{expected} vector AWID 2. Cần phân tích lại tệp nguồn.", 409)

    def _network(self, job_id, table, count=None):
        rows = self._rows("network_page", {"job_id": job_id, "table": table}, count)
        # The writer appends automatic Wi-Fi mirrors after all network events.
        if table == "events":
            return (row for row in rows if row.get("source") != "wifi_ai")
        return rows

    def _groups(self, job, analysis, metadata):
        net = analysis["network"]
        yield "Session Summary", SUMMARY, summary_rows(analysis)
        if metadata["layout"] == "summary":
            return
        key = job["id"]
        full = metadata["scope"] == "retained_detections"
        if full:
            if job["retained_rows"]:
                yield "Wireless Packets", DETAIL, self._details(job)
            explanations = job["summary"].get("explanations") or []
            if explanations:
                yield network_report.table(
                    "Wireless TreeSHAP", "source_row predicted_label prediction_score available_features "
                    "base_value raw_margin features families", explanations,
                )
            wifi = net.get("wireless") or {}
            if wifi.get("networks"):
                yield network_report.table(
                    "Wireless Security", "ssid bssid security authentication ciphers pairwise group akm pmf "
                    "advertisements last_frame recommendations", wifi["networks"],
                )
            yield "Protocol Statistics", ("Nhóm", "Giao thức", "Gói", "Tỷ lệ theo lớp", "Dung lượng (B)"), network_report.statistics(net)
            yield "Traffic Statistics", ("Nhóm", "Đối tượng", "Giá trị", "Đơn vị"), network_report.rankings(net)
            yield network_report.table("Timeline", "timestamp packets bytes queries", net.get("timeline", []))
        for table, (name, columns) in network_report.TABLES.items():
            if full or table in ("events", "incidents"):
                yield network_report.table(name, columns, self._network(key, table))
        if metadata["total_alerts"]:
            yield "Wireless Reviews", EVENTS, self._events(key, metadata["alert_rowid_boundary"])
        def recommendations():
            seen = set()
            for event in self._network(key, "events"):
                item = network_report.cell(event.get("recommendation"))
                if item and item not in seen:
                    seen.add(item)
                    yield (event.get("rule_id") or event.get("source"), item), None
            for item in analysis["actions"]:
                if item not in seen:
                    yield ("Phiên", item), None

        yield "Recommendations", ("Nguồn", "Khuyến nghị"), recommendations()

    @staticmethod
    def _group_csv(output, groups):
        output.write(b"\xef\xbb\xbf")
        writer = csv.writer(output, lineterminator="\r\n")
        for group, headers, rows in groups:
            writer.writerow(("Nhóm dữ liệu", *headers))
            for values, _ in rows:
                cells = (percent(v) if h in PERCENT and v is not None else spreadsheet_text(v)
                         for h, v in zip(headers, values, strict=True))
                writer.writerow((group, *cells))

    def _rows(self, operation, filters, count=None):
        """Stream pages in export order, respecting the optional PDF event limit."""
        offset = 0
        while count is None or offset < count:
            limit = min(200, count - offset) if count is not None else 200
            page = self.db.read(operation, {**filters, 'ascending': True, 'limit': limit, 'offset': offset})
            items = page['items']
            yield from items
            offset += len(items)
            if not items or offset >= page['total']:
                break

    def _alerts(self, job_id, boundary, count=None):
        filters = {'job_id': job_id, 'evidence_status': 'valid', 'max_rowid': boundary, 'with_evidence': True, 'report_detail': True}
        return self._rows('alerts', filters, count)

    def delete(self, key):
        if not self._lock.acquire(blocking=False):
            raise ServiceError('report_busy', 'Another report operation is active', 429)
        try:
            report = self.db.read('report_private', {'id':key})
            self.storage.remove_report(Path(report['path']))
            self.db.write('delete_report', {'id':key})
        finally:
            self._lock.release()
        self.events.offer('report.deleted', {'report_id':key})

    def _observations(self, job, stats):
        if job["kind"] == "csv" or not job["retained_rows"]:
            return
        channels = Counter()
        times = Counter()
        frequency = defaultdict(Counter)
        records, _ = self.db.read("observations", {"job_id": job["id"]})
        for row in records:
            frame = self.evidence.get(job["id"], row["source_row"])[1] if self.evidence else {}
            frame = frame or saved_frame(row)
            channel = frame.get("wlan.ds.current_channel") or frame.get("wlan_radio.channel")
            if channel:
                channels[channel] += 1
            epoch = number(row["source_timestamp"])
            if epoch is not None and timestamp(epoch):
                times[int(epoch)] += 1
                key = row["predicted_label"]
                if key in LABELS and key != "normal":
                    frequency[key][int(epoch)] += 1
        stats["channels"] = [k for k, _ in channels.most_common(12)]
        stats["peaks"] = {k: (date_text(timestamp(second)), count, len(bins))
                          for k, bins in frequency.items() for second, count in bins.most_common(1)}
        if times:
            start, end = min(times), max(times)
            stats.update(source_start=date_text(timestamp(start)), source_end=date_text(timestamp(end)))
            if end > start and frequency:
                step = (end - start) // 60 + 1
                bins = [Counter() for _ in range((end-start)//step + 1)]
                for second, count in times.items():
                    bins[(second-start)//step]["observed"] += count
                for key, counts in frequency.items():
                    for second, count in counts.items():
                        bins[(second-start)//step][key] += count
                stats["timeline"] = (step, bins)

    def _details(self, job):
        after = 0
        while True:
            rows = self.db.read("detections", dict(job_id=job["id"], after_id=after, report_detail=True))
            if not rows:
                break
            for row in rows:
                frame = self.evidence.get(job["id"], row["source_row"])[1] if self.evidence and job["kind"] != "csv" else {}
                frame = frame or saved_frame(row)
                key = row["predicted_label"]
                source = row["source_timestamp"]
                epoch = timestamp(number(source)) if job["kind"] != "csv" else None
                yield (date_text(row["timestamp"]), date_text(epoch) if epoch else None, source,
                       row["ssid"] or UNKNOWN, row["bssid"] or UNKNOWN,
                       frame.get("wlan.ds.current_channel") or frame.get("wlan_radio.channel"),
                       number(frame.get("radiotap.dbm_antsignal")), MODES[row["mode"]], row["source_row"],
                       frame.get("type"), frame.get("wlan.sa"), frame.get("wlan.da"),
                       LABELS.get(key, "Chưa phân loại"), row["prediction_score"], STATES[row["status"]],
                       row["available_features"], row["feature_coverage"], row["expected_class_id"],
                       row["class_id"], compact(row["class_probabilities"]), row["model_checksum"],
                       row["feature_schema_checksum"]), key
            after = rows[-1]["id"]

    def _events(self, job_id, boundary):
        for row in self._alerts(job_id, boundary):
            key = row["predicted_label"]
            title = row["title"]
            if row["origin"] == "automatic_policy" and title == key.title() + " prediction cluster":
                title = "Cụm dự đoán " + LABELS[key]
            note = "Cảnh báo tự động, chưa xác minh tấn công." if row["note"] == AUTO_NOTE else row["note"]
            yield (date_text(row["detected_at"]), date_text(row["last_observed_at"]), date_text(row["created_at"]),
                   row["ssid"] or UNKNOWN, row["bssid"] or UNKNOWN, MODES[row["mode"]], row["first_source_row"],
                   row["last_source_row"], row["sample_count"], LABELS[key], row["prediction_score"],
                   PRIORITY[row["severity"]], STATES[row["status"]], "Chưa xác minh", title, note,
                   "Tự động" if row["origin"] == "automatic_policy" else "Thủ công", "Hợp lệ",
                   PRIORITY[row["policy_severity"]], "Có" if row["new_activity_after_review"] else "Không",
                   row["basis"], row["policy_version"], row["class_id"], compact(row["evidence"]),
                   compact(row["recommendations"]), row["id"], row["job_id"]), key

    @staticmethod
    def _csv(output, headers, rows):
        output.write(b"\xef\xbb\xbf")
        writer = csv.writer(output, lineterminator="\r\n")
        writer.writerow(headers)
        for values, _ in rows:
            writer.writerow(percent(v) if h in PERCENT and v is not None else spreadsheet_text(v)
                            for h, v in zip(headers, values, strict=True))

    def _excel(self, output, headers, rows):
        self._workbook(output, [("Báo cáo WiFi", headers, rows)])

    def _workbook(self, output, groups):
        import xlsxwriter

        with TemporaryDirectory(dir=self.storage.reports) as tmp:
            options = dict(constant_memory=True, tmpdir=tmp, strings_to_formulas=False, strings_to_urls=False)
            with xlsxwriter.Workbook(output, options) as book:
                for name, headers, rows in groups:
                    self._sheet(book, name, headers, rows, getattr(output, "cancelled", None))

    @staticmethod
    def _sheet(book, name, headers, rows, cancelled=None):
        sheet = book.add_worksheet(name)
        sheet.freeze_panes(1, 0)
        sheet.set_row(0, 28)
        header = book.add_format(dict(bold=True, font_color="white", bg_color="#183548", valign="vcenter"))
        sheet.write_row(0, 0, headers, header)
        widths = [len(h) + 5 for h in headers]
        colors = {"normal": "#E9F5ED", "flooding": "#FBF6DC", "impersonation": "#FCEBED",
                  "injection": "#FFF0E3", None: "#F0F4F7"}
        styles = {}
        last = 0
        for last, (values, key) in enumerate(rows, 1):
            if last % 128 == 1:
                check_export(cancelled)
            for col, (h, value) in enumerate(zip(headers, values, strict=True)):
                style = (key, h in PERCENT, headers == SUMMARY and col == 2)
                if style not in styles:
                    styles[style] = book.add_format(dict(bg_color=colors.get(key, colors[None]),
                        num_format="0.00%" if style[1] else "General", text_wrap=style[2], valign="vcenter"))
                write = sheet.write_string if isinstance(value, str) else sheet.write
                if write(last, col, value, styles[style]) < 0:
                    raise ServiceError("xlsx_limit", "Dữ liệu vượt giới hạn ô Excel. Hãy xuất CSV.", 413)
                widths[col] = max(widths[col], min(72 if style[2] else 44, len(str(value)) + 3))
        sheet.autofilter(0, 0, last, len(headers)-1)
        for col, width in enumerate(widths):
            sheet.set_column(col, col, width)
        if last and "severity" in headers:
            column = headers.index("severity")
            for level, fill in (("high", "#FCEBED"), ("medium", "#FBF6DC"), ("low", "#E9F5ED")):
                sheet.conditional_format(1, column, last, column, {
                    "type": "cell", "criteria": "equal to", "value": f'"{level}"',
                    "format": book.add_format({"bg_color": fill, "bold": True}),
                })
