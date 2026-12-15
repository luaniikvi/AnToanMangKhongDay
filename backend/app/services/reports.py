"""Bounded local CSV details/events and Unicode PDF triage summaries."""

import csv
import json
import os
from pathlib import Path
import threading
import uuid

from ..core.analysis_export import BoundedOutput, detection_writer, write_detection
from ..database.store import now
from .errors import ServiceError
from .storage import file_bytes
from . import pdf_report
from .report_summary import summary_rows

EVENT_FIELDS = ('id','job_id','mode','origin','evidence_status','status','severity','policy_severity',
                'class_id','predicted_label','sample_count','first_source_row','last_source_row',
                'created_at','last_observed_at','prediction_score','basis','policy_version','title','note',
                'new_activity_after_review','evidence','recommendations')


def spreadsheet_text(value):
    # CSV quoting alone does not prevent spreadsheet formula evaluation.
    if isinstance(value, str) and value.lstrip().startswith(('=', '+', '-', '@')):
        return "'"+value
    return value


class LimitedOutput(BoundedOutput):
    def __init__(self, output, budget):
        super().__init__(output, budget, ServiceError(
            'report_quota', 'Report byte quota reached; partial export discarded', 507))


class Reports:
    def __init__(self, config, db, storage, events):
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

    def create(self, job_id, scope='retained_detections', format='csv', layout='technical'):
        if not self._lock.acquire(blocking=False):
            raise ServiceError('report_busy', 'One report export is already active', 429)
        report_id = uuid.uuid4().hex
        target = self.storage.reports / f'.sentinel-report-{report_id}.{format}'
        part = target.with_suffix('.part')
        registered = part_created = published = False
        try:
            if scope not in ('retained_detections','threat_events') or format not in ('csv','pdf'):
                raise ServiceError('report_format', 'Unsupported report scope or format', 422)
            if layout not in ('technical','summary') or (layout=='summary' and (format!='csv' or scope!='retained_detections')):
                raise ServiceError('report_layout', 'Readable summary requires a detection CSV report', 422)
            if format == 'pdf' and scope != 'threat_events':
                raise ServiceError('report_scope', 'PDF is an event summary; use CSV for retained detection details', 422)
            if format == 'pdf' and not pdf_report.capabilities()['pdf']:
                raise ServiceError('pdf_unavailable', 'PDF requires ReportLab and local Unicode fonts; CSV is available', 503)
            job = self.db.read('job', {'id':job_id})
            if job['status'] != 'complete':
                raise ServiceError('job_state', 'Reports require a successfully completed analysis', 409)
            budget = self.config.report_storage_bytes - file_bytes(self.storage.reports)
            if budget <= 0:
                raise ServiceError('report_quota', 'Report storage is full; existing files are not silently deleted', 507)
            boundary = self.db.read('alert_boundary', {'job_id':job_id})
            total_alerts = boundary['total']
            included_alerts = min(total_alerts, pdf_report.PDF_EVENT_LIMIT) if format == 'pdf' else total_alerts
            metadata = {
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
            if layout=='summary':
                metadata.update(all_input_results_included=False,scope_items_included=0,all_scope_items_included=False,
                                summary_covers_all_input=True,technical_rows_included=0)
            self.db.write('report', {'id':report_id, 'job_id':job_id, 'path':str(target),
                                    'metadata':metadata, 'scope':scope, 'format':format})
            registered = True  # Protects the source job from retention/deletion.
            with part.open('xb') as output:
                part_created = True
                bounded = LimitedOutput(output, budget)
                if layout=='summary':
                    bounded.write(b'\xef\xbb\xbf')  # Excel recognizes Vietnamese UTF-8 headers.
                    writer = csv.writer(bounded, lineterminator='\n')
                    writer.writerow(('Nội dung', 'Kết quả'))
                    for row in summary_rows(job, metadata):
                        writer.writerow([spreadsheet_text(value) for value in row])
                elif format == 'pdf':
                    metadata['pages'] = pdf_report.render(bounded, job, metadata,
                        self._alerts(job_id, boundary['max_rowid'], included_alerts))
                else:
                    self._csv(bounded, job_id, scope, boundary['max_rowid'])
                written = bounded.written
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
        filters = {'job_id': job_id, 'evidence_status': 'valid', 'max_rowid': boundary, 'with_evidence': True}
        return self._rows('alerts', filters, count)

    def _csv(self, output, job_id, scope, boundary):
        if scope == 'retained_detections':
            writer = detection_writer(output)
            for row in self._rows('detections', {'job_id': job_id}):
                write_detection(writer, row)
            return

        writer = csv.DictWriter(output, fieldnames=EVENT_FIELDS, extrasaction='ignore', lineterminator='\n')
        writer.writeheader()
        for event in self._alerts(job_id, boundary):
            row = {key: spreadsheet_text(value) for key, value in event.items()}
            for key in ('evidence', 'recommendations'):
                row[key] = json.dumps(row[key], ensure_ascii=False, allow_nan=False, separators=(',', ':'))
            writer.writerow(row)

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
