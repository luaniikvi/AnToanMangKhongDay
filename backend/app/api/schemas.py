"""Small request bodies with explicit allowed fields; no client model/SQL/path."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, model_validator

Mode = Literal["offline", "replay", "live"]
JobStatus = Literal["queued", "running", "complete", "failed", "cancelled"]
PredictionStatus = Literal["predicted", "low_confidence", "insufficient_data"]
AlertStatus = Literal["open", "investigating", "resolved"]
Severity = Literal["low", "medium", "high"]
AlertOrigin = Literal['manual_review','automatic_policy']
EvidenceStatus = Literal['provisional','valid','invalidated']
ReportScope = Literal['retained_detections','threat_events']
ReportFormat = Literal['csv','pdf']


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Settings(Body):
    confidence_threshold: Annotated[StrictFloat, Field(ge=0, le=1, allow_inf_nan=False)] = .6
    batch_size: Annotated[StrictInt, Field(ge=32, le=512)] = 512
    theme: Literal["dark", "light"] = "dark"
    page_size: Annotated[StrictInt, Field(ge=1, le=200)] = 50


class AlertCreate(Body):
    detection_id: Annotated[StrictInt, Field(ge=1)]
    severity: Severity
    title: Annotated[str, Field(min_length=1, max_length=160)]
    note: Annotated[str, Field(min_length=1, max_length=1000)]


class AlertUpdate(Body):
    status: AlertStatus | None = None
    severity: Severity | None = None
    note: Annotated[str, Field(min_length=1, max_length=1000)] | None = None
    use_policy_severity: StrictBool = False
    reviewed_sample_count: Annotated[StrictInt, Field(ge=1,le=100_000_000)] | None = None

    @model_validator(mode="after")
    def nonempty(self):
        if all(value is None for value in (self.status, self.severity, self.note)) and not self.use_policy_severity:
            raise ValueError("Provide at least one alert field")
        if self.use_policy_severity and self.severity is not None:
            raise ValueError('Choose policy severity or a manual severity, not both')
        if self.reviewed_sample_count is not None and self.status is None:
            raise ValueError('A reviewed sample count requires an explicit lifecycle state')
        return self


class ReportCreate(Body):
    job_id: UUID
    scope: ReportScope = "retained_detections"
    format: ReportFormat = 'csv'
    layout: Literal['technical','summary'] = 'technical'

    @model_validator(mode='after')
    def pdf_summary(self):
        if self.layout == 'summary' and (self.format != 'csv' or self.scope != 'retained_detections'):
            raise ValueError('Readable summary requires CSV and retained_detections scope')
        if self.format == 'pdf' and self.scope != 'threat_events':
            raise ValueError('PDF summarizes threat events; choose CSV for retained detection details')
        return self


class CaptureStart(Body):
    interface_id: Annotated[str, Field(pattern=r'^[0-9a-f]{24}$')]
    network_bssid: Annotated[str, Field(pattern=r'^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$')]
    authorized: StrictBool
    monitor_mode_ack: StrictBool
    monitor_mode: StrictBool = True
    record_capture: StrictBool = False
    frequency_mhz: Annotated[StrictInt, Field(ge=2300, le=7125)] | None = None
    duration_seconds: Annotated[StrictInt, Field(ge=1, le=600)] = 60

    @model_validator(mode='after')
    def explicit_start_scope(self):
        if not self.authorized or not self.monitor_mode_ack:
            raise ValueError('Start requires authorization for the network and acknowledgement that monitor mode may disconnect this adapter')
        if int(self.network_bssid[:2], 16) & 1:
            raise ValueError('Use a specific unicast network BSSID, not broadcast/multicast')
        self.network_bssid = self.network_bssid.lower()
        return self


class StreamStop(Body):
    session_id: UUID


class ReplayStart(Body):
    source_id: UUID
    speed: Annotated[StrictFloat, Field(ge=.25, le=16, allow_inf_nan=False)] = 1.
    duration_seconds: Annotated[StrictInt, Field(ge=1, le=600)] = 600
