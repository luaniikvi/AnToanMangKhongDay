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
ReportFormat = Literal['csv','pdf','xlsx']


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class DeleteSessions(Body):
    ids: list[UUID] = Field(min_length=1, max_length=1000)


class ApprovedAP(BaseModel):
    model_config = ConfigDict(extra='forbid')
    ssid: str = Field(min_length=1, max_length=32)
    bssid: str = Field(pattern=r'^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')
    channels: list[Annotated[StrictInt,Field(ge=1,le=233)]] = Field(default_factory=list,max_length=64)
    security: str = Field(default='',max_length=128)
    description: str = Field(default='',max_length=160)

    @model_validator(mode='after')
    def validate_profile(self):
        import re
        from ..core.wireless import unicast
        self.bssid = self.bssid.lower()
        if not unicast(self.bssid) or len(self.ssid.encode())>32 or not self.ssid.isprintable():
            raise ValueError('Kiểm tra SSID (1–32 byte) và BSSID unicast.')
        seen = set()
        for token in self.security.split():
            if not re.fullmatch(r'(?:Privacy|MFPC|MFPR)=[01]|(?:RSN|Group|AKM|Pairwise)=\d{1,3}(?:,\d{1,3})*',token):
                raise ValueError('Ví dụ cấu hình hợp lệ: Privacy=1 AKM=2 MFPR=1')
            field = token.split('=')[0]
            if field in seen:
                raise ValueError('Trường bảo mật bị lặp.')
            seen.add(field)
        return self


class ApprovedList(Body):
    items: list[ApprovedAP] = Field(max_length=32)

    @model_validator(mode='after')
    def unique(self):
        if len({(p.ssid,p.bssid) for p in self.items})!=len(self.items):
            raise ValueError('Trùng cặp SSID/BSSID.')
        return self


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
    layout: Literal['technical','summary','analysis','ai_summary'] = 'technical'
    detection_id: Annotated[StrictInt, Field(ge=1, lt=2**63)] | None = None
    redact_network: StrictBool = False

    @model_validator(mode='after')
    def pdf_summary(self):
        if self.layout == "ai_summary":
            if self.scope != "retained_detections":
                raise ValueError("Bản tóm tắt trình chiếu yêu cầu phạm vi mẫu của một phiên.")
            return self
        if self.detection_id is not None or self.redact_network:
            raise ValueError("Chỉ có thể chọn ví dụ hoặc ẩn định danh trong bản tóm tắt trình chiếu.")
        if self.layout == 'analysis' and (self.format != 'csv' or self.scope != 'retained_detections'):
            raise ValueError('CSV dữ liệu phân tích yêu cầu CSV và phạm vi mẫu phân tích.')
        if self.layout == 'summary' and (self.format == 'pdf' or self.scope != 'retained_detections'):
            raise ValueError('Readable summary requires CSV or XLSX and retained_detections scope')
        if self.format == 'pdf' and self.scope != 'threat_events':
            raise ValueError('PDF summarizes threat events; choose CSV for retained detection details')
        return self


class CaptureStart(Body):
    usb_monitor_only: StrictBool = False
    analysis_mode: Literal["auto", "network", "wireless"] = "auto"
    interface_id: Annotated[str, Field(pattern=r'^[0-9a-f]{24}$')]
    network_bssid: Annotated[str, Field(pattern=r'^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$')] | None = None
    authorized: StrictBool
    monitor_mode_ack: StrictBool = False
    monitor_mode: StrictBool = True
    record_capture: StrictBool = False
    frequency_mhz: Annotated[StrictInt, Field(ge=2300, le=7125)] | None = None
    duration_seconds: Annotated[StrictInt, Field(ge=1, le=600)] | None = None

    @model_validator(mode='after')
    def explicit_start_scope(self):
        if self.usb_monitor_only and (self.analysis_mode != "auto" or not self.monitor_mode):
            raise ValueError("USB Monitor yêu cầu phân tích tự động và chế độ Monitor.")
        if not self.authorized:
            raise ValueError('Cần xác nhận quyền giám sát.')
        if self.analysis_mode == "network":
            if self.monitor_mode or self.network_bssid or self.frequency_mhz:
                raise ValueError('Chế độ mạng yêu cầu monitor_mode=false, không đặt BSSID hoặc tần số.')
            return self
        if not self.network_bssid or not self.monitor_mode_ack:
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
