"""Honest offline analysis failures, separate from model predictions."""

from .errors import InputValidationError


UNSUPPORTED_FILE = "Định dạng không được hỗ trợ. Vui lòng chọn file CSV, PCAP hoặc PCAPNG."


class AnalysisError(InputValidationError):
    """Invalid input, cancellation, incompatibility or a bounded resource limit."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


class CaptureToolError(AnalysisError):
    """TShark is missing, incompatible, timed out or failed; not a driver diagnosis."""
