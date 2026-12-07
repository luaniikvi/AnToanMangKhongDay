"""Errors translated consistently by HTTP and background jobs."""


class ServiceError(RuntimeError):
    def __init__(self, code: str, message: str, status: int = 400):
        self.code, self.status = code, status
        super().__init__(message)


def missing(what="Record"):
    return ServiceError("not_found", f"{what} not found", 404)
