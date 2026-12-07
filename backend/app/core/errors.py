"""Errors that a later API layer can translate without hiding the cause."""


class InferenceError(RuntimeError):
    """Base error: never convert an inference failure into a Normal prediction."""


class ArtifactError(InferenceError):
    """Missing, inconsistent, changed, or unusable trusted model artifacts."""


class InputValidationError(ValueError):
    """Invalid AWID structure, values, source mode, or resource request."""


class PredictionError(InferenceError):
    """The estimator returned invalid or unusable probabilities."""
