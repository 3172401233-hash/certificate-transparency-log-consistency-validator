from typing import Any, Dict, Optional


class CTValidatorError(Exception):
    code = "CT_VALIDATOR_ERROR"

    def __init__(self, message: str = "", *, code: Optional[str] = None,
                 details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message or self.code)
        if code:
            self.code = code
        self.details = details or {}


class CapacityExceeded(CTValidatorError):
    code = "CAPACITY_EXCEEDED"


class TransportError(CTValidatorError):
    code = "TRANSPORT_ERROR"
    retryable = False


class LogRestarting(TransportError):
    code = "LOG_RESTARTING"
    retryable = True


class NetworkPartition(TransportError):
    code = "NETWORK_PARTITION"
    retryable = True


class ProofUnavailable(TransportError):
    code = "PROOF_UNAVAILABLE"
    retryable = True
