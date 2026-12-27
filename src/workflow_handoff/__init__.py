"""workflow-handoff: Durable HITL approval queue, checkpointing, & escalation engine."""

from .engine import (
    ApprovalStatus,
    EscalationEvent,
    HandoffEngine,
    HandoffRequest,
    InvalidTransitionError,
    RiskLevel,
    WebhookPayload,
    verify_webhook_signature,
)

__all__ = [
    "ApprovalStatus",
    "EscalationEvent",
    "HandoffEngine",
    "HandoffRequest",
    "InvalidTransitionError",
    "RiskLevel",
    "WebhookPayload",
    "verify_webhook_signature",
]
__version__ = "0.1.0"
