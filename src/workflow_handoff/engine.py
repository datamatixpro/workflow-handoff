"""SQLite-backed durable HITL approval queue, checkpointing, escalation, & HMAC webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    ESCALATED = "ESCALATED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    RESUMED = "RESUMED"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class InvalidTransitionError(RuntimeError):
    """Raised when attempting an illegal approval state transition."""


@dataclass(frozen=True)
class HandoffRequest:
    id: str
    workflow_id: str
    step_name: str
    summary: str
    risk_level: RiskLevel
    state: dict[str, Any]
    context: dict[str, Any]
    status: ApprovalStatus
    assignee: str | None
    escalation_target: str | None
    created_at: float
    updated_at: float
    escalate_at: float | None
    expires_at: float
    decided_by: str | None = None
    decision_reason: str | None = None
    edited_state: dict[str, Any] | None = None
    resumed_at: float | None = None

    @property
    def effective_state(self) -> dict[str, Any]:
        return dict(self.edited_state) if self.edited_state is not None else dict(self.state)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "workflow_id": self.workflow_id,
            "step_name": self.step_name,
            "summary": self.summary,
            "risk_level": self.risk_level.value,
            "state": dict(self.state),
            "context": dict(self.context),
            "status": self.status.value,
            "assignee": self.assignee,
            "escalation_target": self.escalation_target,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "escalate_at": self.escalate_at,
            "expires_at": self.expires_at,
            "decided_by": self.decided_by,
            "decision_reason": self.decision_reason,
            "edited_state": dict(self.edited_state) if self.edited_state is not None else None,
            "resumed_at": self.resumed_at,
        }


@dataclass(frozen=True)
class EscalationEvent:
    request_id: str
    workflow_id: str
    action: str  # "escalated" | "expired"
    target: str | None
    timestamp: float


@dataclass(frozen=True)
class WebhookPayload:
    event: str
    body_json: str
    timestamp: int
    signature: str
    headers: dict[str, str] = field(default_factory=dict)


def verify_webhook_signature(body_json: str, timestamp: int, signature: str, secret: str) -> bool:
    """Constant-time verification of an HMAC-SHA256 handoff webhook signature."""
    expected_digest = hmac.new(
        secret.encode("utf-8"),
        f"{timestamp}.{body_json}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    expected = f"sha256={expected_digest}"
    return hmac.compare_digest(expected, signature)


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS handoffs (
    id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL,
    step_name TEXT NOT NULL,
    summary TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    state_json TEXT NOT NULL,
    context_json TEXT NOT NULL,
    status TEXT NOT NULL,
    assignee TEXT,
    escalation_target TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    escalate_at REAL,
    expires_at REAL NOT NULL,
    decided_by TEXT,
    decision_reason TEXT,
    edited_state_json TEXT,
    resumed_at REAL
);

CREATE INDEX IF NOT EXISTS idx_handoffs_status_expires
    ON handoffs (status, expires_at);

CREATE TABLE IF NOT EXISTS handoff_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    event TEXT NOT NULL,
    actor TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""


class HandoffEngine:
    """SQLite-backed durable HITL approval queue, checkpoint store, & escalation engine."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._db_path = str(db_path)
        self._clock = clock or time.time
        self._conn = sqlite3.connect(self._db_path)
        self._conn.row_factory = sqlite3.Row
        if self._db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.executescript(_SCHEMA_SQL)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "HandoffEngine":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    @staticmethod
    def _row_to_request(row: sqlite3.Row) -> HandoffRequest:
        return HandoffRequest(
            id=str(row["id"]),
            workflow_id=str(row["workflow_id"]),
            step_name=str(row["step_name"]),
            summary=str(row["summary"]),
            risk_level=RiskLevel(str(row["risk_level"])),
            state=json.loads(str(row["state_json"])),
            context=json.loads(str(row["context_json"])),
            status=ApprovalStatus(str(row["status"])),
            assignee=str(row["assignee"]) if row["assignee"] is not None else None,
            escalation_target=str(row["escalation_target"]) if row["escalation_target"] is not None else None,
            created_at=float(row["created_at"]),
            updated_at=float(row["updated_at"]),
            escalate_at=float(row["escalate_at"]) if row["escalate_at"] is not None else None,
            expires_at=float(row["expires_at"]),
            decided_by=str(row["decided_by"]) if row["decided_by"] is not None else None,
            decision_reason=str(row["decision_reason"]) if row["decision_reason"] is not None else None,
            edited_state=(
                json.loads(str(row["edited_state_json"]))
                if row["edited_state_json"] is not None
                else None
            ),
            resumed_at=float(row["resumed_at"]) if row["resumed_at"] is not None else None,
        )

    def _log_audit(self, request_id: str, event: str, actor: str, detail: dict[str, Any], ts: float) -> None:
        self._conn.execute(
            "INSERT INTO handoff_audit (request_id, event, actor, detail_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (request_id, event, actor, json.dumps(detail, sort_keys=True), ts),
        )

    def request_approval(
        self,
        *,
        workflow_id: str,
        step_name: str,
        summary: str,
        state: dict[str, Any],
        risk_level: RiskLevel | str = RiskLevel.HIGH,
        context: dict[str, Any] | None = None,
        assignee: str | None = None,
        escalation_target: str | None = None,
        escalate_after_seconds: float | None = None,
        sla_seconds: float = 3600.0,
        request_id: str | None = None,
    ) -> HandoffRequest:
        """Pause a workflow at a high-risk step and durably checkpoint its state."""
        now = float(self._clock())
        rid = request_id or f"apr_{uuid.uuid4().hex[:12]}"
        risk = RiskLevel(risk_level) if isinstance(risk_level, str) else risk_level
        expires_at = now + max(1.0, float(sla_seconds))
        escalate_at = (
            (now + max(1.0, float(escalate_after_seconds)))
            if escalate_after_seconds is not None
            else None
        )
        ctx = dict(context or {})

        self._conn.execute(
            """
            INSERT INTO handoffs (
                id, workflow_id, step_name, summary, risk_level,
                state_json, context_json, status, assignee, escalation_target,
                created_at, updated_at, escalate_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rid,
                workflow_id,
                step_name,
                summary,
                risk.value,
                json.dumps(state, sort_keys=True),
                json.dumps(ctx, sort_keys=True),
                ApprovalStatus.PENDING.value,
                assignee,
                escalation_target,
                now,
                now,
                escalate_at,
                expires_at,
            ),
        )
        self._log_audit(
            rid,
            "approval_requested",
            workflow_id,
            {"step_name": step_name, "risk_level": risk.value, "assignee": assignee},
            now,
        )
        self._conn.commit()
        req = self.get(rid)
        assert req is not None
        return req

    def get(self, request_id: str) -> HandoffRequest | None:
        row = self._conn.execute("SELECT * FROM handoffs WHERE id = ?", (request_id,)).fetchone()
        return self._row_to_request(row) if row else None

    def list_pending(
        self,
        *,
        assignee: str | None = None,
        risk_level: RiskLevel | str | None = None,
    ) -> list[HandoffRequest]:
        clauses = ["status IN (?, ?)"]
        params: list[Any] = [ApprovalStatus.PENDING.value, ApprovalStatus.ESCALATED.value]
        if assignee is not None:
            clauses.append("assignee = ?")
            params.append(assignee)
        if risk_level is not None:
            rval = risk_level.value if isinstance(risk_level, RiskLevel) else RiskLevel(risk_level).value
            clauses.append("risk_level = ?")
            params.append(rval)
        rows = self._conn.execute(
            f"SELECT * FROM handoffs WHERE {' AND '.join(clauses)} ORDER BY expires_at ASC",
            params,
        ).fetchall()
        return [self._row_to_request(r) for r in rows]

    def approve(
        self,
        request_id: str,
        *,
        approver: str,
        reason: str = "",
        edited_state: dict[str, Any] | None = None,
    ) -> HandoffRequest:
        """Approve a pending/escalated handoff, optionally overriding checkpoint state."""
        req = self.get(request_id)
        if req is None:
            raise KeyError(f"Unknown handoff request: {request_id}")
        if req.status not in (ApprovalStatus.PENDING, ApprovalStatus.ESCALATED):
            raise InvalidTransitionError(
                f"Cannot approve request {request_id} in status {req.status.value}."
            )
        now = float(self._clock())
        if now >= req.expires_at:
            self._expire_single(req, now)
            self._conn.commit()
            raise InvalidTransitionError(f"Request {request_id} has expired past its SLA deadline.")

        edited_json = json.dumps(edited_state, sort_keys=True) if edited_state is not None else None
        self._conn.execute(
            """
            UPDATE handoffs
            SET status = ?, decided_by = ?, decision_reason = ?, edited_state_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (ApprovalStatus.APPROVED.value, approver, reason, edited_json, now, request_id),
        )
        self._log_audit(
            request_id,
            "approved",
            approver,
            {"reason": reason, "state_edited": edited_state is not None},
            now,
        )
        self._conn.commit()
        updated = self.get(request_id)
        assert updated is not None
        return updated

    def reject(
        self,
        request_id: str,
        *,
        approver: str,
        reason: str,
    ) -> HandoffRequest:
        """Reject a pending/escalated handoff with mandatory reason."""
        req = self.get(request_id)
        if req is None:
            raise KeyError(f"Unknown handoff request: {request_id}")
        if req.status not in (ApprovalStatus.PENDING, ApprovalStatus.ESCALATED):
            raise InvalidTransitionError(
                f"Cannot reject request {request_id} in status {req.status.value}."
            )
        now = float(self._clock())
        self._conn.execute(
            """
            UPDATE handoffs
            SET status = ?, decided_by = ?, decision_reason = ?, updated_at = ?
            WHERE id = ?
            """,
            (ApprovalStatus.REJECTED.value, approver, reason, now, request_id),
        )
        self._log_audit(request_id, "rejected", approver, {"reason": reason}, now)
        self._conn.commit()
        updated = self.get(request_id)
        assert updated is not None
        return updated

    def resume(self, request_id: str) -> dict[str, Any]:
        """Atomically transition an APPROVED handoff to RESUMED and return effective state."""
        req = self.get(request_id)
        if req is None:
            raise KeyError(f"Unknown handoff request: {request_id}")
        if req.status != ApprovalStatus.APPROVED:
            raise InvalidTransitionError(
                f"Cannot resume request {request_id} in status {req.status.value}; must be APPROVED."
            )
        now = float(self._clock())
        self._conn.execute(
            "UPDATE handoffs SET status = ?, resumed_at = ?, updated_at = ? WHERE id = ?",
            (ApprovalStatus.RESUMED.value, now, now, request_id),
        )
        self._log_audit(request_id, "resumed", req.workflow_id, {}, now)
        self._conn.commit()
        return req.effective_state

    def _expire_single(self, req: HandoffRequest, now: float) -> None:
        self._conn.execute(
            "UPDATE handoffs SET status = ?, updated_at = ? WHERE id = ?",
            (ApprovalStatus.EXPIRED.value, now, req.id),
        )
        self._log_audit(req.id, "expired", "system:sla", {"expires_at": req.expires_at}, now)

    def check_escalations(self) -> list[EscalationEvent]:
        """Evaluate all open handoffs: expire overdue SLAs and escalate past escalation threshold."""
        now = float(self._clock())
        events: list[EscalationEvent] = []
        open_reqs = self.list_pending()

        for req in open_reqs:
            if now >= req.expires_at:
                self._expire_single(req, now)
                events.append(
                    EscalationEvent(
                        request_id=req.id,
                        workflow_id=req.workflow_id,
                        action="expired",
                        target=req.assignee,
                        timestamp=now,
                    )
                )
            elif (
                req.status == ApprovalStatus.PENDING
                and req.escalate_at is not None
                and now >= req.escalate_at
            ):
                new_assignee = req.escalation_target or req.assignee
                self._conn.execute(
                    "UPDATE handoffs SET status = ?, assignee = ?, updated_at = ? WHERE id = ?",
                    (ApprovalStatus.ESCALATED.value, new_assignee, now, req.id),
                )
                self._log_audit(
                    req.id,
                    "escalated",
                    "system:sla",
                    {"from": req.assignee, "to": new_assignee},
                    now,
                )
                events.append(
                    EscalationEvent(
                        request_id=req.id,
                        workflow_id=req.workflow_id,
                        action="escalated",
                        target=new_assignee,
                        timestamp=now,
                    )
                )

        if events:
            self._conn.commit()
        return events

    def build_webhook_payload(
        self,
        event: str,
        request: HandoffRequest,
        *,
        secret: str,
    ) -> WebhookPayload:
        """Build an HMAC-SHA256 signed webhook payload for Slack/PagerDuty/custom consumers."""
        ts = int(self._clock())
        body_dict = {
            "event": event,
            "timestamp": ts,
            "request": request.to_dict(),
        }
        body_json = json.dumps(body_dict, sort_keys=True, separators=(",", ":"))
        digest = hmac.new(
            secret.encode("utf-8"),
            f"{ts}.{body_json}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        sig = f"sha256={digest}"
        return WebhookPayload(
            event=event,
            body_json=body_json,
            timestamp=ts,
            signature=sig,
            headers={
                "Content-Type": "application/json",
                "X-Handoff-Event": event,
                "X-Handoff-Timestamp": str(ts),
                "X-Handoff-Signature": sig,
            },
        )

    def audit_trail(self, request_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT event, actor, detail_json, created_at FROM handoff_audit WHERE request_id = ? ORDER BY id ASC",
            (request_id,),
        ).fetchall()
        return [
            {
                "event": str(r["event"]),
                "actor": str(r["actor"]),
                "detail": json.loads(str(r["detail_json"])),
                "created_at": float(r["created_at"]),
            }
            for r in rows
        ]
