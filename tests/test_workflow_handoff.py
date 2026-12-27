"""Comprehensive test suite for workflow-handoff."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from workflow_handoff import (
    ApprovalStatus,
    HandoffEngine,
    InvalidTransitionError,
    RiskLevel,
    verify_webhook_signature,
)
from workflow_handoff.cli import main as cli_main


def test_checkpoint_approve_with_edit_and_resume_across_restarts(tmp_path: Path) -> None:
    db = tmp_path / "durable.db"
    with HandoffEngine(db) as eng1:
        req = eng1.request_approval(
            workflow_id="wf_1",
            step_name="send_wire",
            summary="Wire $15,000",
            risk_level=RiskLevel.CRITICAL,
            state={"amount": 15000, "currency": "USD"},
            assignee="alice",
        )
        assert req.status == ApprovalStatus.PENDING

    # Re-open from disk to prove durability
    with HandoffEngine(db) as eng2:
        pending = eng2.list_pending(assignee="alice")
        assert [p.id for p in pending] == [req.id]
        approved = eng2.approve(
            req.id,
            approver="alice",
            reason="Capped to $12,000",
            edited_state={"amount": 12000, "currency": "USD"},
        )
        assert approved.status == ApprovalStatus.APPROVED
        resumed_state = eng2.resume(req.id)
        assert resumed_state == {"amount": 12000, "currency": "USD"}
        final = eng2.get(req.id)
        assert final is not None and final.status == ApprovalStatus.RESUMED
        assert [e["event"] for e in eng2.audit_trail(req.id)] == [
            "approval_requested",
            "approved",
            "resumed",
        ]


def test_reject_blocks_resume_and_double_transitions() -> None:
    with HandoffEngine(":memory:") as eng:
        req = eng.request_approval(
            workflow_id="wf_2",
            step_name="drop_table",
            summary="Drop legacy staging table",
            state={"table": "legacy_logs"},
        )
        rejected = eng.reject(req.id, approver="dba", reason="Backup not verified")
        assert rejected.status == ApprovalStatus.REJECTED

        with pytest.raises(InvalidTransitionError):
            eng.resume(req.id)
        with pytest.raises(InvalidTransitionError):
            eng.approve(req.id, approver="dba")


def test_escalation_and_sla_expiration() -> None:
    now = [1_000.0]
    with HandoffEngine(":memory:", clock=lambda: now[0]) as eng:
        req = eng.request_approval(
            workflow_id="wf_3",
            step_name="deploy_prod",
            summary="Deploy v2.4 to prod",
            state={"version": "2.4"},
            assignee="oncall_1",
            escalation_target="vp_eng",
            escalate_after_seconds=300.0,
            sla_seconds=900.0,
        )

        # Before escalation threshold
        now[0] = 1_100.0
        assert eng.check_escalations() == []

        # Past escalation threshold -> ESCALATED to vp_eng
        now[0] = 1_350.0
        ev1 = eng.check_escalations()
        assert len(ev1) == 1
        assert ev1[0].action == "escalated"
        assert ev1[0].target == "vp_eng"
        mid = eng.get(req.id)
        assert mid is not None
        assert mid.status == ApprovalStatus.ESCALATED
        assert mid.assignee == "vp_eng"

        # Past SLA deadline -> EXPIRED
        now[0] = 2_000.0
        ev2 = eng.check_escalations()
        assert len(ev2) == 1
        assert ev2[0].action == "expired"
        done = eng.get(req.id)
        assert done is not None and done.status == ApprovalStatus.EXPIRED


def test_hmac_webhook_signature_and_tamper_detection() -> None:
    with HandoffEngine(":memory:", clock=lambda: 1_750_000_000.0) as eng:
        req = eng.request_approval(
            workflow_id="wf_4",
            step_name="grant_role",
            summary="Grant admin role",
            state={"user": "bob"},
        )
        wh = eng.build_webhook_payload("handoff.created", req, secret="super_secret_key")
        assert wh.headers["X-Handoff-Event"] == "handoff.created"
        assert verify_webhook_signature(wh.body_json, wh.timestamp, wh.signature, "super_secret_key") is True
        # Tampered body or wrong secret must fail verification
        assert verify_webhook_signature(wh.body_json + " ", wh.timestamp, wh.signature, "super_secret_key") is False
        assert verify_webhook_signature(wh.body_json, wh.timestamp, wh.signature, "wrong_secret") is False


def test_cli_list_approve_reject_and_demo(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = str(tmp_path / "cli.db")
    with HandoffEngine(db) as eng:
        r1 = eng.request_approval(workflow_id="w1", step_name="s1", summary="Approve A", state={"a": 1})
        r2 = eng.request_approval(workflow_id="w2", step_name="s2", summary="Reject B", state={"b": 2})

    assert cli_main(["--db", db, "list-pending", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 2

    assert cli_main(["--db", db, "approve", r1.id, "--approver", "ceo", "--reason", "LGTM"]) == 0
    assert "APPROVED" in capsys.readouterr().out

    assert cli_main(["--db", db, "reject", r2.id, "--approver", "ceo", "--reason", "Too risky"]) == 0
    assert "REJECTED" in capsys.readouterr().out

    assert cli_main(["demo"]) == 0
    demo_out = capsys.readouterr().out
    assert "verified=True" in demo_out
