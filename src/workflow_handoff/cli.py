"""Command-line interface for workflow-handoff."""

from __future__ import annotations

import argparse
import json
import sys

from .engine import HandoffEngine, RiskLevel, verify_webhook_signature


def _cmd_list_pending(args: argparse.Namespace) -> int:
    with HandoffEngine(args.db) as engine:
        items = engine.list_pending(assignee=args.assignee)
    if args.json:
        print(json.dumps([i.to_dict() for i in items], indent=2))
        return 0
    if not items:
        print("No pending approvals.")
        return 0
    print(f"workflow-handoff :: {len(items)} Pending Approval(s)")
    print("=" * 64)
    for item in items:
        print(
            f"- {item.id} | [{item.risk_level.value}] {item.status.value} | "
            f"wf={item.workflow_id} step={item.step_name} assignee={item.assignee}"
        )
        print(f"  {item.summary}")
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    edited = json.loads(args.edit_state) if args.edit_state else None
    with HandoffEngine(args.db) as engine:
        req = engine.approve(
            args.request_id,
            approver=args.approver,
            reason=args.reason,
            edited_state=edited,
        )
    print(f"APPROVED {req.id} by {req.decided_by} (state_edited={req.edited_state is not None})")
    return 0


def _cmd_reject(args: argparse.Namespace) -> int:
    with HandoffEngine(args.db) as engine:
        req = engine.reject(
            args.request_id,
            approver=args.approver,
            reason=args.reason,
        )
    print(f"REJECTED {req.id} by {req.decided_by}: {req.decision_reason}")
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    now = [1_750_000_000.0]
    with HandoffEngine(":memory:", clock=lambda: now[0]) as engine:
        req1 = engine.request_approval(
            workflow_id="wf_wire_payout_42",
            step_name="execute_wire_transfer",
            summary="Authorize $24,500 wire transfer to vendor CloudScale Ltd (INV-8841).",
            risk_level=RiskLevel.CRITICAL,
            state={"vendor": "CloudScale Ltd", "amount_usd": 24500.00, "invoice_id": "INV-8841"},
            context={"policy": "dual_control_over_10k", "agent": "ap_automation_agent"},
            assignee="controller@datamatix.pro",
            escalation_target="cfo@datamatix.pro",
            escalate_after_seconds=900,
            sla_seconds=3600,
        )
        req2 = engine.request_approval(
            workflow_id="wf_crm_bulk_delete_9",
            step_name="purge_inactive_leads",
            summary="Delete 1,240 inactive CRM contacts older than 24 months.",
            risk_level=RiskLevel.HIGH,
            state={"record_count": 1240, "crm": "hubspot"},
            assignee="revops@datamatix.pro",
            escalation_target="vp_sales@datamatix.pro",
            escalate_after_seconds=600,
            sla_seconds=1800,
        )

        print("workflow-handoff :: Live Enterprise HITL Demo")
        print("=" * 60)
        print(f"1. Queued 2 high-risk handoffs: {req1.id} ({req1.risk_level.value}), {req2.id} ({req2.risk_level.value})")

        # Human controller approves req1 with an edited state (adds compliance memo)
        approved = engine.approve(
            req1.id,
            approver="controller@datamatix.pro",
            reason="Verified PO #PO-1192 and bank IBAN.",
            edited_state={**req1.state, "approved_memo": "PO-1192 verified"},
        )
        resumed_state = engine.resume(approved.id)
        print(f"2. Approved & resumed {req1.id} -> effective_state={resumed_state}")

        # Advance clock 12 minutes -> req2 escalates to vp_sales@datamatix.pro
        now[0] += 720
        events = engine.check_escalations()
        escalated_req2 = engine.get(req2.id)
        assert escalated_req2 is not None
        print(f"3. Escalation check fired {len(events)} event(s): {events[0].request_id} -> {events[0].action} to {events[0].target}")

        # Sign & verify HMAC-SHA256 webhook notification
        secret = "whsec_datamatix_demo_key"
        wh = engine.build_webhook_payload("handoff.escalated", escalated_req2, secret=secret)
        verified = verify_webhook_signature(wh.body_json, wh.timestamp, wh.signature, secret)
        print(f"4. Signed webhook [{wh.event}] sig={wh.signature[:24]}... verified={verified}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="workflow-handoff",
        description="Human-in-the-loop approval queue & durable state checkpointing CLI.",
    )
    parser.add_argument("--db", default="handoff.db", help="Path to SQLite database file.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list-pending", help="List pending and escalated approvals.")
    p_list.add_argument("--assignee", default=None)
    p_list.add_argument("--json", action="store_true")
    p_list.set_defaults(func=_cmd_list_pending)

    p_app = sub.add_parser("approve", help="Approve a pending handoff request.")
    p_app.add_argument("request_id")
    p_app.add_argument("--approver", default="human-operator")
    p_app.add_argument("--reason", default="")
    p_app.add_argument("--edit-state", default=None, help="Optional JSON string replacing checkpoint state.")
    p_app.set_defaults(func=_cmd_approve)

    p_rej = sub.add_parser("reject", help="Reject a pending handoff request.")
    p_rej.add_argument("request_id")
    p_rej.add_argument("--reason", required=True)
    p_rej.add_argument("--approver", default="human-operator")
    p_rej.set_defaults(func=_cmd_reject)

    p_demo = sub.add_parser("demo", help="Run an end-to-end HITL checkpoint, escalation, & webhook demo.")
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
