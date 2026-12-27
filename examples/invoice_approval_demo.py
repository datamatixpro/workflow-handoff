"""Enterprise invoice payout HITL workflow pausing, checkpointing, & resuming via SQLite."""

from __future__ import annotations

import tempfile
from pathlib import Path

from workflow_handoff import HandoffEngine, RiskLevel, verify_webhook_signature


def main() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "invoices.db"

        # Process 1: Agent runs up to high-risk step, checkpoints state, and exits cleanly
        with HandoffEngine(db_path) as engine:
            req = engine.request_approval(
                workflow_id="ap_run_2026_12_26",
                step_name="wire_payout",
                summary="Wire $18,750 to Acme Cloud Services for Q4 GPU cluster.",
                risk_level=RiskLevel.HIGH,
                state={"invoice_id": "INV-4410", "vendor": "Acme Cloud", "amount_usd": 18750.0},
                context={"po_matched": True, "threshold_usd": 10000.0},
                assignee="finance@datamatix.pro",
                escalation_target="cfo@datamatix.pro",
                escalate_after_seconds=1800,
                sla_seconds=7200,
            )
            webhook = engine.build_webhook_payload("handoff.created", req, secret="demo_secret")
            assert verify_webhook_signature(
                webhook.body_json, webhook.timestamp, webhook.signature, "demo_secret"
            )
            print(f"[Agent Paused] Checkpointed {req.id} -> webhook signed ({webhook.signature[:22]}...)")

        # Process 2: Human CFO approves with a minor amount adjustment after reviewing credit memo
        with HandoffEngine(db_path) as engine:
            engine.approve(
                req.id,
                approver="cfo@datamatix.pro",
                reason="Applied $750 SLA credit memo.",
                edited_state={"invoice_id": "INV-4410", "vendor": "Acme Cloud", "amount_usd": 18000.0},
            )
            print(f"[Human Approved] {req.id} approved with edited amount ($18,000.00)")

        # Process 3: Worker resumes durably from SQLite and executes the wire
        with HandoffEngine(db_path) as engine:
            final_state = engine.resume(req.id)
            trail = engine.audit_trail(req.id)
            print(f"[Agent Resumed] Executing wire with state={final_state}")
            print(f"[Audit Trail] {len(trail)} durable events: {[e['event'] for e in trail]}")


if __name__ == "__main__":
    main()
