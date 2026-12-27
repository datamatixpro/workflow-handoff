# workflow-handoff

**Human-in-the-Loop Approval Queue, SQLite Durable State Checkpointing, SLA Escalation Engine, & HMAC-SHA256 Signed Webhooks for Enterprise Agentic Workflows.**

Built by [Datamatix.pro](https://datamatix.pro) — Forward-Deployed AI Engineering for production agentic systems.

---

## Why `workflow-handoff`?

Enterprise agents cannot blindly wire $25,000, bulk-delete CRM records, or deploy to production without human oversight — nor can they keep an HTTP process hanging for hours waiting on a CFO's approval.

`workflow-handoff` provides a **zero-dependency, SQLite WAL-backed durable HITL state machine** in pure Python 3.10+ stdlib:

- **Durable state checkpointing:** Pause any long-running agent workflow at a high-risk step (`request_approval`), serialize its full state + risk context + SLA deadlines to SQLite, and exit cleanly.
- **Approve, edit-and-approve, or reject:** Humans can approve as-is, override/edit the checkpointed payload (e.g. apply a credit memo or cap an amount), or reject with a mandatory audit reason.
- **SLA escalation & expiration:** `check_escalations()` automatically escalates overdue pending requests to a backup approver (`escalation_target`) and expires breached SLAs.
- **HMAC-SHA256 signed webhooks:** `build_webhook_payload()` + constant-time `verify_webhook_signature()` for tamper-proof notifications to Slack, PagerDuty, or internal approval portals.
- **Immutable audit trail:** Every transition (`approval_requested`, `escalated`, `approved`, `rejected`, `expired`, `resumed`) is recorded in `handoff_audit`.

## Architecture

```mermaid
stateDiagram-v2
    [*] --> PENDING: request_approval(state, SLA)
    PENDING --> ESCALATED: escalate_at reached
    PENDING --> APPROVED: approve(edited_state?)
    ESCALATED --> APPROVED: approve(edited_state?)
    PENDING --> REJECTED: reject(reason)
    ESCALATED --> REJECTED: reject(reason)
    PENDING --> EXPIRED: expires_at reached
    ESCALATED --> EXPIRED: expires_at reached
    APPROVED --> RESUMED: resume() -> effective_state
    RESUMED --> [*]
    REJECTED --> [*]
    EXPIRED --> [*]
```

## Quickstart

```bash
pip install -e ".[dev]"
pytest -v
python examples/invoice_approval_demo.py
```

### Python API

```python
from workflow_handoff import HandoffEngine, RiskLevel, verify_webhook_signature

with HandoffEngine("handoff.db") as engine:
    req = engine.request_approval(
        workflow_id="ap_run_42",
        step_name="execute_wire_transfer",
        summary="Wire $18,750 to Acme Cloud Services (INV-4410).",
        risk_level=RiskLevel.HIGH,
        state={"invoice_id": "INV-4410", "amount_usd": 18750.0},
        assignee="finance@datamatix.pro",
        escalation_target="cfo@datamatix.pro",
        escalate_after_seconds=1800,
        sla_seconds=7200,
    )
    webhook = engine.build_webhook_payload("handoff.created", req, secret="whsec_key")
    assert verify_webhook_signature(webhook.body_json, webhook.timestamp, webhook.signature, "whsec_key")

    # Later, in a separate process after human review:
    engine.approve(req.id, approver="cfo@datamatix.pro", reason="Verified PO")
    resumed_state = engine.resume(req.id)
```

## CLI Usage & Real Output

```bash
workflow-handoff demo
```

```text
workflow-handoff :: Live Enterprise HITL Demo
============================================================
1. Queued 2 high-risk handoffs: apr_77372d8ead85 (CRITICAL), apr_2423c7eff6a7 (HIGH)
2. Approved & resumed apr_77372d8ead85 -> effective_state={'amount_usd': 24500.0, 'approved_memo': 'PO-1192 verified', 'invoice_id': 'INV-8841', 'vendor': 'CloudScale Ltd'}
3. Escalation check fired 1 event(s): apr_2423c7eff6a7 -> escalated to vp_sales@datamatix.pro
4. Signed webhook [handoff.escalated] sig=sha256=097323f273ac7a1f3... verified=True
```

Other CLI commands:
- `workflow-handoff --db handoff.db list-pending [--assignee ...] [--json]`
- `workflow-handoff --db handoff.db approve <id> --approver <email> [--reason "..."] [--edit-state '{...}']`
- `workflow-handoff --db handoff.db reject <id> --approver <email> --reason "..."`

## License

Apache-2.0 — see [LICENSE](LICENSE).

---

Maintained by **[Datamatix.pro](https://datamatix.pro)** — Production Agentic AI Engineering & Affiliated Infrastructure.

---

## Enterprise, Pro Packs & Forward-Deployed Engineering

**Start free. Deploy with an engineering partner.** The single-node `workflow-handoff` engine is open source under the [Apache License 2.0](LICENSE), and you can use, modify, and self-host it under those terms.

When your team needs to bring human approvals into your team's existing collaboration tools, **[Datamatix.pro](https://datamatix.pro/)** offers commercial Pro Packs, ready-to-deploy governed agent kits, and **14-day Forward-Deployed Engineering sprints** that take a scoped workflow from discovery to production.

- **Enterprise Agent Infrastructure:** [Discuss a Pro Pack or enterprise deployment](mailto:info@datamatix.pro?subject=workflow-handoff%20-%20Enterprise%20inquiry).
- **Related DMX Pack:** [HITL Approval SDK & Agent Kill-Switch](https://datamatix.pro/product/hitl-approval-sdk/).
- **Explore the stack:** [All nine Datamatix.pro open-core engines](https://github.com/datamatixpro/datamatixpro).
- **Talk to engineering:** [info@datamatix.pro](mailto:info@datamatix.pro) · [datamatix.pro](https://datamatix.pro/)
