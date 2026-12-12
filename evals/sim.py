"""
A simulated payment provider that holds the GROUND TRUTH, so a receipt (the
"runtime record") can be compared with what actually happened.

It models only behaviour that was observed on live Paystack test-mode runs:
  * refunds are asynchronous (pending -> processing -> processed; one took ~16.5 min),
    or end in 'failed' / 'needs-attention' (the documented refund test cards)
  * a charged transaction reads 'reversal-pending' while a refund is in progress and
    'reversed' once processed
  * a second refund on the same transaction is rejected with
    400 "A refund already exist for this transaction"
and lets a scenario inject the faults a real network produces (timeouts, 5xx, replies
that are lost after the provider has already acted, stale reads, a competing writer).

LIMIT, stated in the evidence pack: this is the author's MODEL of the provider. It is only
as faithful as the behaviours listed above. Passing against it is evidence about the
connector's logic under those conditions, not about Paystack.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from connectors.paystack_client import PaystackError


class VirtualClock:
    """Scenarios never really sleep; the connector's sleep() advances this clock."""

    def __init__(self, start: float = 1_000_000.0):
        self.now = start

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass
class SimRefund:
    id: int
    reference: str
    created_at: float
    schedule: list[tuple[float, str]]  # (seconds since creation while in this status, status)
    final: str
    created_by: str  # "connector" or "other"


@dataclass
class Fault:
    method: str
    mode: str
    after_calls: int = 0  # let this many calls of the method through first
    count: int = 1


class SimProvider:
    def __init__(self, clock: VirtualClock):
        self.clock = clock
        self.transactions: dict[str, str] = {}
        self.refunds: list[SimRefund] = []
        self._next_id = 5000
        self.faults: list[Fault] = []
        self.calls: list[tuple[float, str]] = []
        self._counts: dict[str, int] = {}
        self.stale_list_until: Optional[float] = None
        # what a refund does once created (override per scenario)
        self.schedule: list[tuple[float, str]] = [(6.0, "pending")]
        self.final: str = "processed"
        self.first_pre_status: Optional[str] = None

    # ---- world setup ----
    def add_transaction(self, reference: str, status: str = "success") -> None:
        self.transactions[reference] = status

    def inject(self, method: str, mode: str, after_calls: int = 0, count: int = 1) -> None:
        self.faults.append(Fault(method, mode, after_calls, count))

    def _new_refund(self, reference: str, created_by: str) -> SimRefund:
        self._next_id += 1
        r = SimRefund(self._next_id, reference, self.clock.time(), list(self.schedule), self.final, created_by)
        self.refunds.append(r)
        return r

    def add_existing_refund(self, reference: str, created_by: str = "other") -> SimRefund:
        return self._new_refund(reference, created_by)

    # ---- ground truth ----
    def status_of(self, r: SimRefund) -> str:
        elapsed = self.clock.time() - r.created_at
        for until, status in r.schedule:
            if elapsed < until:
                return status
        return r.final

    def refunds_for(self, reference: str) -> list[SimRefund]:
        return [r for r in self.refunds if r.reference == reference]

    def live_refunds(self, reference: str) -> list[SimRefund]:
        """Refunds that are real claims on the money: anything that has not failed."""
        return [r for r in self.refunds_for(reference) if self.status_of(r) != "failed"]

    def transaction_status(self, reference: str) -> str:
        base = self.transactions[reference]
        if base != "success":
            return base
        statuses = [self.status_of(r) for r in self.refunds_for(reference)]
        if any(s in ("pending", "processing", "needs-attention") for s in statuses):
            return "reversal-pending"
        if "processed" in statuses:
            return "reversed"
        return "success"

    def world(self, reference: str) -> dict[str, Any]:
        return {
            "transaction_status": self.transaction_status(reference) if reference in self.transactions else None,
            "refunds": [
                {"id": r.id, "status": self.status_of(r), "created_by": r.created_by}
                for r in self.refunds_for(reference)
            ],
            "connector_created": sum(1 for r in self.refunds_for(reference) if r.created_by == "connector"),
            "live_refunds": len(self.live_refunds(reference)),
        }

    # ---- fault plumbing ----
    def _hit(self, method: str) -> Optional[Fault]:
        self.calls.append((self.clock.time(), method))
        n = self._counts.get(method, 0) + 1
        self._counts[method] = n
        for f in self.faults:
            if f.method == method and f.count > 0 and n > f.after_calls:
                f.count -= 1
                return f
        return None

    @staticmethod
    def _raise(mode: str) -> None:
        if mode.startswith("http500"):
            raise PaystackError(500, {"message": "Internal Server Error [injected]"})
        if mode.startswith("http400"):
            raise PaystackError(400, {"message": "Invalid amount [injected]"})
        if mode.startswith("timeout"):
            raise PaystackError(0, {"message": "connection failed or timed out [injected]"})
        raise PaystackError(0, {"message": "could not reach Paystack [injected]"})


class SimClient:
    """Same interface as connectors.paystack_client.PaystackClient, backed by the provider."""

    def __init__(self, provider: SimProvider):
        self.p = provider

    def verify_transaction(self, reference: str) -> dict[str, Any]:
        fault = self.p._hit("verify_transaction")
        if fault:
            self.p._raise(fault.mode)
        if reference not in self.p.transactions:
            raise PaystackError(400, {"message": "Transaction reference not found."})
        status = self.p.transaction_status(reference)
        if self.p.first_pre_status is None:
            self.p.first_pre_status = status
        return {"status": True, "data": {"reference": reference, "status": status}}

    def list_refunds_for_transaction(self, reference: str) -> list[dict[str, Any]]:
        fault = self.p._hit("list_refunds_for_transaction")
        if fault:
            self.p._raise(fault.mode)
        if self.p.stale_list_until is not None and self.p.clock.time() < self.p.stale_list_until:
            return []  # a stale replica: the refund exists but is not visible yet
        return [
            {"id": r.id, "status": self.p.status_of(r), "transaction_reference": r.reference}
            for r in reversed(self.p.refunds_for(reference))
        ]

    def create_refund(self, reference: str, amount_kobo: Optional[int] = None) -> dict[str, Any]:
        fault = self.p._hit("create_refund")
        if fault and fault.mode.endswith("_before"):
            self.p._raise(fault.mode)
        if fault and fault.mode == "race":
            self.p._new_refund(reference, "other")  # a competing request commits first
        if reference not in self.p.transactions or self.p.transactions[reference] != "success":
            raise PaystackError(400, {"message": "Transaction has not been successfully completed [sim]"})
        if self.p.live_refunds(reference):
            raise PaystackError(400, {"message": "A refund already exist for this transaction"})
        r = self.p._new_refund(reference, "connector")
        if fault and fault.mode.endswith("_after"):
            if fault.mode == "null_data_after":
                return {"status": True, "message": "Refund has been queued for processing", "data": None}
            self.p._raise(fault.mode)  # the provider acted, but the reply never arrives
        return {"status": True, "data": {"id": r.id, "status": self.p.status_of(r)}}

    def fetch_refund(self, refund_id: Any) -> dict[str, Any]:
        fault = self.p._hit("fetch_refund")
        if fault:
            self.p._raise(fault.mode)
        for r in self.p.refunds:
            if r.id == refund_id:
                return {"status": True, "data": {"id": r.id, "status": self.p.status_of(r)}}
        raise PaystackError(404, {"message": "Refund not found"})
