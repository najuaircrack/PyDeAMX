from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation


class InvalidTransferError(ValueError):
    pass


@dataclass(frozen=True)
class TransferRequest:
    source_account: str
    target_account: str
    amount: Decimal


def parse_transfer(raw: dict[str, object]) -> TransferRequest:
    source = str(raw.get("source_account", "")).strip()
    target = str(raw.get("target_account", "")).strip()
    if not source or not target:
        raise InvalidTransferError("Both source_account and target_account are required.")
    if source == target:
        raise InvalidTransferError("Source and target accounts must differ.")
    try:
        amount = Decimal(str(raw.get("amount", "")))
    except InvalidOperation as exc:
        raise InvalidTransferError("Amount must be a valid decimal number.") from exc
    if not amount.is_finite() or amount <= Decimal("0"):
        raise InvalidTransferError("Amount must be a positive finite number.")
    return TransferRequest(source_account=source, target_account=target, amount=amount)
