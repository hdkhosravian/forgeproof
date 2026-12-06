from decimal import ROUND_HALF_UP, Decimal, InvalidOperation


def to_cents(amount):
    try:
        d = Decimal(str(amount).strip())
    except InvalidOperation as e:
        raise ValueError(amount) from e
    if not d.is_finite():
        raise ValueError(amount)
    return int((d * 100).quantize(Decimal(1), rounding=ROUND_HALF_UP))
