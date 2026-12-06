import re

_GRAMMAR = re.compile(r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)")


def to_cents(amount):
    if not isinstance(amount, str) or not _GRAMMAR.fullmatch(amount):
        raise ValueError(amount)
    sign = -1 if amount.startswith("-") else 1
    whole, _, frac = amount.lstrip("+-").partition(".")
    digits = int((whole or "0") + (frac + "00")[:2])  # cents, truncated toward zero
    rest = frac[2:]
    if rest and rest[0] >= "5":  # half away from zero: only the first dropped digit decides
        digits += 1
    return sign * digits
