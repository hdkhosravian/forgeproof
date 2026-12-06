from decimal import ROUND_HALF_UP, Decimal

from money import to_cents


def total_cents(lines, tax_percent):
    subtotal = sum(to_cents(p) * q for p, q in lines)
    tax = (Decimal(subtotal) * Decimal(str(tax_percent)) / 100).quantize(Decimal(1), rounding=ROUND_HALF_UP)
    return subtotal + int(tax)
