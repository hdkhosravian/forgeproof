from decimal import ROUND_HALF_UP, Decimal, localcontext

from money import to_cents


def total_cents(lines, tax_percent):
    subtotal = sum(to_cents(p) * q for p, q in lines)
    with localcontext() as ctx:
        ctx.prec = 10 ** 6  # exact for any realistic number of digits
        tax = (Decimal(subtotal) * Decimal(str(tax_percent)) / 100).quantize(Decimal(1), rounding=ROUND_HALF_UP)
    return subtotal + int(tax)
