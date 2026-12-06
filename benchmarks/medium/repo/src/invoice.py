from money import to_cents


def total_cents(lines, tax_percent):
    """lines: list of (unit_price_string, quantity_int). subtotal = sum(to_cents(price) * qty).
    tax = subtotal * tax_percent / 100 rounded HALF UP to whole cents (tax_percent may be a string like '8.25').
    Return subtotal + tax in cents. Use exact integer or Decimal math, never float, exact for any
    number of digits."""
    subtotal = sum(to_cents(p) * q for p, q in lines)
    return subtotal + round(subtotal * float(tax_percent) / 100)
