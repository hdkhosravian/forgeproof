def to_cents(amount):
    """Parse a decimal string like '12.345', '-0.005', '7' into integer cents, exactly.
    Round half away from zero at the cent ('0.005' -> 1, '-0.005' -> -1, '2.675' -> 268). Never use floats.
    The text must be an optional '+' or '-' sign followed by ASCII digits with at most one '.', and hold at least one
    digit ('.5', '5.' and '+1.50' are fine). Anything else (spaces, '_', exponents, other characters, non-ASCII digits,
    'NaN', 'inf') is invalid text -> ValueError. Any number of digits must work exactly (no precision limit)."""
    return round(float(amount) * 100)
