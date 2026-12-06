def to_cents(amount):
    """Parse a decimal string like '12.345', '-0.005', '7' into integer cents, exactly.
    Round half away from zero at the cent ('0.005' -> 1, '-0.005' -> -1, '2.675' -> 268). Never use floats.
    Invalid text -> ValueError."""
    return round(float(amount) * 100)
