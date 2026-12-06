"""Reference for money_fmt: digit-string arithmetic only (no float, no int <-> str of unbounded size)."""

_DIGITS = frozenset("0123456789")
_BANNED = _DIGITS | {"-", "(", ")"}


def _digits(s):
    return bool(s) and all(c in _DIGITS for c in s)


def format_money(amount, *, places=2, group=",", decimal=".", style="minus"):
    if not isinstance(amount, str):
        raise ValueError("amount must be str")
    if type(places) is not int or not 0 <= places <= 6:
        raise ValueError("places must be an int in 0..6")
    for sep in (group, decimal):
        if not isinstance(sep, str) or len(sep) != 1 or sep in _BANNED:
            raise ValueError("bad separator")
    if group == decimal:
        raise ValueError("group and decimal must differ")
    if style not in ("minus", "parens") or not isinstance(style, str):
        raise ValueError("bad style")

    text = amount
    negative = text[:1] == "-"
    if text[:1] in ("+", "-"):
        text = text[1:]
    mant, exp = text, 0
    for mark in ("e", "E"):
        if mark in text:
            mant, _, etext = text.partition(mark)
            esign = -1 if etext[:1] == "-" else 1
            if etext[:1] in ("+", "-"):
                etext = etext[1:]
            if not _digits(etext):
                raise ValueError("bad exponent")
            etext = etext.lstrip("0")
            if len(etext) > 4 or (etext and int(etext) > 1000):
                raise ValueError("exponent out of range")
            exp = esign * int(etext or "0")
            break
    whole, dot, frac = mant.partition(".")
    if not (whole or frac) or (whole and not _digits(whole)) or (frac and not _digits(frac)):
        raise ValueError("bad mantissa")

    # value = 0.D * 10**point, D a digit string
    digits = whole + frac
    point = len(whole) + exp
    keep = point + places  # number of digits of D kept (as units of 10**-places)
    if keep >= len(digits):
        units = digits + "0" * (keep - len(digits))
    elif keep < 0:
        units = "0"  # value < 10**-(places+1): below half
    else:
        units, rest = digits[:keep] or "0", digits[keep:]
        first = rest[0]
        up = first > "5" or (first == "5" and (rest[1:].strip("0") != "" or units[-1] in "13579"))
        if up:
            stripped = units.rstrip("9")
            n9 = len(units) - len(stripped)
            stripped = stripped or "0"
            units = stripped[:-1] + "0123456789"[int(stripped[-1]) + 1] + "0" * n9
    units = units.lstrip("0")
    if not units:
        negative = False
    units = units.rjust(places + 1, "0")
    int_part, frac_part = units[:len(units) - places], units[len(units) - places:]
    head = len(int_part) % 3 or 3
    grouped = group.join([int_part[:head]] + [int_part[i:i + 3] for i in range(head, len(int_part), 3)])
    body = grouped + (decimal + frac_part if places else "")
    if negative:
        return "(" + body + ")" if style == "parens" else "-" + body
    return body
