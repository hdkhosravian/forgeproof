def satisfies(version, rng):
    """version: 'MAJOR.MINOR.PATCH' (three non-negative ints, else ValueError).
    rng: space separated comparators that must ALL hold. Comparators: >=, >, <=, <, = and a bare version (means =),
    '*' (anything), '^X.Y.Z' (>=X.Y.Z and below the next change of the left-most non-zero part:
    ^1.2.3 -> <2.0.0, ^0.2.3 -> <0.3.0, ^0.0.3 -> <0.0.4) and '~X.Y.Z' (>=X.Y.Z and <X.(Y+1).0).
    Versions compare numerically, not as text. An empty or malformed range -> ValueError."""
    for part in rng.split():
        if part.startswith(">="):
            if version < part[2:]:
                return False
        elif part.startswith("<"):
            if version >= part[1:]:
                return False
    return True
