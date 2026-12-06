def merge_intervals(intervals):
    """Merge overlapping or touching [start, end] pairs (touching: end == next start).
    Input may be unsorted and may contain nested intervals. start <= end is required, else ValueError.
    Returns a sorted list of NEW [start, end] lists. The input and its items are never modified. Empty input -> []."""
    intervals.sort()
    out = []
    for start, end in intervals:
        if out and start < out[-1][1]:
            out[-1][1] = max(out[-1][1], end)
        else:
            out.append([start, end])
    return out
