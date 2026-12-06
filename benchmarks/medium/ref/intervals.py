def merge_intervals(intervals):
    items = []
    for s, e in intervals:
        if s > e:
            raise ValueError("start > end")
        items.append([s, e])
    items.sort()
    out = []
    for s, e in items:
        if out and s <= out[-1][1]:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return out
