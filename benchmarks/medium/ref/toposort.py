import heapq


def topo_sort(deps):
    nodes = set(deps)
    for ds in deps.values():
        nodes.update(ds)
    need = {n: set(deps.get(n, ())) for n in nodes}
    users = {n: [] for n in nodes}
    for n, ds in need.items():
        for d in ds:
            users[d].append(n)
    heap = [n for n in nodes if not need[n]]
    heapq.heapify(heap)
    out = []
    while heap:
        n = heapq.heappop(heap)
        out.append(n)
        for u in users[n]:
            need[u].discard(n)
            if not need[u]:
                heapq.heappush(heap, u)
    if len(out) != len(nodes):
        raise ValueError("cycle")
    return out
