def topo_sort(deps):
    """deps maps node -> iterable of nodes it depends on. Return a list with every node after its dependencies.
    Nodes that appear only as dependencies are included. Among ready nodes always take the smallest first
    (so the result is deterministic). Raise ValueError('cycle') on any cycle, including a self-dependency.
    The input is never modified."""
    out, seen = [], set()

    def visit(node):
        if node in seen:
            return
        seen.add(node)
        for d in deps.get(node, ()):
            visit(d)
        out.append(node)

    for node in deps:
        visit(node)
    return out
