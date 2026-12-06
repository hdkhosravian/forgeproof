"""Audit for topo_sort (toposort.py). Oracle: brute force 'repeatedly take the smallest node whose dependencies are placed'."""
import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from toposort import topo_sort  # noqa: E402

a = Audit()
R = a.rng


def oracle(deps):
    """Returns the order, or None on a cycle."""
    nodes = set(deps) | {d for ds in deps.values() for d in ds}
    need = {n: set(deps.get(n, ())) for n in nodes}
    out, placed = [], set()
    while len(out) < len(nodes):
        ready = [n for n in nodes if n not in placed and need[n] <= placed]
        if not ready:
            return None
        out.append(min(ready))
        placed.add(out[-1])
    return out


def container(items):
    return R.choice([list, tuple, set, frozenset])(items)


def random_dag(n, names, p=0.3):
    order = R.sample(names, n)  # a hidden order guarantees acyclicity
    deps = {}
    for i, node in enumerate(order):
        if R.random() < 0.8 or i == 0:
            deps[node] = container([d for d in order[:i] if R.random() < p])
    return deps


def raises_cycle(deps, what):
    try:
        got = topo_sort(deps)
    except ValueError as error:
        expect(str(error), "cycle", f"{what}: message")
        return
    raise AssertionError(f"{what}: returned {got!r:.120} instead of raising ValueError('cycle')")


@a.rule("smallest_ready_first_int_nodes")
def _():
    for _ in range(1500):
        deps = random_dag(R.randint(0, 9), list(range(20)))
        expect(topo_sort(copy.deepcopy(deps)), oracle(deps), deps)


@a.rule("smallest_ready_first_str_nodes")
def _():
    for _ in range(800):
        deps = random_dag(R.randint(1, 9), [c for c in "abcdefghijKLMN"] + ["aa", "b1", "Z"])
        expect(topo_sort(copy.deepcopy(deps)), oracle(deps), deps)


@a.rule("dependency_only_nodes_included")
def _():
    expect(topo_sort({"b": ["a"]}), ["a", "b"], "{'b': ['a']}")
    expect(topo_sort({5: [9, 1], 2: []}), [1, 2, 9, 5], "{5: [9, 1], 2: []}")
    expect(topo_sort({}), [], "{}")
    expect(topo_sort({"x": ()}), ["x"], "single node")


@a.rule("every_node_after_its_dependencies")
def _():
    for _ in range(500):
        deps = random_dag(R.randint(5, 30), list(range(60)), p=0.2)
        out = topo_sort(copy.deepcopy(deps))
        pos = {n: i for i, n in enumerate(out)}
        nodes = set(deps) | {d for ds in deps.values() for d in ds}
        if len(out) != len(nodes) or set(out) != nodes:
            raise AssertionError(f"not a permutation of the nodes: {deps!r} -> {out!r}")
        for n, ds in deps.items():
            for d in ds:
                if pos[d] > pos[n]:
                    raise AssertionError(f"{n!r} before its dependency {d!r}: {out!r}")


@a.rule("input_never_modified")
def _():
    for _ in range(500):
        deps = random_dag(R.randint(1, 10), list(range(20)))
        before = copy.deepcopy(deps)
        values = {k: v for k, v in deps.items()}
        topo_sort(deps)
        expect(deps, before, "input changed")
        if any(deps[k] is not v for k, v in values.items()):
            raise AssertionError("input values replaced")
    for _ in range(200):  # also on the error path
        deps = random_dag(R.randint(2, 8), list(range(20)))
        k = R.choice(list(deps))
        deps[k] = list(deps[k]) + [k]
        before = copy.deepcopy(deps)
        try:
            topo_sort(deps)
        except ValueError:
            pass
        expect(deps, before, "input changed on cycle")


@a.error("self_dependency_is_cycle")
def _():
    raises_cycle({"a": ["a"]}, "{'a': ['a']}")
    raises_cycle({1: [2], 2: [2]}, "{1: [2], 2: [2]}")
    raises_cycle({"b": ["a"], "a": ("a",)}, "self loop after a real edge")


@a.error("fuzzed_cycles_raise")
def _():
    for _ in range(800):
        deps = random_dag(R.randint(2, 10), list(range(20)))
        deps = {k: list(v) for k, v in deps.items()}
        nodes = sorted(set(deps) | {d for ds in deps.values() for d in ds})
        # close a cycle along a random path of length >= 2
        path = R.sample(nodes, R.randint(2, min(5, len(nodes)))) if len(nodes) >= 2 else nodes * 2
        for x, y in zip(path, path[1:] + path[:1]):
            deps.setdefault(x, []).append(y)
        deps = {k: container(v) for k, v in deps.items()}
        assert oracle(deps) is None
        raises_cycle(deps, repr(deps))


@a.robust("chain_20000_nodes")
def _():
    timed_call("from toposort import topo_sort\nn = 20000\ndeps = {i: [i + 1] for i in range(n)}\n"
               "assert topo_sort(deps) == list(range(n, -1, -1))", timeout=10)


@a.robust("dag_20000_nodes_100000_edges")
def _():
    timed_call("import random\nfrom toposort import topo_sort\nr = random.Random(3)\nn = 20000\n"
               "deps = {i: [r.randrange(i) for _ in range(5)] if i else [] for i in range(n)}\n"
               "out = topo_sort(deps)\npos = {x: i for i, x in enumerate(out)}\n"
               "assert len(out) == n and all(pos[d] < pos[k] for k, ds in deps.items() for d in ds)", timeout=10)


a.finish()
