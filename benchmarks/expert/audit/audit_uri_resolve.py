"""Audit for resolve (uri_resolve.py). Oracle: a literal transcription of RFC 3986 5.2 (appendix B regex with DOTALL,
the 5.2.4 string-rewriting loop, 5.3 recomposition), used on small inputs only."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditlib import Audit, expect, raises, timed_call  # noqa: E402

from uri_resolve import resolve  # noqa: E402

a = Audit()
R = a.rng
APPENDIX_B = re.compile(r"^(([^:/?#]+):)?(//([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))?", re.DOTALL)
SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*")


# ---------------------------------------------------------------- oracle
def parse(text):
    m = APPENDIX_B.match(text)
    assert m.end() == len(text)
    if m.group(2) is not None and not SCHEME.fullmatch(m.group(2)):
        raise ValueError(text)
    return m.group(2), m.group(4), m.group(5), m.group(7), m.group(9)


def remove_dot_segments(path):
    inp, out = path, ""
    while inp:
        if inp.startswith("../"):
            inp = inp[3:]
        elif inp.startswith("./"):
            inp = inp[2:]
        elif inp.startswith("/./"):
            inp = "/" + inp[3:]
        elif inp == "/.":
            inp = "/"
        elif inp.startswith("/../"):
            inp = "/" + inp[4:]
            out = out[:out.rfind("/")] if "/" in out else ""
        elif inp == "/..":
            inp = "/"
            out = out[:out.rfind("/")] if "/" in out else ""
        elif inp in (".", ".."):
            inp = ""
        else:
            k = inp.find("/", 1) if inp.startswith("/") else inp.find("/")
            k = len(inp) if k == -1 else k
            out, inp = out + inp[:k], inp[k:]
    return out


def oracle(base, ref):
    bs, ba, bp, bq, _ = parse(base)
    if bs is None:
        raise ValueError(base)
    rs, ra, rp, rq, rf = parse(ref)
    if rs is not None:
        ts, ta, tp, tq = rs, ra, remove_dot_segments(rp), rq
    elif ra is not None:
        ts, ta, tp, tq = bs, ra, remove_dot_segments(rp), rq
    elif rp == "":
        ts, ta, tp, tq = bs, ba, bp, (rq if rq is not None else bq)
    elif rp.startswith("/"):
        ts, ta, tp, tq = bs, ba, remove_dot_segments(rp), rq
    else:
        merged = "/" + rp if ba is not None and bp == "" else bp[:bp.rfind("/") + 1] + rp
        ts, ta, tp, tq = bs, ba, remove_dot_segments(merged), rq
    out = ts + ":" + ("//" + ta if ta is not None else "") + tp
    return out + ("?" + tq if tq is not None else "") + ("#" + rf if rf is not None else "")


def is_valid(base, ref):
    try:
        oracle(base, ref)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------- generators
SEGS = [".", "..", "a", "b", "", ".a", "a.", "..a", "%2E", "%2e%2E", "g;x=1", "é", "a b", "A"]


def g_path(min_segs=0):
    segs = [R.choice(SEGS) for _ in range(R.randint(min_segs, 6))]
    path = "/".join(segs)
    if R.random() < 0.4:
        path = "/" + path
    return path


def g_tail():
    out = ""
    if R.random() < 0.4:
        out += "?" + R.choice(["", "y", "a/./b", "x?y", "q=1&r", "a:b"])
    if R.random() < 0.4:
        out += "#" + R.choice(["", "s", "s/../x", "f#g", "a?b"])
    return out


def g_base():
    scheme = R.choice(["http", "HTTP", "foo", "x+y.z-1", "urn"])
    kind = R.random()
    if kind < 0.5:
        auth = "//" + R.choice(["", "a", "u@h:80", "[::1]", "A%41"])
        path = g_path()
        path = path if path.startswith("/") or path == "" else "/" + path
        return scheme + ":" + auth + path + g_tail()
    path = g_path()
    if path.startswith("//"):
        path = "/." + path
    return scheme + ":" + path + g_tail()


def g_ref():
    kind = R.random()
    if kind < 0.1:
        return R.choice(["g", "ftp", "x+y"]) + ":" + g_path() + g_tail()
    if kind < 0.2:
        return "//" + R.choice(["", "h", "u@h:1"]) + R.choice(["", "/"]) + g_path() + g_tail()
    if kind < 0.3:
        return g_tail()
    path = g_path()
    if path.startswith("//"):
        path = "/." + path
    if ":" in path.split("/")[0]:
        path = "./" + path
    return path + g_tail()


def diff(pairs):
    for base, ref in pairs:
        expect(resolve(base, ref), oracle(base, ref), (base, ref))


B = "http://a/b/c/d;p?q"
NORMAL = [("g:h", "g:h"), ("g", "http://a/b/c/g"), ("./g", "http://a/b/c/g"), ("g/", "http://a/b/c/g/"), ("/g", "http://a/g"),
          ("//g", "http://g"), ("?y", "http://a/b/c/d;p?y"), ("g?y", "http://a/b/c/g?y"), ("#s", "http://a/b/c/d;p?q#s"),
          ("g#s", "http://a/b/c/g#s"), ("g?y#s", "http://a/b/c/g?y#s"), (";x", "http://a/b/c/;x"), ("g;x", "http://a/b/c/g;x"),
          ("g;x?y#s", "http://a/b/c/g;x?y#s"), ("", "http://a/b/c/d;p?q"), (".", "http://a/b/c/"), ("./", "http://a/b/c/"),
          ("..", "http://a/b/"), ("../", "http://a/b/"), ("../g", "http://a/b/g"), ("../..", "http://a/"), ("../../", "http://a/"),
          ("../../g", "http://a/g")]
ABNORMAL = [("../../../g", "http://a/g"), ("../../../../g", "http://a/g"), ("/./g", "http://a/g"), ("/../g", "http://a/g"),
            ("g.", "http://a/b/c/g."), (".g", "http://a/b/c/.g"), ("g..", "http://a/b/c/g.."), ("..g", "http://a/b/c/..g"),
            ("./../g", "http://a/b/g"), ("./g/.", "http://a/b/c/g/"), ("g/./h", "http://a/b/c/g/h"), ("g/../h", "http://a/b/c/h"),
            ("g;x=1/./y", "http://a/b/c/g;x=1/y"), ("g;x=1/../y", "http://a/b/c/y"), ("g?y/./x", "http://a/b/c/g?y/./x"),
            ("g?y/../x", "http://a/b/c/g?y/../x"), ("g#s/./x", "http://a/b/c/g#s/./x"), ("g#s/../x", "http://a/b/c/g#s/../x"),
            ("http:g", "http:g")]


# ---------------------------------------------------------------- rules
@a.rule("rfc_5_4_normal")
def _():
    for ref, want in NORMAL:
        expect(resolve(B, ref), want, ref)


@a.rule("rfc_5_4_abnormal")
def _():
    for ref, want in ABNORMAL:
        expect(resolve(B, ref), want, ref)


@a.rule("docstring_examples")
def _():
    for base, ref, want in [("http://a/b?q#f", "?", "http://a/b?"), ("http://a/b?q#f", "#", "http://a/b?q#"),
                            ("http://a/b?#f", "", "http://a/b?"), ("http://a", "b", "http://a/b"), ("http://a", "?y", "http://a?y"),
                            ("http://a", "..", "http://a/"), ("foo:", "a/..", "foo:/"), ("foo:a/b", "../../../d", "foo:/d"),
                            ("mailto:x@y", "z", "mailto:z"), ("x:/b", "..//a", "x://a")]:
        expect(resolve(base, ref), want, (base, ref))
    for path, want in [("/a/b/c/./../../g", "/a/g"), ("mid/content=5/../6", "mid/6"), ("/..", "/"), ("a/..", "/"),
                       ("../a", "a"), ("/a//../b", "/a/b")]:
        expect(resolve("s:", path), "s:" + want, path)


@a.rule("remove_dot_segments_random")
def _():
    for _ in range(4000):
        path = g_path(min_segs=1)
        if path.startswith("//"):
            path = "/." + path
        diff([("s:/", path if path.startswith("/") else "/" + path)])
        diff([("s://h", "//h" + (path if path.startswith("/") else "/" + path))])


@a.rule("merge_rules")
def _():
    for _ in range(3000):
        ref = g_path(min_segs=1).lstrip("/") or "a"
        if ":" in ref.split("/")[0]:
            ref = "./" + ref
        diff([(g_base(), ref)])
    for base in ["http://a", "http://a?q", "http://", "foo:", "foo:x", "foo:x/y", "foo:/", "foo:/x"]:
        for ref in ["g", "g/h", ".", "..", "../g", "./g/."]:
            diff([(base, ref)])


@a.rule("empty_vs_undefined_query_fragment")
def _():
    for _ in range(2000):
        base = g_base()
        ref = R.choice(["", "g", "/g", "//h/g", "x:g"]) + R.choice(["", "?", "?a"]) + R.choice(["", "#", "#b"])
        diff([(base, ref)])


@a.rule("empty_reference_path_keeps_base_path")
def _():
    for _ in range(1000):
        diff([(g_base(), R.choice(["", "?", "?z", "#", "#f", "?#"]))])


@a.rule("strict_scheme_and_network_path")
def _():
    for _ in range(1500):
        ref = R.choice(["http", "HTTP", "g", "a+b.c-d", "foo"]) + ":" + g_path() + g_tail()
        diff([(g_base(), ref)])
        diff([(g_base(), "//" + R.choice(["", "h", "a@b:1"]) + "/" + g_path() + g_tail())])


@a.rule("no_normalisation")
def _():
    chars = "aZ%2Fe7E~ é\u00a0\t\n;=&+@[]!$'()*,"
    for _ in range(1500):
        noise = "".join(R.choice(chars) for _ in range(R.randint(0, 6)))
        base = R.choice(["HTTP://A:80/%7e/x", "http://h/a%2Fb/c", "foo:%41/b"]) + R.choice(["", "?Q%20", "#F"])
        ref = R.choice(["", "./", "../", "g/"]) + noise + R.choice(["", "?" + noise, "#" + noise])
        if ":" in ref.split("/")[0].split("?")[0].split("#")[0]:
            continue
        diff([(base, ref)])


@a.rule("random_differential")
def _():
    diff((g_base(), g_ref()) for _ in range(6000))


# ---------------------------------------------------------------- errors
@a.error("base_without_scheme")
def _():
    for base in ["", "a/b", "/a", "//a/b", "?q", "#f", ":x", "./a:b", "/a:b", "a/b:c", "?x:y", "#x:y"]:
        raises(lambda: resolve(base, "g"), ValueError, repr(base))


@a.error("invalid_scheme_syntax")
def _():
    for bad in ["1a:b", "a b:c", "é:x", "-a:b", "+a:b", ".a:b", "a_b:c", "a%41:b", "ａ:b", "a\n:b", "\ta:b"]:
        raises(lambda: resolve(bad, "g"), ValueError, "base " + repr(bad))
        raises(lambda: resolve(B, bad), ValueError, "ref " + repr(bad))
    raises(lambda: resolve("a/b", "http://x/"), ValueError, "base checked even when ref is absolute")


@a.error("fuzzed_invalid_inputs")
def _():
    pool = "ab1+-._:/?#é %"
    hits = 0
    for _ in range(4000):
        text = "".join(R.choice(pool) for _ in range(R.randint(0, 8)))
        base, ref = (text, "g") if R.random() < 0.5 else (g_base(), text)
        if not is_valid(base, ref):
            hits += 1
            raises(lambda: resolve(base, ref), ValueError, repr((base, ref)))
        else:
            expect(resolve(base, ref), oracle(base, ref), (base, ref))
    assert hits > 500, hits


@a.error("type_errors")
def _():
    for base, ref in [(None, "g"), (B, None), (b"http://a/", "g"), (B, b"g"), (1, "g"), (B, ["g"])]:
        raises(lambda: resolve(base, ref), TypeError, repr((base, ref)))


# ---------------------------------------------------------------- robust
@a.robust("many_dot_segments")
def _():
    timed_call("from uri_resolve import resolve\n"
               "assert resolve('http://h/x', 'a/../' * 190000 + 'z') == 'http://h/z'\n"
               "assert resolve('http://h/', '../' * 300000 + 'z') == 'http://h/z'", timeout=10)


@a.robust("deep_then_unwind")
def _():
    timed_call("from uri_resolve import resolve\n"
               "p = '/'.join(['seg'] * 140000 + ['..'] * 139999)\n"
               "assert resolve('http://h/', p) == 'http://h/seg/'\n"
               "p = '/'.join(['a'] * 300000)\n"
               "assert resolve('foo:', p) == 'foo:' + p", timeout=10)


@a.robust("long_query_and_fragment")
def _():
    timed_call("from uri_resolve import resolve\n"
               "q = '?' + 'x/../' * 100000\nf = '#' + 'y?#' * 100000\n"
               "assert resolve('http://h/a/b' + q, f) == 'http://h/a/b' + q + f", timeout=10)


a.finish()
