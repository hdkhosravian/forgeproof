import re

_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*")


def _split(text):
    rest, hash_, fragment = text.partition("#")
    fragment = fragment if hash_ else None
    rest, mark, query = rest.partition("?")
    query = query if mark else None
    scheme = None
    head, colon, tail = rest.partition(":")
    if colon and head and "/" not in head:
        if not _SCHEME.fullmatch(head):
            raise ValueError(f"invalid scheme {head!r}")
        scheme, rest = head, tail
    authority = None
    if rest.startswith("//"):
        end = rest.find("/", 2)
        end = len(rest) if end < 0 else end
        authority, rest = rest[2:end], rest[end:]
    return scheme, authority, rest, query, fragment


def _remove_dots(s):
    out, i, n = [], 0, len(s)
    while i < n:
        if s.startswith("../", i):
            i += 3
        elif s.startswith("./", i):
            i += 2
        elif s.startswith("/./", i):
            i += 2
        elif n - i == 2 and s.startswith("/.", i):
            out.append("/")
            break
        elif s.startswith("/../", i):
            i += 3
            if out:
                out.pop()
        elif n - i == 3 and s.startswith("/..", i):
            if out:
                out.pop()
            out.append("/")
            break
        elif s[i:] in (".", ".."):
            break
        else:
            j = s.find("/", i + 1 if s[i] == "/" else i)
            j = n if j < 0 else j
            out.append(s[i:j])
            i = j
    return "".join(out)


def resolve(base: str, reference: str) -> str:
    if not isinstance(base, str) or not isinstance(reference, str):
        raise TypeError("base and reference must be str")
    b_scheme, b_auth, b_path, b_query, _ = _split(base)
    if b_scheme is None:
        raise ValueError("base has no scheme")
    scheme, auth, path, query, fragment = _split(reference)
    if scheme is not None:
        path = _remove_dots(path)
    elif auth is not None:
        scheme, path = b_scheme, _remove_dots(path)
    else:
        scheme, auth = b_scheme, b_auth
        if path == "":
            path = b_path
            query = b_query if query is None else query
        elif path.startswith("/"):
            path = _remove_dots(path)
        else:
            if b_auth is not None and b_path == "":
                path = "/" + path
            else:
                path = b_path[:b_path.rfind("/") + 1] + path
            path = _remove_dots(path)
    out = scheme + ":"
    if auth is not None:
        out += "//" + auth
    out += path
    if query is not None:
        out += "?" + query
    if fragment is not None:
        out += "#" + fragment
    return out
