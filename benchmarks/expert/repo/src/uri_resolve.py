"""uri_resolve: resolve a URI reference against a base URI (RFC 3986, 5.2).

    resolve(base: str, reference: str) -> str

Both arguments must be `str`; anything else raises TypeError.  The only
other exception is ValueError, raised in exactly these cases (see 1):
  * `base` has no scheme;
  * `base` or `reference` has a scheme that is not valid scheme syntax.
Both arguments are always checked, even when the result would not need
the base (a reference with a scheme).  Nothing else is ever an error:
any other characters (spaces, "%" not followed by hex digits, non-ASCII,
control characters, "[", "@", ...) are accepted and copied through.

No normalisation of any kind is performed: case is preserved (in the
scheme too), percent-encodings are NOT decoded or re-encoded or
case-changed, default ports are not removed, an empty path is not turned
into "/".  The only changes to the text are those made by the algorithm
below.

1. Splitting into components
----------------------------
A string is split into five components, each either UNDEFINED or a
(possibly empty) string.  This is exactly the regular expression of RFC 3986
appendix B,  ^(([^:/?#]+):)?(//([^/?#]*))?([^?#]*)(\\?([^#]*))?(#(.*))?
with "." also matching newlines, i.e.:

  a. fragment: if the string contains "#", the fragment is everything after
     the FIRST "#" (defined, possibly empty, may itself contain "#"); the
     rest is what came before it.  Otherwise the fragment is undefined.
  b. query: if what remains contains "?", the query is everything after the
     first "?" (defined, possibly empty); the rest is what came before it.
     Otherwise the query is undefined.
  c. scheme: if what remains contains ":" and the text before the first ":"
     is non-empty and contains no "/", the scheme is that text and the ":"
     is removed.  Otherwise the scheme is undefined.  A defined scheme must
     be an ASCII letter followed by zero or more ASCII letters, digits, "+",
     "-" or "." -- otherwise ValueError (so "1a:b", "a b:c", "é:x" are
     errors, while "./1a:b" and ":x" have no scheme and are fine).
  d. authority: if what remains starts with "//", the authority is the text
     after "//" up to (not including) the next "/" or the end (defined,
     possibly empty).  Otherwise the authority is undefined.
  e. path: whatever is left (always defined, possibly empty).

So "?" and "#" with nothing after them give an EMPTY (defined) query or
fragment, which is different from an undefined one.  For example
"http://a/b?#" has query "" and fragment "", and "http://a/b" has neither.

2. Resolution (R = reference, B = base, T = result)
--------------------------------------------------
    if R.scheme is defined:
        T.scheme = R.scheme;  T.authority = R.authority
        T.path = remove_dot_segments(R.path);  T.query = R.query
    else if R.authority is defined:
        T.authority = R.authority;  T.path = remove_dot_segments(R.path)
        T.query = R.query
    else if R.path == "":
        T.path = B.path
        T.query = R.query if R.query is defined else B.query
        T.authority = B.authority
    else:
        if R.path starts with "/":
            T.path = remove_dot_segments(R.path)
        else:
            T.path = remove_dot_segments(merge(B.path, R.path))
        T.query = R.query;  T.authority = B.authority
    (in the last three cases T.scheme = B.scheme)
    T.fragment = R.fragment   (always; the base's fragment is ignored)

This is the "strict" algorithm: a reference whose scheme equals the base's
("http:g" against an http base) is NOT treated as relative; it resolves to
"http:g".  B.path is used as is (not dot-segment-cleaned) when R.path is
empty.

merge(B.path, R.path):
    if B.authority is defined and B.path == "":   "/" + R.path
    else: B.path up to and including its last "/", followed by R.path
          (if B.path contains no "/", just R.path)

remove_dot_segments(path) -- RFC 3986 5.2.4, exactly:
    input = path; output = ""
    while input is not empty:
      A. if input starts with "../" or "./", remove that prefix from input;
      B. else if input starts with "/./" or is exactly "/.", replace that
         prefix with "/" in input;
      C. else if input starts with "/../" or is exactly "/..", replace that
         prefix with "/" in input, and remove the last segment and its
         preceding "/" (if any) from output -- i.e. cut output at its last
         "/" (output becomes "" if it has no "/");
      D. else if input is exactly "." or "..", remove it from input;
      E. else move the first path segment of input to the end of output:
         its initial "/" (if any) and all characters up to (not including)
         the next "/" or the end.
    return output
Only complete segments "." and ".." are dot segments: ".a", "..a", "a."
are ordinary.  "%2E" is NOT a dot (no decoding).  Examples:
    "/a/b/c/./../../g" -> "/a/g"      "mid/content=5/../6" -> "mid/6"
    "/.." -> "/"   "a/.." -> "/"   "../a" -> "a"   "/a//../b" -> "/a/b"

3. Recomposition
----------------
    result = T.scheme + ":"
    if T.authority is defined:  result += "//" + T.authority
    result += T.path
    if T.query is defined:      result += "?" + T.query
    if T.fragment is defined:   result += "#" + T.fragment

The result is produced even when it would not re-parse to the same
components: resolve("x:/b", "..//a") gives "x://a" (path "//a", no
authority).

Examples (RFC 3986 5.4), base "http://a/b/c/d;p?q":
    "g:h" -> "g:h"                    "g" -> "http://a/b/c/g"
    "./g" -> "http://a/b/c/g"         "g/" -> "http://a/b/c/g/"
    "/g" -> "http://a/g"              "//g" -> "http://g"
    "?y" -> "http://a/b/c/d;p?y"      "g?y" -> "http://a/b/c/g?y"
    "#s" -> "http://a/b/c/d;p?q#s"    "g#s" -> "http://a/b/c/g#s"
    "g?y#s" -> "http://a/b/c/g?y#s"   ";x" -> "http://a/b/c/;x"
    "g;x" -> "http://a/b/c/g;x"       "g;x?y#s" -> "http://a/b/c/g;x?y#s"
    "" -> "http://a/b/c/d;p?q"        "." -> "http://a/b/c/"
    "./" -> "http://a/b/c/"           ".." -> "http://a/b/"
    "../" -> "http://a/b/"            "../g" -> "http://a/b/g"
    "../.." -> "http://a/"            "../../" -> "http://a/"
    "../../g" -> "http://a/g"
    "../../../g" -> "http://a/g"      "../../../../g" -> "http://a/g"
    "/./g" -> "http://a/g"            "/../g" -> "http://a/g"
    "g." -> "http://a/b/c/g."         ".g" -> "http://a/b/c/.g"
    "g.." -> "http://a/b/c/g.."       "..g" -> "http://a/b/c/..g"
    "./../g" -> "http://a/b/g"        "./g/." -> "http://a/b/c/g/"
    "g/./h" -> "http://a/b/c/g/h"     "g/../h" -> "http://a/b/c/h"
    "g;x=1/./y" -> "http://a/b/c/g;x=1/y"
    "g;x=1/../y" -> "http://a/b/c/y"
    "g?y/./x" -> "http://a/b/c/g?y/./x"
    "g?y/../x" -> "http://a/b/c/g?y/../x"
    "g#s/./x" -> "http://a/b/c/g#s/./x"
    "g#s/../x" -> "http://a/b/c/g#s/../x"
    "http:g" -> "http:g"
Empty versus undefined, and empty base paths:
    resolve("http://a/b?q#f", "?") -> "http://a/b?"
    resolve("http://a/b?q#f", "#") -> "http://a/b?q#"
    resolve("http://a/b?#f", "") -> "http://a/b?"
    resolve("http://a", "b") -> "http://a/b"
    resolve("http://a", "?y") -> "http://a?y"
    resolve("http://a", "..") -> "http://a/"
    resolve("foo:", "a/..") -> "foo:/"
    resolve("foo:a/b", "../../../d") -> "foo:/d"
    resolve("mailto:x@y", "z") -> "mailto:z"
    resolve("a/b", "c")  -> ValueError (no scheme)

Size: inputs up to 1,000,000 characters with up to 300,000 path segments
must be resolved in well under a second; the work must be roughly linear in
the input length (repeatedly copying the remaining input is too slow).
"""


def resolve(base: str, reference: str) -> str:
    raise NotImplementedError
