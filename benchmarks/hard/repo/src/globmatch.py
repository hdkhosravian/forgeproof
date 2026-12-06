"""Gitignore-style path glob matching, written from scratch.

Implement ``glob_match(pattern, path)``.  Do not import ``fnmatch``, ``glob``
or ``pathlib`` (the checker inspects the code for them).

Paths
-----
``path`` is a ``str`` of segments separated by ``"/"``.  It has no leading
``"/"`` and no empty segments.  One trailing ``"/"`` is allowed and means
"this path is a directory"; without it the path is a plain entry (a file, or
a directory of unknown kind).  The trailing ``"/"`` is not a segment.
Segments are ordinary names: ``"."`` and ``".."`` get no special treatment and
a leading ``"."`` is not special for any wildcard.  Examples: ``"a"``,
``"a/b.txt"``, ``"a/b/"`` (segments ``a``, ``b``; a directory).
``path`` raises ``ValueError`` if it is empty, starts with ``"/"`` or contains
``"//"`` (so ``"/"`` and ``"a//b"`` are invalid; ``"a/"`` is valid).

Pattern syntax
--------------
Matching is case-sensitive.  Every character not listed below matches only
itself, including characters that are special in regular expressions
(``. + ( ) { } | ^ $`` and a ``]`` outside a class).

``*``   zero or more characters within one segment; never matches ``"/"``.
        ``"a*b"`` matches ``"ab"`` and ``"axxb"`` but not ``"a/b"``.
``?``   exactly one character within one segment, never ``"/"``.
``[...]``  one character from a class, never ``"/"``.
        ``[abc]`` lists members; ``[a-z]`` is an inclusive range;
        ``[!abc]`` is negated (matches any single character not listed; only
        a ``"!"`` right after ``"["`` negates; ``"^"`` and a later ``"!"`` are
        ordinary members).  A ``"]"`` that is the first member (right after
        ``"["`` or ``"[!"``) is literal: ``"[]a]"`` matches ``"]"`` or ``"a"``.
        A ``"-"`` that is the first or last member is literal: ``"[a-]"``
        matches ``"a"`` and ``"-"``.  A backslash inside a class escapes the
        next character, which becomes an ordinary member (``"[\\]]"`` matches
        ``"]"``; ``"[a\\-c]"`` matches ``"a"``, ``"-"`` and ``"c"`` only).  A
        range whose start is after its end (``"[z-a]"``) raises ``ValueError``.
``**``  only when it is a WHOLE segment of the pattern (the text between two
        ``"/"``, or between a pattern end and a ``"/"``): matches zero or more
        whole path segments.  ``"a/**/b"`` matches ``"a/b"``, ``"a/x/b"`` and
        ``"a/x/y/b"``; ``"a/**"`` matches ``"a"``, ``"a/b"`` and ``"a/b/c"``;
        ``"**"`` matches every path.  A ``**`` that is not a whole segment
        (``"a**b"``, ``"**b"``, ``"a/**b"``) is just two ``*`` that stay inside
        one segment.  An escaped ``\\*\\*`` is not a ``**`` segment; it is the
        literal text ``**``.
``\\x``  a backslash makes the next character literal (``"\\*"``, ``"\\?"``,
        ``"\\["``, ``"\\\\"`` and any other character).  A backslash at the very
        end of the pattern, or directly before ``"/"``, raises ``ValueError``.

Pattern structure
-----------------
The pattern is split into segments at every ``"/"`` (an escaped character is
never a separator; ``"/"`` cannot be escaped).  Splitting happens before
classes are read, so a ``"/"`` inside brackets ends the segment and leaves the
bracket unterminated (``"a[/]b"`` raises ``ValueError``).

* A leading ``"/"`` anchors the pattern at the root; it is not a segment.
* One trailing ``"/"`` makes the pattern directory-only: it matches only
  paths that themselves end with ``"/"``.  ``"build/"`` matches ``"build/"``
  and ``"src/build/"`` but not ``"build"`` or ``"build/x.o"``.  A pattern
  without a trailing ``"/"`` matches files and directories alike, so
  ``"build"`` matches both ``"build"`` and ``"build/"``.
* After removing one leading and one trailing ``"/"``, a pattern with no
  remaining ``"/"`` and no leading ``"/"`` matches the LAST segment of the
  path at any depth: ``"foo"`` matches ``"foo"``, ``"a/foo"``, ``"a/b/foo/"``
  but not ``"foo/a"``.  This is the same as writing ``"**/foo"``.
* Any other pattern (leading ``"/"`` or an inner ``"/"``) is anchored: its
  segments are matched against the path segments from the first one, and
  ``"a/b"`` does not match ``"x/a/b"``.  ``"/foo"`` matches ``"foo"`` only
  at the top level.
* The WHOLE path must match, not a prefix or a substring.  ``"a"`` does not
  match ``"a/b"`` and ``"b"`` does not match ``"ab"``.

Errors
------
``ValueError`` is raised for: an unterminated ``[`` (including ``"["``,
``"[abc"``, ``"[]"``, ``"[!"`` and ``"[!]"``), a backslash at the end of the
pattern or before ``"/"``, a reversed range, an empty pattern, and a pattern
that has an empty segment after removing one leading and one trailing
``"/"`` (``"/"``, ``"a//b"``, ``"//a"``).  The WHOLE pattern is validated
before any matching, so an invalid pattern raises even when an earlier part
of it could not match the given path.  Invalid ``path`` values (see above)
also raise ``ValueError``.

Returns ``True`` if the path matches, else ``False``.
"""


def glob_match(pattern, path):
    raise NotImplementedError
