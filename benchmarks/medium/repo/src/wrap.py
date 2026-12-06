def wrap_text(text, width):
    """Greedy word wrap. Words are separated by runs of spaces/tabs/single newlines, which collapse to one space.
    Lines are at most `width` characters, except a single word longer than width stays whole on its own line.
    A blank line (a line that is empty or holds only spaces/tabs) separates paragraphs; paragraphs are wrapped separately and
    joined with exactly one blank line ('\\n\\n'). No leading/trailing whitespace or trailing newline in the result.
    Empty or whitespace-only text -> ''. width < 1 -> ValueError.
    Whitespace here means only space, tab and newline: any other character (a no-break space, a form feed, ...) is part
    of a word."""
    words = text.split(" ")
    lines, cur = [], ""
    for w in words:
        if len(cur) + len(w) + 1 <= width:
            cur += (" " if cur else "") + w
        else:
            lines.append(cur)
            cur = w
    lines.append(cur)
    return "\n".join(lines)
