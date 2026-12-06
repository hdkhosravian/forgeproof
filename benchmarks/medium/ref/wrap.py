import re


def wrap_text(text, width):
    if width < 1:
        raise ValueError("width")
    paras = []
    for block in re.split(r"\n[ \t]*\n", text):
        words = [w for w in re.split(r"[ \t\n]+", block) if w]
        if not words:
            continue
        lines, cur = [], ""
        for w in words:
            if not cur:
                cur = w
            elif len(cur) + 1 + len(w) <= width:
                cur += " " + w
            else:
                lines.append(cur)
                cur = w
        lines.append(cur)
        paras.append("\n".join(lines))
    return "\n\n".join(paras)
