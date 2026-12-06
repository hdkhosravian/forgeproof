def parse_csv_line(line):
    fields, cur, i, n, inq, fresh = [], [], 0, len(line), False, True
    while i < n:
        ch = line[i]
        if inq:
            if ch == '"':
                if i + 1 < n and line[i + 1] == '"':
                    cur.append('"'); i += 2; continue
                inq = False; i += 1
                if i < n and line[i] != ",":
                    raise ValueError("text after closing quote")
                continue
            cur.append(ch); i += 1
        else:
            if ch == ",":
                fields.append("".join(cur)); cur = []; fresh = True; i += 1; continue
            if ch == '"':
                if fresh and not cur:
                    inq = True; fresh = False; i += 1; continue
                raise ValueError("quote in unquoted field")
            cur.append(ch); fresh = False; i += 1
    if inq:
        raise ValueError("unterminated quote")
    fields.append("".join(cur))
    return fields
