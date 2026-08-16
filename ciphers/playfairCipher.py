LETTERS = 'ABCDEFGHIKLMNOPQRSTUVWXYZ'  # J excluded (merged with I)


def _dedup(s):
    seen = set()
    out = []
    for c in s:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return ''.join(out)


def buildSquare(key):
    clean = _dedup(
        c if c != 'J' else 'I'
        for c in key.upper()
        if c.isalpha()
    )
    remaining = [c for c in LETTERS if c not in clean]
    combined = clean + ''.join(remaining)
    return [list(combined[i*5:(i+1)*5]) for i in range(5)]


def _pos_map(square):
    pos = {}
    for r, row in enumerate(square):
        for c, letter in enumerate(row):
            pos[letter] = (r, c)
    return pos


def _clean(message):
    return ''.join(
        ('I' if c == 'J' else c)
        for c in message.upper()
        if c.isalpha()
    )


def _make_digraphs(text):
    pairs = []
    i = 0
    while i < len(text):
        a = text[i]
        if i + 1 == len(text):
            filler = 'Q' if a == 'X' else 'X'
            pairs.append((a, filler))
            i += 1
        else:
            b = text[i + 1]
            if a == b:
                filler = 'Q' if a == 'X' else 'X'
                pairs.append((a, filler))
                i += 1
            else:
                pairs.append((a, b))
                i += 2
    return pairs


def _translate_pair(a, b, pos, square, direction):
    ra, ca = pos[a]
    rb, cb = pos[b]
    if ra == rb:
        return (square[ra][(ca + direction) % 5],
                square[rb][(cb + direction) % 5])
    elif ca == cb:
        return (square[(ra + direction) % 5][ca],
                square[(rb + direction) % 5][cb])
    else:
        return (square[ra][cb], square[rb][ca])


def encryptMessage(key, message):
    square = buildSquare(key)
    pos = _pos_map(square)
    pairs = _make_digraphs(_clean(message))
    out = []
    for a, b in pairs:
        ea, eb = _translate_pair(a, b, pos, square, +1)
        out.append(ea + eb)
    return ' '.join(out)


def decryptMessage(key, message):
    square = buildSquare(key)
    pos = _pos_map(square)
    clean = _clean(message)
    pairs = [(clean[i], clean[i+1]) for i in range(0, len(clean) - 1, 2)]
    out = []
    for a, b in pairs:
        da, db = _translate_pair(a, b, pos, square, -1)
        out.append(da + db)
    return ' '.join(out)
