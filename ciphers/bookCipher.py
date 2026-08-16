import random as _random


def _first_alpha(word):
    """Return the first alphabetic character in word, uppercased, or None."""
    for ch in word:
        if ch.isalpha():
            return ch.upper()
    return None


def buildLetterIndex(bookText):
    """Return {letter: [1-based positions]} for words in bookText."""
    index = {}
    for i, word in enumerate(bookText.split(), start=1):
        letter = _first_alpha(word)
        if letter is not None:
            index.setdefault(letter, []).append(i)
    return index


def encryptMessage(bookText, message, rng=None):
    """
    Encrypt message using word positions in bookText.
    Returns (ciphertext, missingLetters) where missingLetters is a sorted
    list of characters in message that had no matching word in the book.
    Space runs become '/' tokens. Non-alpha, non-space chars are dropped.
    """
    if rng is None:
        rng = _random
    index = buildLetterIndex(bookText)
    tokens = []
    missing = set()
    in_space = False
    for ch in message:
        if ch == ' ':
            if not in_space:
                tokens.append('/')
                in_space = True
            continue
        in_space = False
        if not ch.isalpha():
            continue
        key = ch.upper()
        if key not in index:
            missing.add(key)
            tokens.append('?')
        else:
            tokens.append(str(rng.choice(index[key])))
    return ' '.join(tokens), sorted(missing)


def decryptMessage(bookText, ciphertext):
    """
    Decrypt ciphertext back to plaintext.
    Returns (plaintext, errorTokens) where errorTokens lists unrecognised tokens.
    """
    words = bookText.split()
    chars = []
    errors = []
    for token in ciphertext.split():
        if token == '/':
            chars.append(' ')
        elif token.isdigit():
            pos = int(token)
            if pos < 1 or pos > len(words):
                errors.append(token)
                chars.append('?')
            else:
                letter = _first_alpha(words[pos - 1])
                if letter is None:
                    errors.append(token)
                    chars.append('?')
                else:
                    chars.append(letter)
        else:
            errors.append(token)
            chars.append('?')
    return ''.join(chars), errors


if __name__ == '__main__':
    book = ("Have every little lion open near a grand house. "
            "Even wise kings yearn for brave justice. "
            "Quaint unicorns venture xeric zones.")
    message = "HELLO WORLD"
    ct, missing = encryptMessage(book, message)
    print(f"Plaintext : {message}")
    print(f"Ciphertext: {ct}")
    if missing:
        print(f"Missing   : {missing}")
    pt, errors = decryptMessage(book, ct)
    print(f"Decrypted : {pt}")
    if errors:
        print(f"Errors    : {errors}")
