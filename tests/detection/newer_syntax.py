"""Written for a newer Python than the one that may be reading it."""

import hashlib


def read(path):
    try:
        return open(path).read()
    except FileNotFoundError, PermissionError:
        return ""


def key(user):
    return hashlib.blake2b(str(user).encode(), person=b"example").hexdigest()  # expect: blake2b


def tag(data):
    return hashlib.sha3_256(data)  # expect: sha3-256
