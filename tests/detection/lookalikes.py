def encode(token):
    jwt = token.serialize()
    return jwt.encode("utf-8")
