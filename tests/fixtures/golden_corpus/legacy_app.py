import hashlib

# Golden regression fixture for pqcheck analyzer
def legacy_digest(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()

def non_crypto_cache_key(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()  # pqcheck: ignore
