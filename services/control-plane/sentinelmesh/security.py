"""Small authentication primitives kept independent for direct testing."""

from hmac import compare_digest


def bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, separator, token = authorization.partition(" ")
    if not separator or scheme.lower() != "bearer" or not token:
        return None
    return token


def token_matches(candidate: str | None, expected: str) -> bool:
    return candidate is not None and compare_digest(candidate, expected)
