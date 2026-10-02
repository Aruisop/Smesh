from sentinelmesh.security import bearer_token, token_matches


def test_bearer_token_requires_scheme_and_value():
    assert bearer_token(None) is None
    assert bearer_token("token") is None
    assert bearer_token("Basic token") is None
    assert bearer_token("Bearer ") is None
    assert bearer_token("Bearer expected-token") == "expected-token"


def test_token_match_is_exact():
    assert token_matches("expected-token", "expected-token")
    assert not token_matches("EXPECTED-TOKEN", "expected-token")
    assert not token_matches(None, "expected-token")
