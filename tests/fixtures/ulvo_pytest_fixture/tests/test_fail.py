"""Owned fixture: deliberate assertion failure (must yield verdict=failed, NOT green)."""


def test_passing_control() -> None:
    assert True


def test_deliberate_assertion_failure() -> None:
    expected = "UTAVO"
    actual = "ProofStack"
    assert actual == expected, "Deliberate mismatch to verify failure verdict"
