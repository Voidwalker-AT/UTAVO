"""Owned fixture: passing tests (must yield verdict=passed, green)."""


def test_addition_passes() -> None:
    assert 2 + 2 == 4


def test_string_normalization_passes() -> None:
    assert "utavo".upper() == "UTAVO"
