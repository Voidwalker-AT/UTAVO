"""Tests for main module."""

import pytest
from fastapi.testclient import TestClient

from src.main import app


@pytest.fixture
def client():
    """Test client fixture."""
    return TestClient(app)


def test_read_root(client):
    """Test root endpoint."""
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {"message": "Hello, World!"}


def test_read_item(client):
    """Test item endpoint."""
    response = client.get("/items/42")
    assert response.status_code == 200
    assert response.json() == {"item_id": 42}
