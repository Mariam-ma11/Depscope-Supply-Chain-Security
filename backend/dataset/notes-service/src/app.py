import requests


def load(url: str) -> dict:
    """Read one note."""
    return requests.get(url, timeout=10).json()
