"""Shared pytest fixtures for PickAxe tests."""
import pytest
from pathlib import Path

from pickaxe.analyzer import NetFlowAnalyzer


@pytest.fixture
def analyzer():
    """Create a fresh analyzer instance."""
    return NetFlowAnalyzer()


@pytest.fixture
def fixtures_dir():
    """Get the fixtures directory path."""
    return Path(__file__).parent / "fixtures"


@pytest.fixture
def samples_dir():
    """Get the original samples directory path."""
    return Path(__file__).parent.parent / "samples"


def get_category(result, name: str):
    """Helper to get a category by name from result."""
    return next((c for c in result.categories if c.name == name), None)


def get_flag_names(category) -> list[str]:
    """Helper to get list of flag names from a category."""
    return [f.name for f in category.flags] if category else []


def has_flag(result, category_name: str, flag_name: str) -> bool:
    """Check if a specific flag is present in a category."""
    cat = get_category(result, category_name)
    return flag_name in get_flag_names(cat)
