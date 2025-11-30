"""Tests for Failure Signals detection."""
import pytest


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


class TestFailureSignals:
    """Test failure signals detection heuristics."""

    def test_no_failed_connections_detected(self, analyzer, fixtures_dir):
        """Zero zero-byte flows should trigger No Failed Connections flag."""
        analyzer.load_csv(fixtures_dir / "failures_none.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Failure Signals", "No Failed Connections"), \
            "No failed connections should be detected"

    def test_some_failures_pass(self, analyzer, fixtures_dir):
        """> 1% zero-byte flows should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "failures_realistic.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Failure Signals", "No Failed Connections"), \
            "Some failures should not trigger No Failed Connections"

    def test_no_single_packet_detected(self, analyzer, fixtures_dir):
        """Zero single-packet flows should trigger flag."""
        analyzer.load_csv(fixtures_dir / "failures_none.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Failure Signals", "No Single-Packet Flows"), \
            "No single-packet flows should be detected"

    def test_some_single_packet_passes(self, analyzer, fixtures_dir):
        """> 2% single-packet flows should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "failures_realistic.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Failure Signals", "No Single-Packet Flows"), \
            "Some single-packet flows should not trigger No Single-Packet Flows"

    def test_perfect_success_rate_detected(self, analyzer, fixtures_dir):
        """> 95% successful flows should trigger Perfect Success Rate flag."""
        analyzer.load_csv(fixtures_dir / "failures_none.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Failure Signals", "Perfect Success Rate"), \
            "Perfect success rate should be detected"

    def test_realistic_success_rate_passes(self, analyzer, fixtures_dir):
        """85-90% successful should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "failures_realistic.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Failure Signals", "Perfect Success Rate"), \
            "Realistic success rate should not trigger Perfect Success Rate"

    def test_synthetic_failures_scores_low(self, analyzer, fixtures_dir):
        """Failure-specific synthetic data should score low in failures category."""
        analyzer.load_csv(fixtures_dir / "synthetic_failures.csv")
        result = analyzer.analyze()

        cat = get_category(result, "Failure Signals")
        assert cat is not None
        assert cat.normalized_score < 50, \
            f"Failures synthetic should score very low, got {cat.normalized_score}"
