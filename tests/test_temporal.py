"""Tests for Temporal Distribution detection."""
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


class TestTemporalDistribution:
    """Test temporal distribution detection heuristics."""

    def test_perfect_intervals_detected(self, analyzer, fixtures_dir):
        """CV < 0.1 should trigger Perfect Intervals flag."""
        analyzer.load_csv(fixtures_dir / "temporal_perfect.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Temporal Distribution", "Perfect Intervals"), \
            "Perfect intervals should be detected"

    def test_jittery_intervals_pass(self, analyzer, fixtures_dir):
        """CV > 0.3 should NOT trigger Perfect Intervals flag."""
        analyzer.load_csv(fixtures_dir / "temporal_jittery.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Temporal Distribution", "Perfect Intervals"), \
            "Jittery intervals should not trigger Perfect Intervals"

    def test_even_distribution_detected(self, analyzer, fixtures_dir):
        """Bucket CV < 0.2 should trigger Even Distribution flag."""
        analyzer.load_csv(fixtures_dir / "temporal_even.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Temporal Distribution", "Even Distribution"), \
            "Even distribution should be detected"

    def test_bursty_distribution_passes(self, analyzer, fixtures_dir):
        """Bucket CV > 0.4 should NOT trigger Even Distribution flag."""
        analyzer.load_csv(fixtures_dir / "temporal_bursty.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Temporal Distribution", "Even Distribution"), \
            "Bursty distribution should not trigger Even Distribution"

    def test_no_diurnal_pattern_detected(self, analyzer, fixtures_dir):
        """Flat day/night ratio should trigger No Diurnal Pattern flag."""
        analyzer.load_csv(fixtures_dir / "temporal_no_diurnal.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Temporal Distribution", "No Diurnal Pattern"), \
            "No diurnal pattern should be detected"

    def test_diurnal_pattern_passes(self, analyzer, fixtures_dir):
        """Clear day/night difference should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "temporal_with_diurnal.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Temporal Distribution", "No Diurnal Pattern"), \
            "Diurnal pattern should not trigger No Diurnal Pattern"

    def test_synthetic_temporal_scores_low(self, analyzer, fixtures_dir):
        """Temporal-specific synthetic data should score low in temporal category."""
        analyzer.load_csv(fixtures_dir / "synthetic_temporal.csv")
        result = analyzer.analyze()

        cat = get_category(result, "Temporal Distribution")
        assert cat is not None
        assert cat.normalized_score < 70, \
            f"Temporal synthetic should score low, got {cat.normalized_score}"
