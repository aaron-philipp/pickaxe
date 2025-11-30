"""Tests for Port Diversity detection."""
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


class TestPortDiversity:
    """Test port diversity detection heuristics."""

    def test_common_ports_only_detected(self, analyzer, fixtures_dir):
        """Only 80/443/22/3389 should trigger Only Common Ports flag."""
        analyzer.load_csv(fixtures_dir / "ports_common_only.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Port Diversity", "Only Common Ports"), \
            "Only common ports should be detected"

    def test_diverse_ports_pass(self, analyzer, fixtures_dir):
        """Long-tail port distribution should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "ports_diverse.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Port Diversity", "Only Common Ports"), \
            "Diverse ports should not trigger Only Common Ports"

    def test_missing_background_ports_detected(self, analyzer, fixtures_dir):
        """No DNS/NTP/SNMP should trigger Missing Background Ports flag."""
        analyzer.load_csv(fixtures_dir / "ports_no_background.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Port Diversity", "Missing Background Ports"), \
            "Missing background ports should be detected"

    def test_background_ports_present_passes(self, analyzer, fixtures_dir):
        """Having DNS(53), NTP(123) should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "ports_with_background.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Port Diversity", "Missing Background Ports"), \
            "Background ports present should not trigger Missing Background Ports"

    def test_sequential_ephemeral_detected(self, analyzer, fixtures_dir):
        """Source ports 50000,50001,50002... should trigger flag."""
        analyzer.load_csv(fixtures_dir / "ports_sequential.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Port Diversity", "Sequential Ephemeral Ports"), \
            "Sequential ephemeral ports should be detected"

    def test_random_ephemeral_passes(self, analyzer, fixtures_dir):
        """Randomized source ports should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "ports_random.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Port Diversity", "Sequential Ephemeral Ports"), \
            "Random ephemeral ports should not trigger Sequential Ephemeral Ports"

    def test_synthetic_ports_scores_low(self, analyzer, fixtures_dir):
        """Port-specific synthetic data should score low in port category."""
        analyzer.load_csv(fixtures_dir / "synthetic_ports.csv")
        result = analyzer.analyze()

        cat = get_category(result, "Port Diversity")
        assert cat is not None
        assert cat.normalized_score < 70, \
            f"Port synthetic should score low, got {cat.normalized_score}"
