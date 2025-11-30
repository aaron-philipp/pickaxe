"""Tests for Protocol Mix detection."""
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


class TestProtocolMix:
    """Test protocol mix detection heuristics."""

    def test_no_icmp_detected(self, analyzer, fixtures_dir):
        """Zero ICMP flows should trigger No ICMP Traffic flag."""
        analyzer.load_csv(fixtures_dir / "protocol_no_icmp.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Protocol Mix", "No ICMP Traffic"), \
            "No ICMP traffic should be detected"

    def test_icmp_present_passes(self, analyzer, fixtures_dir):
        """Having ICMP should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "protocol_with_icmp.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Protocol Mix", "No ICMP Traffic"), \
            "ICMP present should not trigger No ICMP Traffic"

    def test_unusual_tcp_ratio_detected(self, analyzer, fixtures_dir):
        """99% TCP or 40% TCP should trigger Unusual TCP/UDP Ratio flag."""
        analyzer.load_csv(fixtures_dir / "protocol_extreme_ratio.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Protocol Mix", "Unusual TCP/UDP Ratio"), \
            "Extreme TCP ratio should be detected"

    def test_normal_tcp_ratio_passes(self, analyzer, fixtures_dir):
        """~80% TCP should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "protocol_normal.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Protocol Mix", "Unusual TCP/UDP Ratio"), \
            "Normal TCP ratio should not trigger Unusual TCP/UDP Ratio"

    def test_single_protocol_detected(self, analyzer, fixtures_dir):
        """Only TCP should trigger Single Protocol flag."""
        analyzer.load_csv(fixtures_dir / "protocol_tcp_only.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Protocol Mix", "Single Protocol"), \
            "Single protocol should be detected"

    def test_synthetic_protocol_scores_low(self, analyzer, fixtures_dir):
        """Protocol-specific synthetic data should score low in protocol category."""
        analyzer.load_csv(fixtures_dir / "synthetic_protocol.csv")
        result = analyzer.analyze()

        cat = get_category(result, "Protocol Mix")
        assert cat is not None
        assert cat.normalized_score < 80, \
            f"Protocol synthetic should score low, got {cat.normalized_score}"
