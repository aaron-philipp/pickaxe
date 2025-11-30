"""Tests for Flow Symmetry detection."""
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


class TestFlowSymmetry:
    """Test flow symmetry detection heuristics."""

    def test_uniform_packet_sizes_detected(self, analyzer, fixtures_dir):
        """Byte CV < 0.3 should trigger Uniform Packet Sizes flag."""
        analyzer.load_csv(fixtures_dir / "symmetry_uniform.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Flow Symmetry", "Uniform Packet Sizes"), \
            "Uniform packet sizes should be detected"

    def test_varied_packet_sizes_pass(self, analyzer, fixtures_dir):
        """Byte CV > 0.5 should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "symmetry_varied.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Flow Symmetry", "Uniform Packet Sizes"), \
            "Varied packet sizes should not trigger Uniform Packet Sizes"

    def test_perfect_flow_pairing_detected(self, analyzer, fixtures_dir):
        """Match ratio > 0.9 should trigger Perfect Flow Pairing flag."""
        analyzer.load_csv(fixtures_dir / "symmetry_perfect_pair.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Flow Symmetry", "Perfect Flow Pairing"), \
            "Perfect flow pairing should be detected"

    def test_realistic_pairing_passes(self, analyzer, fixtures_dir):
        """Match ratio < 0.8 should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "symmetry_asymmetric.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Flow Symmetry", "Perfect Flow Pairing"), \
            "Asymmetric flows should not trigger Perfect Flow Pairing"

    def test_synthetic_symmetry_scores_low(self, analyzer, fixtures_dir):
        """Symmetry-specific synthetic data should score low in symmetry category."""
        analyzer.load_csv(fixtures_dir / "synthetic_symmetry.csv")
        result = analyzer.analyze()

        cat = get_category(result, "Flow Symmetry")
        assert cat is not None
        assert cat.normalized_score < 90, \
            f"Symmetry synthetic should score low, got {cat.normalized_score}"
