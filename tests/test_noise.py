"""Tests for Background Noise detection."""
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


class TestBackgroundNoise:
    """Test background noise detection heuristics."""

    def test_no_smb_detected(self, analyzer, fixtures_dir):
        """No port 445/139 should trigger No SMB Traffic flag."""
        analyzer.load_csv(fixtures_dir / "noise_no_smb.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Background Noise", "No SMB Traffic"), \
            "No SMB traffic should be detected"

    def test_smb_present_passes(self, analyzer, fixtures_dir):
        """Having SMB traffic should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "noise_with_smb.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Background Noise", "No SMB Traffic"), \
            "SMB present should not trigger No SMB Traffic"

    def test_no_dns_detected(self, analyzer, fixtures_dir):
        """No port 53 should trigger No DNS Traffic flag."""
        analyzer.load_csv(fixtures_dir / "noise_no_dns.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Background Noise", "No DNS Traffic"), \
            "No DNS traffic should be detected"

    def test_dns_present_passes(self, analyzer, fixtures_dir):
        """Having DNS traffic should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "noise_with_dns.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Background Noise", "No DNS Traffic"), \
            "DNS present should not trigger No DNS Traffic"

    def test_synthetic_noise_scores_low(self, analyzer, fixtures_dir):
        """Noise-specific synthetic data should score low in noise category."""
        analyzer.load_csv(fixtures_dir / "synthetic_noise.csv")
        result = analyzer.analyze()

        cat = get_category(result, "Background Noise")
        assert cat is not None
        assert cat.normalized_score < 90, \
            f"Noise synthetic should score low, got {cat.normalized_score}"
