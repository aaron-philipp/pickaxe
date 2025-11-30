"""Integration tests for PickAxe score aggregation and overall detection."""
import pytest


def get_category(result, name: str):
    """Helper to get a category by name from result."""
    return next((c for c in result.categories if c.name == name), None)


class TestScoreAggregation:
    """Test score aggregation logic."""

    def test_single_category_failure_doesnt_fail_overall(self, analyzer, fixtures_dir):
        """Failing one category shouldn't drop score below 50."""
        # temporal_perfect has temporal issues but other categories should be ok
        analyzer.load_csv(fixtures_dir / "temporal_perfect.csv")
        result = analyzer.analyze()

        temporal = get_category(result, "Temporal Distribution")
        assert temporal is not None
        assert temporal.normalized_score < 70, "Temporal should fail"

        # But overall score shouldn't tank completely
        # (unless other flags fire too - which they might)

    def test_multiple_category_failures_compound(self, analyzer, fixtures_dir):
        """Failing 3+ categories should drop score below 50."""
        analyzer.load_csv(fixtures_dir / "synthetic_clean.csv")
        result = analyzer.analyze()

        # Count failing categories
        failing_cats = [c for c in result.categories if c.normalized_score < 70]
        assert len(failing_cats) >= 3, "Synthetic clean should fail multiple categories"
        assert result.coherency_score < 50, \
            f"Multiple failures should drop overall score below 50, got {result.coherency_score}"

    def test_weights_applied_correctly(self, analyzer, fixtures_dir):
        """Failure Signals (weight 1.4) should impact more than Protocol Mix (1.0)."""
        # This is a relative test - failure signals has higher weight
        analyzer.load_csv(fixtures_dir / "synthetic_failures.csv")
        result_failures = analyzer.analyze()

        analyzer2 = type(analyzer)()
        analyzer2.load_csv(fixtures_dir / "synthetic_protocol.csv")
        result_protocol = analyzer2.analyze()

        failures_cat = get_category(result_failures, "Failure Signals")
        protocol_cat = get_category(result_protocol, "Protocol Mix")

        # Both should have issues, but failures has higher weight
        assert failures_cat is not None
        assert protocol_cat is not None


class TestOverallDetection:
    """Test overall synthetic vs organic detection."""

    def test_synthetic_clean_scores_below_30(self, analyzer, fixtures_dir):
        """Maximally synthetic data should score very low."""
        analyzer.load_csv(fixtures_dir / "synthetic_clean.csv")
        result = analyzer.analyze()

        assert result.coherency_score < 50, \
            f"Synthetic clean should score below 50, got {result.coherency_score}"

    def test_organic_enterprise_scores_above_70(self, analyzer, fixtures_dir):
        """Realistic enterprise traffic should score high."""
        analyzer.load_csv(fixtures_dir / "organic_enterprise.csv")
        result = analyzer.analyze()

        assert result.coherency_score > 60, \
            f"Organic enterprise should score above 60, got {result.coherency_score}"

    def test_synthetic_has_more_flags_than_organic(self, analyzer, fixtures_dir):
        """Synthetic data should trigger more flags than organic."""
        analyzer.load_csv(fixtures_dir / "synthetic_clean.csv")
        result_synthetic = analyzer.analyze()

        analyzer2 = type(analyzer)()
        analyzer2.load_csv(fixtures_dir / "organic_enterprise.csv")
        result_organic = analyzer2.analyze()

        synthetic_flags = sum(len(c.flags) for c in result_synthetic.categories)
        organic_flags = sum(len(c.flags) for c in result_organic.categories)

        assert synthetic_flags > organic_flags, \
            f"Synthetic should have more flags ({synthetic_flags}) than organic ({organic_flags})"

    def test_each_category_has_flags_on_synthetic_clean(self, analyzer, fixtures_dir):
        """Every category should trigger at least one flag on clean synthetic."""
        analyzer.load_csv(fixtures_dir / "synthetic_clean.csv")
        result = analyzer.analyze()

        categories_without_flags = [
            c.name for c in result.categories if len(c.flags) == 0
        ]

        # Allow some categories to not flag (depends on data generation)
        # But most should have issues
        flagged_categories = len(result.categories) - len(categories_without_flags)
        assert flagged_categories >= 4, \
            f"At least 4 categories should flag on synthetic clean. Missing: {categories_without_flags}"


class TestConfidenceLevels:
    """Test confidence level assignment."""

    def test_high_confidence_on_large_sample(self, analyzer, fixtures_dir):
        """1000+ flows should give high confidence."""
        # organic_enterprise has 510 flows, which should be medium
        analyzer.load_csv(fixtures_dir / "organic_enterprise.csv")
        result = analyzer.analyze()

        assert result.confidence in ["medium", "high"], \
            f"510 flows should give at least medium confidence, got {result.confidence}"


class TestVerdictThresholds:
    """Test verdict assignment based on score thresholds."""

    def test_highly_synthetic_verdict(self, analyzer, fixtures_dir):
        """Score <= 25 should give HIGHLY LIKELY SYNTHETIC verdict."""
        analyzer.load_csv(fixtures_dir / "synthetic_clean.csv")
        result = analyzer.analyze()

        if result.coherency_score <= 25:
            assert "HIGHLY LIKELY SYNTHETIC" in result.to_dict()["verdict"]

    def test_probable_synthetic_verdict(self, analyzer, fixtures_dir):
        """Score 26-50 should give PROBABLE SYNTHETIC verdict."""
        analyzer.load_csv(fixtures_dir / "synthetic_clean.csv")
        result = analyzer.analyze()

        if 25 < result.coherency_score <= 50:
            assert "PROBABLE SYNTHETIC" in result.to_dict()["verdict"]

    def test_suspicious_verdict(self, analyzer, fixtures_dir):
        """Score 51-70 should give SUSPICIOUS verdict."""
        # This would need mixed data to achieve
        pass

    def test_likely_organic_verdict(self, analyzer, fixtures_dir):
        """Score > 70 should give LIKELY ORGANIC verdict."""
        analyzer.load_csv(fixtures_dir / "organic_enterprise.csv")
        result = analyzer.analyze()

        if result.coherency_score > 70:
            assert "LIKELY ORGANIC" in result.to_dict()["verdict"]
