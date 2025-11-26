"""Tests for the PickAxe analyzer."""
import pytest
from pathlib import Path

from pickaxe.analyzer import NetFlowAnalyzer, AnalysisResult


@pytest.fixture
def analyzer():
    """Create a fresh analyzer instance."""
    return NetFlowAnalyzer()


@pytest.fixture
def samples_dir():
    """Get the samples directory path."""
    return Path(__file__).parent.parent / "samples"


class TestSyntheticDetection:
    """Test detection of synthetic traffic."""

    def test_synthetic_sample_scores_low(self, analyzer, samples_dir):
        """Synthetic sample should score below 50 (low coherency)."""
        analyzer.load_csv(samples_dir / "synthetic_netflow.csv")
        result = analyzer.analyze()

        assert result.coherency_score < 50
        assert result.confidence in ["medium", "high"]

    def test_organic_sample_scores_high(self, analyzer, samples_dir):
        """Organic sample should score above 70 (high coherency)."""
        analyzer.load_csv(samples_dir / "organic_netflow.csv")
        result = analyzer.analyze()

        assert result.coherency_score > 70
        assert result.confidence in ["medium", "high"]


class TestTemporalDistribution:
    """Test temporal distribution detection."""

    def test_perfect_intervals_detected(self, analyzer, samples_dir):
        """Synthetic data should trigger perfect intervals flag."""
        analyzer.load_csv(samples_dir / "synthetic_netflow.csv")
        result = analyzer.analyze()

        temporal_cat = next(c for c in result.categories if c.name == "Temporal Distribution")
        flag_names = [f.name for f in temporal_cat.flags]

        assert "Perfect Intervals" in flag_names


class TestPortDiversity:
    """Test port diversity detection."""

    def test_only_common_ports_detected(self, analyzer, samples_dir):
        """Synthetic data should trigger only common ports flag."""
        analyzer.load_csv(samples_dir / "synthetic_netflow.csv")
        result = analyzer.analyze()

        port_cat = next(c for c in result.categories if c.name == "Port Diversity")
        flag_names = [f.name for f in port_cat.flags]

        assert "Only Common Ports" in flag_names


class TestResultFormat:
    """Test result formatting."""

    def test_to_dict_format(self, analyzer, samples_dir):
        """Result should serialize to expected dict format."""
        analyzer.load_csv(samples_dir / "synthetic_netflow.csv")
        result = analyzer.analyze()

        d = result.to_dict()

        assert "coherency_score" in d
        assert "confidence" in d
        assert "verdict" in d
        assert "categories" in d
        assert "summary" in d

        assert isinstance(d["coherency_score"], float)
        assert d["confidence"] in ["low", "medium", "high"]

    def test_verdict_thresholds(self):
        """Test verdict based on score thresholds."""
        result = AnalysisResult(coherency_score=20, confidence="high")
        assert "HIGHLY LIKELY SYNTHETIC" in result.to_dict()["verdict"]

        result = AnalysisResult(coherency_score=40, confidence="high")
        assert "PROBABLE SYNTHETIC" in result.to_dict()["verdict"]

        result = AnalysisResult(coherency_score=60, confidence="high")
        assert "SUSPICIOUS" in result.to_dict()["verdict"]

        result = AnalysisResult(coherency_score=80, confidence="high")
        assert "LIKELY ORGANIC" in result.to_dict()["verdict"]


class TestEdgeCases:
    """Test edge cases and error handling."""

    def test_missing_columns_raises(self, analyzer, tmp_path):
        """Missing columns should raise ValueError."""
        csv_content = "src_ip,dst_ip\n10.0.0.1,10.0.0.2\n"
        csv_file = tmp_path / "bad.csv"
        csv_file.write_text(csv_content)

        with pytest.raises(ValueError, match="Missing required columns"):
            analyzer.load_csv(csv_file)

    def test_empty_analyzer_raises(self, analyzer):
        """Analyzing without data should raise ValueError."""
        with pytest.raises(ValueError, match="No data loaded"):
            analyzer.analyze()
