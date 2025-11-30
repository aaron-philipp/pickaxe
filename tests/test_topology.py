"""Tests for Network Topology detection."""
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


class TestNetworkTopology:
    """Test network topology detection heuristics."""

    def test_sparse_ip_space_detected(self, analyzer, fixtures_dir):
        """< 10 IPs with > 100 flows should trigger Sparse IP Space flag."""
        analyzer.load_csv(fixtures_dir / "topology_sparse.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Network Topology", "Sparse IP Space"), \
            "Sparse IP space should be detected"

    def test_dense_ip_space_passes(self, analyzer, fixtures_dir):
        """Realistic IP count should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "topology_dense.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Network Topology", "Sparse IP Space"), \
            "Dense IP space should not trigger Sparse IP Space"

    def test_sequential_ips_detected(self, analyzer, fixtures_dir):
        """10.0.0.1, 10.0.0.2, 10.0.0.3... should trigger flag."""
        analyzer.load_csv(fixtures_dir / "topology_sequential.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Network Topology", "Sequential IP Addresses"), \
            "Sequential IPs should be detected"

    def test_scattered_ips_pass(self, analyzer, fixtures_dir):
        """Non-sequential IPs should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "topology_scattered.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Network Topology", "Sequential IP Addresses"), \
            "Scattered IPs should not trigger Sequential IP Addresses"

    def test_no_broadcast_detected(self, analyzer, fixtures_dir):
        """Missing .255 and 224.x should trigger No Broadcast/Multicast flag."""
        analyzer.load_csv(fixtures_dir / "topology_no_broadcast.csv")
        result = analyzer.analyze()

        assert has_flag(result, "Network Topology", "No Broadcast/Multicast"), \
            "No broadcast should be detected"

    def test_with_broadcast_passes(self, analyzer, fixtures_dir):
        """Having broadcast traffic should NOT trigger flag."""
        analyzer.load_csv(fixtures_dir / "topology_with_broadcast.csv")
        result = analyzer.analyze()

        assert not has_flag(result, "Network Topology", "No Broadcast/Multicast"), \
            "Broadcast present should not trigger No Broadcast/Multicast"

    def test_synthetic_topology_scores_low(self, analyzer, fixtures_dir):
        """Topology-specific synthetic data should score low in topology category."""
        analyzer.load_csv(fixtures_dir / "synthetic_topology.csv")
        result = analyzer.analyze()

        cat = get_category(result, "Network Topology")
        assert cat is not None
        assert cat.normalized_score < 80, \
            f"Topology synthetic should score low, got {cat.normalized_score}"
