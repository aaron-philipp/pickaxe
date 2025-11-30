"""Threshold boundary tests for PickAxe heuristics.

These tests verify exact threshold boundaries to ensure they're correctly calibrated.
"""
import pytest
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from io import StringIO

from pickaxe.analyzer import NetFlowAnalyzer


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


def create_analyzer_with_data(flows: list[dict]) -> NetFlowAnalyzer:
    """Create an analyzer with pre-loaded data."""
    analyzer = NetFlowAnalyzer()

    # Create DataFrame directly
    df = pd.DataFrame(flows)
    df['timestamp'] = pd.to_datetime(df['timestamp'], format='ISO8601')
    df = df.sort_values('timestamp')
    analyzer.df = df
    analyzer.flow_count = len(df)

    return analyzer


def make_flow(
    src_ip="10.0.0.1",
    dst_ip="10.0.0.2",
    src_port=50000,
    dst_port=443,
    protocol="TCP",
    bytes_=1000,
    packets=10,
    timestamp=None,
):
    """Create a single flow dict."""
    if timestamp is None:
        timestamp = datetime.now()
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "bytes": bytes_,
        "packets": packets,
        "timestamp": timestamp.isoformat(),
    }


class TestTemporalThresholds:
    """Test temporal distribution thresholds."""

    def test_cv_threshold_below_triggers(self):
        """CV of 0.09 should trigger Perfect Intervals flag."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        # Create flows with exactly regular intervals (CV ~0)
        for i in range(100):
            # No jitter - exactly 1 second intervals
            timestamp = base_time + timedelta(seconds=i)
            flows.append(make_flow(
                src_ip=f"10.0.0.{i % 50 + 1}",
                dst_ip=f"10.0.1.{i % 10 + 1}",
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert has_flag(result, "Temporal Distribution", "Perfect Intervals"), \
            "CV ~0 (perfect intervals) should trigger Perfect Intervals"

    def test_cv_threshold_above_passes(self):
        """CV of 0.4 should NOT trigger Perfect Intervals flag."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        # Create flows with high jitter (CV ~0.4)
        current = base_time
        for i in range(100):
            jitter = np.random.uniform(0.5, 1.5)  # High variance
            current = current + timedelta(seconds=jitter)
            flows.append(make_flow(
                src_ip=f"10.0.0.{i % 50 + 1}",
                dst_ip=f"10.0.1.{i % 10 + 1}",
                timestamp=current,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert not has_flag(result, "Temporal Distribution", "Perfect Intervals"), \
            "CV > 0.3 should NOT trigger Perfect Intervals"


class TestPortThresholds:
    """Test port diversity thresholds."""

    def test_background_port_threshold_one_triggers(self):
        """1 background port should trigger Missing Background Ports."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        # Only one background port (53 - DNS)
        ports = [80, 443, 22, 53]  # Only 53 is in BACKGROUND_PORTS

        for i in range(200):
            timestamp = base_time + timedelta(seconds=i)
            flows.append(make_flow(
                src_ip=f"10.0.0.{i % 50 + 1}",
                dst_ip=f"10.0.1.{i % 10 + 1}",
                dst_port=ports[i % len(ports)],
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert has_flag(result, "Port Diversity", "Missing Background Ports"), \
            "Only 1 background port should trigger Missing Background Ports"

    def test_background_port_threshold_two_passes(self):
        """2+ background ports should NOT trigger Missing Background Ports."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        # Two background ports (53 - DNS, 123 - NTP)
        ports = [80, 443, 53, 123]

        for i in range(200):
            timestamp = base_time + timedelta(seconds=i)
            flows.append(make_flow(
                src_ip=f"10.0.0.{i % 50 + 1}",
                dst_ip=f"10.0.1.{i % 10 + 1}",
                dst_port=ports[i % len(ports)],
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert not has_flag(result, "Port Diversity", "Missing Background Ports"), \
            "2+ background ports should NOT trigger Missing Background Ports"


class TestProtocolThresholds:
    """Test protocol mix thresholds."""

    def test_tcp_ratio_96_triggers(self):
        """96% TCP should trigger Unusual TCP/UDP Ratio."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        for i in range(500):
            timestamp = base_time + timedelta(seconds=i)
            # 96% TCP, 4% UDP
            protocol = "TCP" if i % 25 != 0 else "UDP"
            flows.append(make_flow(
                src_ip=f"10.0.0.{i % 50 + 1}",
                dst_ip=f"10.0.1.{i % 10 + 1}",
                protocol=protocol,
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert has_flag(result, "Protocol Mix", "Unusual TCP/UDP Ratio"), \
            "96% TCP should trigger Unusual TCP/UDP Ratio"

    def test_tcp_ratio_85_passes(self):
        """85% TCP should NOT trigger Unusual TCP/UDP Ratio."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        for i in range(500):
            timestamp = base_time + timedelta(seconds=i)
            # ~85% TCP, ~15% UDP
            protocol = "TCP" if i % 7 != 0 else "UDP"
            flows.append(make_flow(
                src_ip=f"10.0.0.{i % 50 + 1}",
                dst_ip=f"10.0.1.{i % 10 + 1}",
                protocol=protocol,
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert not has_flag(result, "Protocol Mix", "Unusual TCP/UDP Ratio"), \
            "85% TCP should NOT trigger Unusual TCP/UDP Ratio"


class TestSymmetryThresholds:
    """Test flow symmetry thresholds."""

    def test_byte_cv_below_triggers(self):
        """Byte CV < 0.3 should trigger Uniform Packet Sizes."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        for i in range(200):
            timestamp = base_time + timedelta(seconds=i)
            # Very uniform bytes (CV ~0.1)
            bytes_ = 1000 + np.random.randint(-50, 50)
            flows.append(make_flow(
                src_ip=f"10.0.0.{i % 50 + 1}",
                dst_ip=f"10.0.1.{i % 10 + 1}",
                bytes_=bytes_,
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert has_flag(result, "Flow Symmetry", "Uniform Packet Sizes"), \
            "Byte CV < 0.3 should trigger Uniform Packet Sizes"

    def test_byte_cv_above_passes(self):
        """Byte CV > 0.5 should NOT trigger Uniform Packet Sizes."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        for i in range(200):
            timestamp = base_time + timedelta(seconds=i)
            # High variance bytes (CV > 1.0)
            bytes_ = np.random.choice([50, 500, 5000, 50000])
            flows.append(make_flow(
                src_ip=f"10.0.0.{i % 50 + 1}",
                dst_ip=f"10.0.1.{i % 10 + 1}",
                bytes_=int(bytes_),
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert not has_flag(result, "Flow Symmetry", "Uniform Packet Sizes"), \
            "Byte CV > 0.5 should NOT trigger Uniform Packet Sizes"


class TestTopologyThresholds:
    """Test network topology thresholds."""

    def test_sparse_ip_9_triggers(self):
        """9 IPs with 200 flows should trigger Sparse IP Space."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        # Only 9 unique IPs
        ips = [f"10.0.0.{i}" for i in range(1, 10)]

        for i in range(200):
            timestamp = base_time + timedelta(seconds=i)
            flows.append(make_flow(
                src_ip=ips[i % len(ips)],
                dst_ip=ips[(i + 1) % len(ips)],
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert has_flag(result, "Network Topology", "Sparse IP Space"), \
            "9 IPs with 200 flows should trigger Sparse IP Space"

    def test_sparse_ip_15_passes(self):
        """15 IPs with 200 flows should NOT trigger Sparse IP Space."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        # 15 unique IPs
        ips = [f"10.0.0.{i}" for i in range(1, 16)]

        for i in range(200):
            timestamp = base_time + timedelta(seconds=i)
            flows.append(make_flow(
                src_ip=ips[i % len(ips)],
                dst_ip=ips[(i + 5) % len(ips)],
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert not has_flag(result, "Network Topology", "Sparse IP Space"), \
            "15 IPs with 200 flows should NOT trigger Sparse IP Space"


class TestFailureThresholds:
    """Test failure signals thresholds."""

    def test_zero_byte_ratio_below_triggers(self):
        """< 1% zero-byte flows should trigger No Failed Connections."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        for i in range(200):
            timestamp = base_time + timedelta(seconds=i)
            # All flows have bytes (0% failure)
            flows.append(make_flow(
                src_ip=f"10.0.0.{i % 50 + 1}",
                dst_ip=f"10.0.1.{i % 10 + 1}",
                bytes_=1000,
                packets=10,
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert has_flag(result, "Failure Signals", "No Failed Connections"), \
            "0% zero-byte flows should trigger No Failed Connections"

    def test_zero_byte_ratio_above_passes(self):
        """> 1% zero-byte flows should NOT trigger No Failed Connections."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        for i in range(200):
            timestamp = base_time + timedelta(seconds=i)
            # 5% of flows have zero bytes
            bytes_ = 0 if i % 20 == 0 else 1000
            flows.append(make_flow(
                src_ip=f"10.0.0.{i % 50 + 1}",
                dst_ip=f"10.0.1.{i % 10 + 1}",
                bytes_=bytes_,
                packets=1 if bytes_ == 0 else 10,
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert not has_flag(result, "Failure Signals", "No Failed Connections"), \
            "5% zero-byte flows should NOT trigger No Failed Connections"

    def test_success_rate_above_triggers(self):
        """> 95% successful flows should trigger Perfect Success Rate."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        for i in range(200):
            timestamp = base_time + timedelta(seconds=i)
            # 98% successful (bytes > 100, packets > 2)
            if i % 50 == 0:
                bytes_, packets = 50, 1  # Failure
            else:
                bytes_, packets = 1000, 10  # Success
            flows.append(make_flow(
                src_ip=f"10.0.0.{i % 50 + 1}",
                dst_ip=f"10.0.1.{i % 10 + 1}",
                bytes_=bytes_,
                packets=packets,
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert has_flag(result, "Failure Signals", "Perfect Success Rate"), \
            "> 95% success should trigger Perfect Success Rate"

    def test_success_rate_below_passes(self):
        """< 95% successful flows should NOT trigger Perfect Success Rate."""
        base_time = datetime(2024, 1, 15, 10, 0, 0)
        flows = []

        for i in range(200):
            timestamp = base_time + timedelta(seconds=i)
            # ~85% successful
            if i % 7 == 0:
                bytes_, packets = 50, 1  # Failure
            else:
                bytes_, packets = 1000, 10  # Success
            flows.append(make_flow(
                src_ip=f"10.0.0.{i % 50 + 1}",
                dst_ip=f"10.0.1.{i % 10 + 1}",
                bytes_=bytes_,
                packets=packets,
                timestamp=timestamp,
            ))

        analyzer = create_analyzer_with_data(flows)
        result = analyzer.analyze()

        assert not has_flag(result, "Failure Signals", "Perfect Success Rate"), \
            "~85% success should NOT trigger Perfect Success Rate"
