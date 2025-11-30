"""Fixture generator for PickAxe test data.

Generates controlled test data to verify each heuristic fires correctly.
"""
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path


def generate_base_flow(
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
    src_port: int = 50000,
    dst_port: int = 443,
    protocol: str = "TCP",
    bytes_: int = 1000,
    packets: int = 10,
    timestamp: datetime = None,
) -> dict:
    """Generate a single flow record."""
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


def write_flows(flows: list[dict], path: Path) -> None:
    """Write flows to CSV file."""
    fieldnames = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol", "bytes", "packets", "timestamp"]
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(flows)


# =============================================================================
# TEMPORAL DISTRIBUTION FIXTURES
# =============================================================================

def generate_perfect_intervals(n_flows: int = 500, interval_seconds: float = 1.0) -> list[dict]:
    """Generate flows with exactly regular intervals (should trigger Perfect Intervals)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i * interval_seconds)
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=50000 + random.randint(0, 10000),
            dst_port=random.choice([80, 443, 22, 3389]),
            timestamp=timestamp,
        ))
    return flows


def generate_jittery_intervals(n_flows: int = 500, jitter_pct: float = 0.5) -> list[dict]:
    """Generate flows with realistic timing jitter (should NOT trigger Perfect Intervals)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)
    current_time = base_time

    for i in range(n_flows):
        # Add jitter: base interval is 1 second, but vary by ±50%
        interval = 1.0 * (1 + random.uniform(-jitter_pct, jitter_pct))
        current_time += timedelta(seconds=max(0.1, interval))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=50000 + random.randint(0, 10000),
            dst_port=random.choice([80, 443, 22, 3389, 8080, 8443]),
            timestamp=current_time,
        ))
    return flows


def generate_even_distribution(n_flows: int = 500) -> list[dict]:
    """Generate flows evenly spread across time (should trigger Even Distribution)."""
    flows = []
    base_time = datetime(2024, 1, 15, 0, 0, 0)
    total_seconds = 86400  # 24 hours

    for i in range(n_flows):
        # Exactly even spread
        offset = (total_seconds / n_flows) * i
        timestamp = base_time + timedelta(seconds=offset)
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=50000 + random.randint(0, 10000),
            dst_port=random.choice([80, 443]),
            timestamp=timestamp,
        ))
    return flows


def generate_bursty_distribution(n_flows: int = 500) -> list[dict]:
    """Generate flows with bursty patterns (should NOT trigger Even Distribution)."""
    flows = []
    base_time = datetime(2024, 1, 15, 0, 0, 0)

    # Create 5 bursts of activity
    burst_starts = [0, 3600*4, 3600*9, 3600*14, 3600*20]  # Hours: 0, 4, 9, 14, 20
    flows_per_burst = n_flows // len(burst_starts)

    for burst_start in burst_starts:
        for i in range(flows_per_burst):
            # Bursts are ~30 minutes with high activity
            offset = burst_start + random.uniform(0, 1800)
            timestamp = base_time + timedelta(seconds=offset)
            flows.append(generate_base_flow(
                src_ip=f"10.0.0.{1 + i % 50}",
                dst_ip=f"10.0.1.{1 + i % 10}",
                src_port=50000 + random.randint(0, 10000),
                dst_port=random.choice([80, 443, 22]),
                timestamp=timestamp,
            ))

    return sorted(flows, key=lambda f: f["timestamp"])


def generate_no_diurnal(n_flows: int = 500) -> list[dict]:
    """Generate 24hr data with no business hours pattern (should trigger No Diurnal Pattern)."""
    flows = []
    base_time = datetime(2024, 1, 15, 0, 0, 0)

    for i in range(n_flows):
        # Completely random time throughout 24 hours - equal at all hours
        hour = i % 24
        minute = random.randint(0, 59)
        second = random.randint(0, 59)
        timestamp = base_time.replace(hour=hour, minute=minute, second=second)
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=50000 + random.randint(0, 10000),
            dst_port=random.choice([80, 443]),
            timestamp=timestamp,
        ))
    return sorted(flows, key=lambda f: f["timestamp"])


def generate_with_diurnal(n_flows: int = 500) -> list[dict]:
    """Generate data with clear day/night pattern (should NOT trigger No Diurnal Pattern)."""
    flows = []
    base_time = datetime(2024, 1, 15, 0, 0, 0)

    for i in range(n_flows):
        # 70% of traffic during business hours (9-17), 30% outside
        if random.random() < 0.7:
            hour = random.randint(9, 17)
        else:
            hour = random.choice(list(range(0, 6)) + list(range(22, 24)))

        minute = random.randint(0, 59)
        second = random.randint(0, 59)
        timestamp = base_time.replace(hour=hour, minute=minute, second=second)
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=50000 + random.randint(0, 10000),
            dst_port=random.choice([80, 443, 22]),
            timestamp=timestamp,
        ))
    return sorted(flows, key=lambda f: f["timestamp"])


# =============================================================================
# PORT DIVERSITY FIXTURES
# =============================================================================

def generate_common_ports_only(n_flows: int = 500) -> list[dict]:
    """Generate flows using only common ports (should trigger Only Common Ports)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)
    common_ports = [80, 443, 22, 3389]  # Only these

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=50000 + random.randint(0, 10000),
            dst_port=random.choice(common_ports),
            timestamp=timestamp,
        ))
    return flows


def generate_diverse_ports(n_flows: int = 500) -> list[dict]:
    """Generate flows with realistic port distribution (should NOT trigger Only Common Ports)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    # Long-tail distribution with common + uncommon ports
    all_ports = [80, 443, 22, 3389, 8080, 8443,  # common
                 53, 123, 161, 445, 139, 5353,   # background
                 3306, 5432, 27017, 6379,        # databases
                 9200, 9300, 5601,               # elastic
                 8000, 8001, 8888, 9000,         # misc app
                 1433, 1521, 5000, 5001]         # more misc

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 20}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice(all_ports),
            timestamp=timestamp,
        ))
    return flows


def generate_no_background_ports(n_flows: int = 500) -> list[dict]:
    """Generate flows missing background noise ports (should trigger Missing Background Ports)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)
    # Exclude DNS, NTP, SNMP, SMB, etc.
    ports = [80, 443, 22, 3389, 8080, 8443, 3306, 5432]

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice(ports),
            timestamp=timestamp,
        ))
    return flows


def generate_with_background_ports(n_flows: int = 500) -> list[dict]:
    """Generate flows with background noise ports (should NOT trigger Missing Background Ports)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    # Include DNS, NTP, SMB
    ports = [80, 443, 22, 53, 123, 445, 139, 3389]

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice(ports),
            timestamp=timestamp,
        ))
    return flows


def generate_sequential_ephemeral(n_flows: int = 500) -> list[dict]:
    """Generate flows with sequential source ports (should trigger Sequential Ephemeral Ports)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=50000 + i,  # Sequential!
            dst_port=random.choice([80, 443, 22]),
            timestamp=timestamp,
        ))
    return flows


def generate_random_ephemeral(n_flows: int = 500) -> list[dict]:
    """Generate flows with random source ports (should NOT trigger Sequential Ephemeral Ports)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443, 22, 53, 123]),
            timestamp=timestamp,
        ))
    return flows


# =============================================================================
# PROTOCOL MIX FIXTURES
# =============================================================================

def generate_no_icmp(n_flows: int = 500) -> list[dict]:
    """Generate flows with no ICMP (should trigger No ICMP Traffic)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        protocol = "TCP" if random.random() < 0.8 else "UDP"
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443, 22, 53, 123]),
            protocol=protocol,
            timestamp=timestamp,
        ))
    return flows


def generate_with_icmp(n_flows: int = 500) -> list[dict]:
    """Generate flows with ICMP present (should NOT trigger No ICMP Traffic)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        rand = random.random()
        if rand < 0.75:
            protocol = "TCP"
        elif rand < 0.95:
            protocol = "UDP"
        else:
            protocol = "ICMP"

        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535) if protocol != "ICMP" else 0,
            dst_port=random.choice([80, 443, 22, 53]) if protocol != "ICMP" else 0,
            protocol=protocol,
            timestamp=timestamp,
        ))
    return flows


def generate_tcp_only(n_flows: int = 500) -> list[dict]:
    """Generate flows with only TCP (should trigger Single Protocol)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443, 22]),
            protocol="TCP",
            timestamp=timestamp,
        ))
    return flows


def generate_extreme_tcp_ratio(n_flows: int = 500, tcp_ratio: float = 0.99) -> list[dict]:
    """Generate flows with extreme TCP ratio (should trigger Unusual TCP/UDP Ratio)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        protocol = "TCP" if random.random() < tcp_ratio else "UDP"
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443, 22, 53]),
            protocol=protocol,
            timestamp=timestamp,
        ))
    return flows


def generate_normal_protocol_mix(n_flows: int = 500) -> list[dict]:
    """Generate flows with normal protocol mix (should NOT trigger protocol flags)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        rand = random.random()
        if rand < 0.78:  # ~78% TCP (not round 80%)
            protocol = "TCP"
        elif rand < 0.95:  # ~17% UDP
            protocol = "UDP"
        else:  # ~5% ICMP
            protocol = "ICMP"

        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535) if protocol != "ICMP" else 0,
            dst_port=random.choice([80, 443, 22, 53, 123]) if protocol != "ICMP" else 0,
            protocol=protocol,
            timestamp=timestamp,
        ))
    return flows


# =============================================================================
# FLOW SYMMETRY FIXTURES
# =============================================================================

def generate_uniform_packet_sizes(n_flows: int = 500, size: int = 1000) -> list[dict]:
    """Generate flows with uniform byte sizes (should trigger Uniform Packet Sizes)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443]),
            bytes_=size + random.randint(-50, 50),  # Very small variance
            packets=10 + random.randint(-1, 1),
            timestamp=timestamp,
        ))
    return flows


def generate_varied_packet_sizes(n_flows: int = 500) -> list[dict]:
    """Generate flows with varied byte sizes (should NOT trigger Uniform Packet Sizes)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        # High variance in sizes
        bytes_ = random.choice([
            random.randint(40, 100),      # Small
            random.randint(500, 1500),    # Medium
            random.randint(10000, 100000) # Large
        ])
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443, 22]),
            bytes_=bytes_,
            packets=max(1, bytes_ // 1400),
            timestamp=timestamp,
        ))
    return flows


def generate_perfect_pairing(n_flows: int = 500) -> list[dict]:
    """Generate flows with perfect bidirectional pairing (should trigger Perfect Flow Pairing)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows // 2):
        src_ip = f"10.0.0.{1 + i % 50}"
        dst_ip = f"10.0.1.{1 + i % 10}"
        src_port = 50000 + i
        dst_port = random.choice([80, 443])

        timestamp = base_time + timedelta(seconds=i * 2)

        # Forward flow
        flows.append(generate_base_flow(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            timestamp=timestamp,
        ))

        # Matching reverse flow
        flows.append(generate_base_flow(
            src_ip=dst_ip,
            dst_ip=src_ip,
            src_port=dst_port,
            dst_port=src_port,
            timestamp=timestamp + timedelta(milliseconds=50),
        ))

    return sorted(flows, key=lambda f: f["timestamp"])


def generate_asymmetric_flows(n_flows: int = 500) -> list[dict]:
    """Generate flows with asymmetric pairing (should NOT trigger Perfect Flow Pairing)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))

        # Only 40% get responses
        if random.random() < 0.4:
            src_ip = f"10.0.0.{1 + i % 50}"
            dst_ip = f"10.0.1.{1 + i % 10}"
        else:
            src_ip = f"10.0.0.{random.randint(1, 100)}"
            dst_ip = f"10.0.1.{random.randint(1, 50)}"

        flows.append(generate_base_flow(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443, 22, 53]),
            timestamp=timestamp,
        ))
    return flows


# =============================================================================
# NETWORK TOPOLOGY FIXTURES
# =============================================================================

def generate_sparse_ips(n_flows: int = 500) -> list[dict]:
    """Generate flows with very few unique IPs (should trigger Sparse IP Space)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    # Only 5 IPs
    ips = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.1.1", "10.0.1.2"]

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=random.choice(ips),
            dst_ip=random.choice(ips),
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443, 22]),
            timestamp=timestamp,
        ))
    return flows


def generate_dense_ips(n_flows: int = 500) -> list[dict]:
    """Generate flows with realistic IP count (should NOT trigger Sparse IP Space)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.{random.randint(0, 10)}.{random.randint(1, 254)}",
            dst_ip=f"10.0.{random.randint(0, 10)}.{random.randint(1, 254)}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443, 22, 53, 123]),
            timestamp=timestamp,
        ))
    return flows


def generate_sequential_ips(n_flows: int = 500) -> list[dict]:
    """Generate flows with sequential IP addresses (should trigger Sequential IP Addresses)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        # Sequential last octet
        src_last = (i % 50) + 1
        dst_last = ((i // 50) % 20) + 1
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{src_last}",
            dst_ip=f"10.0.1.{dst_last}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443]),
            timestamp=timestamp,
        ))
    return flows


def generate_scattered_ips(n_flows: int = 500) -> list[dict]:
    """Generate flows with non-sequential IPs (should NOT trigger Sequential IP Addresses)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        # Random distribution
        flows.append(generate_base_flow(
            src_ip=f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
            dst_ip=f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443, 22, 53]),
            timestamp=timestamp,
        ))
    return flows


def generate_no_broadcast(n_flows: int = 500) -> list[dict]:
    """Generate flows with no broadcast/multicast (should trigger No Broadcast/Multicast)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        # Avoid .255 and 224.x
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{(i % 254) + 1}",
            dst_ip=f"10.0.1.{(i % 100) + 1}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443]),
            timestamp=timestamp,
        ))
    return flows


def generate_with_broadcast(n_flows: int = 500) -> list[dict]:
    """Generate flows with broadcast/multicast (should NOT trigger No Broadcast/Multicast)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))

        # 5% broadcast/multicast
        if random.random() < 0.05:
            dst_ip = random.choice(["10.0.0.255", "224.0.0.1", "224.0.0.251"])
        else:
            dst_ip = f"10.0.1.{random.randint(1, 254)}"

        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{random.randint(1, 254)}",
            dst_ip=dst_ip,
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443, 53]),
            timestamp=timestamp,
        ))
    return flows


# =============================================================================
# FAILURE SIGNALS FIXTURES
# =============================================================================

def generate_no_failures(n_flows: int = 500) -> list[dict]:
    """Generate flows with 100% success rate (should trigger Failure Signals flags)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        # All flows have substantial bytes and packets
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443]),
            bytes_=random.randint(500, 10000),
            packets=random.randint(5, 50),
            timestamp=timestamp,
        ))
    return flows


def generate_with_failures(n_flows: int = 500, failure_rate: float = 0.08) -> list[dict]:
    """Generate flows with realistic failure rate (should NOT trigger Failure Signals flags)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))

        if random.random() < failure_rate:
            # Failed connection - zero bytes or single packet
            if random.random() < 0.5:
                bytes_ = 0
                packets = random.randint(1, 3)
            else:
                bytes_ = random.randint(40, 100)
                packets = 1
        else:
            bytes_ = random.randint(500, 10000)
            packets = random.randint(5, 50)

        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([80, 443, 22, 53]),
            bytes_=bytes_,
            packets=packets,
            timestamp=timestamp,
        ))
    return flows


# =============================================================================
# BACKGROUND NOISE FIXTURES
# =============================================================================

def generate_no_smb(n_flows: int = 500) -> list[dict]:
    """Generate flows with no SMB traffic (should trigger No SMB Traffic)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)
    # Exclude 445, 139, 137, 138
    ports = [80, 443, 22, 53, 123, 3389]

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice(ports),
            timestamp=timestamp,
        ))
    return flows


def generate_with_smb(n_flows: int = 500) -> list[dict]:
    """Generate flows with SMB traffic (should NOT trigger No SMB Traffic)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)
    # Include SMB ports
    ports = [80, 443, 22, 53, 123, 445, 139]

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice(ports),
            timestamp=timestamp,
        ))
    return flows


def generate_no_dns(n_flows: int = 500) -> list[dict]:
    """Generate flows with no DNS (should trigger No DNS Traffic)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)
    ports = [80, 443, 22, 3389, 445]  # No 53

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice(ports),
            timestamp=timestamp,
        ))
    return flows


def generate_with_dns(n_flows: int = 500) -> list[dict]:
    """Generate flows with DNS (should NOT trigger No DNS Traffic)."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)
    ports = [80, 443, 22, 53, 3389]  # Include 53

    for i in range(n_flows):
        timestamp = base_time + timedelta(seconds=i + random.uniform(0, 1))
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{1 + i % 50}",
            dst_ip=f"10.0.1.{1 + i % 10}",
            src_port=random.randint(32768, 65535),
            dst_port=random.choice(ports),
            timestamp=timestamp,
        ))
    return flows


# =============================================================================
# COMPOSITE FIXTURES
# =============================================================================

def generate_synthetic_clean(n_flows: int = 500) -> list[dict]:
    """Generate maximally synthetic data that should fail all checks."""
    flows = []
    base_time = datetime(2024, 1, 15, 10, 0, 0)

    for i in range(n_flows):
        # Perfect intervals
        timestamp = base_time + timedelta(seconds=i)
        flows.append(generate_base_flow(
            src_ip=f"10.0.0.{(i % 5) + 1}",  # Sparse IPs
            dst_ip=f"10.0.1.{(i % 3) + 1}",  # Sequential
            src_port=50000 + i,  # Sequential ephemeral
            dst_port=443,  # Only HTTPS
            protocol="TCP",  # Only TCP
            bytes_=1000,  # Uniform size
            packets=10,  # Uniform packets
            timestamp=timestamp,
        ))
    return flows


def generate_organic_enterprise(n_flows: int = 500) -> list[dict]:
    """Generate realistic enterprise traffic that should pass."""
    flows = []
    base_time = datetime(2024, 1, 15, 0, 0, 0)

    for i in range(n_flows):
        # Business hours bias
        if random.random() < 0.7:
            hour = random.randint(8, 18)
        else:
            hour = random.choice(list(range(0, 8)) + list(range(19, 24)))

        timestamp = base_time.replace(
            hour=hour,
            minute=random.randint(0, 59),
            second=random.randint(0, 59)
        ) + timedelta(seconds=random.uniform(-30, 30))

        # Protocol mix with ICMP
        rand = random.random()
        if rand < 0.76:
            protocol = "TCP"
        elif rand < 0.94:
            protocol = "UDP"
        else:
            protocol = "ICMP"

        # Diverse ports including background
        if protocol == "ICMP":
            dst_port = 0
            src_port = 0
        else:
            dst_port = random.choice([
                80, 443, 22, 53, 123, 445, 139, 5353,  # Common + background
                3389, 8080, 8443, 3306, 5432,  # App ports
                random.randint(1025, 65535)  # Long tail
            ])
            src_port = random.randint(32768, 65535)

        # Some failures
        if random.random() < 0.06:
            bytes_ = 0 if random.random() < 0.5 else random.randint(40, 100)
            packets = 1
        else:
            bytes_ = random.choice([
                random.randint(40, 200),
                random.randint(500, 5000),
                random.randint(10000, 100000)
            ])
            packets = max(1, bytes_ // 1400)

        flows.append(generate_base_flow(
            src_ip=f"10.{random.randint(0, 5)}.{random.randint(0, 20)}.{random.randint(1, 254)}",
            dst_ip=f"10.{random.randint(0, 5)}.{random.randint(0, 20)}.{random.randint(1, 254)}",
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            bytes_=bytes_,
            packets=packets,
            timestamp=timestamp,
        ))

    # Add some broadcast
    for _ in range(int(n_flows * 0.02)):
        timestamp = base_time + timedelta(seconds=random.uniform(0, 86400))
        flows.append(generate_base_flow(
            src_ip=f"10.0.{random.randint(0, 5)}.{random.randint(1, 254)}",
            dst_ip=random.choice(["10.0.0.255", "224.0.0.1"]),
            src_port=random.randint(32768, 65535),
            dst_port=random.choice([137, 138, 5353]),
            protocol="UDP",
            bytes_=random.randint(50, 500),
            packets=random.randint(1, 5),
            timestamp=timestamp,
        ))

    return sorted(flows, key=lambda f: f["timestamp"])


# =============================================================================
# MAIN - Generate all fixtures
# =============================================================================

if __name__ == "__main__":
    fixtures_dir = Path(__file__).parent / "fixtures"
    fixtures_dir.mkdir(exist_ok=True)

    random.seed(42)  # Reproducible

    fixtures = {
        # Synthetic (should fail)
        "synthetic_clean.csv": generate_synthetic_clean(),
        "synthetic_temporal.csv": generate_perfect_intervals(),
        "synthetic_ports.csv": generate_common_ports_only(),
        "synthetic_protocol.csv": generate_no_icmp(),
        "synthetic_symmetry.csv": generate_uniform_packet_sizes(),
        "synthetic_topology.csv": generate_sparse_ips(),
        "synthetic_failures.csv": generate_no_failures(),
        "synthetic_noise.csv": generate_no_smb(),

        # Organic (should pass)
        "organic_enterprise.csv": generate_organic_enterprise(),

        # Category-specific pairs (for isolated testing)
        "temporal_perfect.csv": generate_perfect_intervals(),
        "temporal_jittery.csv": generate_jittery_intervals(),
        "temporal_even.csv": generate_even_distribution(),
        "temporal_bursty.csv": generate_bursty_distribution(),
        "temporal_no_diurnal.csv": generate_no_diurnal(),
        "temporal_with_diurnal.csv": generate_with_diurnal(),

        "ports_common_only.csv": generate_common_ports_only(),
        "ports_diverse.csv": generate_diverse_ports(),
        "ports_no_background.csv": generate_no_background_ports(),
        "ports_with_background.csv": generate_with_background_ports(),
        "ports_sequential.csv": generate_sequential_ephemeral(),
        "ports_random.csv": generate_random_ephemeral(),

        "protocol_no_icmp.csv": generate_no_icmp(),
        "protocol_with_icmp.csv": generate_with_icmp(),
        "protocol_tcp_only.csv": generate_tcp_only(),
        "protocol_extreme_ratio.csv": generate_extreme_tcp_ratio(),
        "protocol_normal.csv": generate_normal_protocol_mix(),

        "symmetry_uniform.csv": generate_uniform_packet_sizes(),
        "symmetry_varied.csv": generate_varied_packet_sizes(),
        "symmetry_perfect_pair.csv": generate_perfect_pairing(),
        "symmetry_asymmetric.csv": generate_asymmetric_flows(),

        "topology_sparse.csv": generate_sparse_ips(),
        "topology_dense.csv": generate_dense_ips(),
        "topology_sequential.csv": generate_sequential_ips(),
        "topology_scattered.csv": generate_scattered_ips(),
        "topology_no_broadcast.csv": generate_no_broadcast(),
        "topology_with_broadcast.csv": generate_with_broadcast(),

        "failures_none.csv": generate_no_failures(),
        "failures_realistic.csv": generate_with_failures(),

        "noise_no_smb.csv": generate_no_smb(),
        "noise_with_smb.csv": generate_with_smb(),
        "noise_no_dns.csv": generate_no_dns(),
        "noise_with_dns.csv": generate_with_dns(),
    }

    for name, flows in fixtures.items():
        path = fixtures_dir / name
        write_flows(flows, path)
        print(f"Generated {path} ({len(flows)} flows)")

    print(f"\nGenerated {len(fixtures)} fixture files in {fixtures_dir}")
