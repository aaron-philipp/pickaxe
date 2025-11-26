"""Generate sample NetFlow CSV files for testing."""
import random
import csv
from datetime import datetime, timedelta
from pathlib import Path


def generate_organic_netflow(output_path: Path, num_flows: int = 2000) -> None:
    """Generate organic-looking NetFlow data with realistic patterns."""

    # Internal IP ranges (messy, non-sequential)
    internal_ips = [
        "10.0.1.15", "10.0.1.23", "10.0.1.47", "10.0.1.102", "10.0.1.198",
        "10.0.2.5", "10.0.2.88", "10.0.2.134", "10.0.2.201",
        "10.0.5.12", "10.0.5.67", "10.0.5.143",
        "192.168.1.10", "192.168.1.55", "192.168.1.99", "192.168.1.150",
        "192.168.10.25", "192.168.10.77",
        "172.16.0.5", "172.16.0.100", "172.16.5.50",
    ]

    # External IPs (CDNs, random scanners, services)
    external_ips = [
        "8.8.8.8", "8.8.4.4",  # Google DNS
        "1.1.1.1", "1.0.0.1",  # Cloudflare DNS
        "13.107.42.14", "13.107.21.200",  # Microsoft
        "52.84.123.45", "52.84.200.100",  # AWS CloudFront
        "172.217.14.99", "172.217.14.110",  # Google
        "151.101.1.140", "151.101.65.140",  # Fastly
        "45.33.32.156",  # Random external
        "185.199.108.153",  # GitHub
        "140.82.121.4",  # GitHub
        # Scanner noise
        "89.248.167.131", "71.6.135.131", "185.156.73.54",
        "193.32.162.159", "45.155.205.233",
    ]

    # Servers
    dns_servers = ["10.0.1.1", "10.0.2.1"]
    ntp_servers = ["10.0.1.2", "time.google.com"]
    domain_controllers = ["10.0.1.10", "10.0.1.11"]

    # Diverse port usage
    common_dst_ports = [80, 443, 22, 3389, 8080, 8443, 3306, 5432, 6379, 27017]
    background_ports = [53, 123, 161, 445, 139, 5353, 5355, 137, 138, 67, 68, 88, 389, 636]
    weird_legacy_ports = [8081, 9000, 9090, 5000, 5001, 3000, 4443, 8888, 9999, 1433, 1521]

    flows = []
    base_time = datetime(2024, 1, 15, 0, 0, 0)

    for i in range(num_flows):
        # Bursty time distribution with diurnal pattern
        hour = random.choices(
            range(24),
            weights=[1, 1, 1, 1, 1, 2, 4, 8, 12, 15, 15, 12, 8, 15, 15, 15, 12, 10, 8, 6, 4, 3, 2, 1]
        )[0]

        # Add jitter to timestamps
        timestamp = base_time + timedelta(
            hours=hour,
            minutes=random.randint(0, 59),
            seconds=random.randint(0, 59),
            milliseconds=random.randint(0, 999)
        )
        # Add random day offset for multi-day data
        timestamp += timedelta(days=random.randint(0, 6))

        # Determine flow type
        flow_type = random.choices(
            ['normal', 'dns', 'ntp', 'smb', 'icmp', 'failed', 'scanner', 'background'],
            weights=[50, 10, 3, 5, 3, 8, 5, 16]
        )[0]

        if flow_type == 'dns':
            src_ip = random.choice(internal_ips)
            dst_ip = random.choice(dns_servers + ["8.8.8.8", "1.1.1.1"])
            src_port = random.randint(49152, 65535)
            dst_port = 53
            protocol = random.choice([17, 17, 17, 6])  # Mostly UDP
            bytes_val = random.randint(50, 500)
            packets = random.randint(1, 4)

        elif flow_type == 'ntp':
            src_ip = random.choice(internal_ips)
            dst_ip = random.choice(["10.0.1.2", "129.6.15.28", "time.google.com"])
            src_port = random.randint(49152, 65535)
            dst_port = 123
            protocol = 17
            bytes_val = random.randint(48, 96)
            packets = random.randint(1, 2)

        elif flow_type == 'smb':
            src_ip = random.choice(internal_ips)
            dst_ip = random.choice(domain_controllers + internal_ips[:5])
            src_port = random.randint(49152, 65535)
            dst_port = random.choice([445, 139, 137, 138])
            protocol = random.choice([6, 17])
            bytes_val = random.randint(100, 50000)
            packets = random.randint(2, 100)

        elif flow_type == 'icmp':
            src_ip = random.choice(internal_ips + external_ips[:5])
            dst_ip = random.choice(internal_ips + external_ips[:5])
            src_port = 0
            dst_port = 0
            protocol = 1
            bytes_val = random.randint(28, 1500)
            packets = random.randint(1, 10)

        elif flow_type == 'failed':
            src_ip = random.choice(internal_ips)
            dst_ip = random.choice(internal_ips + external_ips)
            src_port = random.randint(49152, 65535)
            dst_port = random.choice(common_dst_ports + weird_legacy_ports + [random.randint(1024, 65535)])
            protocol = 6
            bytes_val = random.choice([0, 0, 0, 40, 40, 60])  # SYN only or nothing
            packets = random.choice([1, 1, 1, 2])

        elif flow_type == 'scanner':
            src_ip = random.choice(external_ips[-5:])  # Scanner IPs
            dst_ip = random.choice(internal_ips)
            src_port = random.randint(40000, 60000)
            dst_port = random.choice([22, 23, 80, 443, 445, 3389, 8080, 3306, 1433])
            protocol = 6
            bytes_val = random.choice([0, 40, 40, 60])
            packets = 1

        elif flow_type == 'background':
            src_ip = random.choice(internal_ips)
            dst_ip = random.choice(internal_ips + domain_controllers)
            src_port = random.randint(49152, 65535)
            dst_port = random.choice(background_ports + [5353, 5355, 88, 389, 636])
            protocol = random.choice([6, 17])
            bytes_val = random.randint(50, 2000)
            packets = random.randint(1, 20)

        else:  # normal web/app traffic
            src_ip = random.choice(internal_ips)
            dst_ip = random.choice(external_ips[:12] + internal_ips[:5])
            src_port = random.randint(49152, 65535)
            dst_port = random.choice(common_dst_ports + weird_legacy_ports)
            protocol = 6
            # Asymmetric byte counts
            bytes_val = random.choices(
                [random.randint(100, 500), random.randint(500, 5000),
                 random.randint(5000, 50000), random.randint(50000, 500000)],
                weights=[30, 40, 20, 10]
            )[0]
            packets = max(1, bytes_val // random.randint(500, 1500))

        flows.append({
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': src_port,
            'dst_port': dst_port,
            'protocol': protocol,
            'bytes': bytes_val,
            'packets': packets,
            'timestamp': timestamp.isoformat()
        })

    # Shuffle to avoid any ordering patterns
    random.shuffle(flows)

    # Write CSV
    with open(output_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['src_ip', 'dst_ip', 'src_port', 'dst_port',
                                                'protocol', 'bytes', 'packets', 'timestamp'])
        writer.writeheader()
        writer.writerows(flows)

    print(f"Generated {num_flows} organic flows to {output_path}")


def generate_synthetic_netflow(output_path: Path, num_flows: int = 2000) -> None:
    """Generate synthetic/honeypot-like NetFlow data with telltale patterns."""

    # Sequential, clean IP addresses
    internal_ips = [f"10.0.0.{i}" for i in range(1, 21)]

    # Limited external IPs
    external_ips = [
        "8.8.8.8",
        "93.184.216.34",  # example.com
        "104.21.234.56",
    ]

    # Only common ports
    dst_ports = [80, 443, 22, 3389]

    flows = []
    base_time = datetime(2024, 1, 15, 0, 0, 0)

    for i in range(num_flows):
        # Even time distribution (no burstiness)
        timestamp = base_time + timedelta(
            seconds=i * 30 + random.randint(-2, 2)  # Nearly perfect intervals
        )

        # Simple flow patterns
        src_ip = random.choice(internal_ips)
        dst_ip = random.choice(external_ips + internal_ips[:5])

        # Sequential source ports
        src_port = 50000 + (i % 1000)

        dst_port = random.choice(dst_ports)

        # Only TCP
        protocol = 6

        # Uniform byte sizes
        bytes_val = random.choice([1000, 1500, 2000, 2500])
        packets = bytes_val // 500

        flows.append({
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': src_port,
            'dst_port': dst_port,
            'protocol': protocol,
            'bytes': bytes_val,
            'packets': packets,
            'timestamp': timestamp.isoformat()
        })

    # Write CSV (not shuffled - maintains suspicious ordering)
    with open(output_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['src_ip', 'dst_ip', 'src_port', 'dst_port',
                                                'protocol', 'bytes', 'packets', 'timestamp'])
        writer.writeheader()
        writer.writerows(flows)

    print(f"Generated {num_flows} synthetic flows to {output_path}")


if __name__ == "__main__":
    samples_dir = Path(__file__).parent.parent / "samples"
    samples_dir.mkdir(exist_ok=True)

    generate_organic_netflow(samples_dir / "organic_netflow.csv")
    generate_synthetic_netflow(samples_dir / "synthetic_netflow.csv")
