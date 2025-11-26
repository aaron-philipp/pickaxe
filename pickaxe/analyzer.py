"""Core analysis engine for detecting synthetic NetFlow data."""
import math
from dataclasses import dataclass, field
from pathlib import Path
from collections import Counter
from typing import Optional

import pandas as pd
import numpy as np


@dataclass
class Flag:
    """A specific detection flag that was triggered."""
    category: str
    name: str
    severity: float  # 0-1, contribution to synthetic score
    description: str
    evidence: list[str] = field(default_factory=list)


@dataclass
class CategoryScore:
    """Score breakdown for a detection category."""
    name: str
    score: float  # 0-100 (higher = more organic/coherent)
    max_score: float
    flags: list[Flag] = field(default_factory=list)

    @property
    def normalized_score(self) -> float:
        return (self.score / self.max_score * 100) if self.max_score > 0 else 0


@dataclass
class AnalysisResult:
    """Complete analysis result."""
    coherency_score: float  # 0-100, lower = more likely synthetic
    confidence: str  # low, medium, high
    categories: list[CategoryScore] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict:
        return {
            "coherency_score": round(self.coherency_score, 1),
            "confidence": self.confidence,
            "verdict": self._get_verdict(),
            "categories": [
                {
                    "name": cat.name,
                    "score": round(cat.normalized_score, 1),
                    "flags": [
                        {
                            "name": f.name,
                            "severity": f.severity,
                            "description": f.description,
                            "evidence": f.evidence[:5]
                        }
                        for f in cat.flags
                    ]
                }
                for cat in self.categories
            ],
            "summary": self.summary
        }

    def _get_verdict(self) -> str:
        if self.coherency_score <= 25:
            return "HIGHLY LIKELY SYNTHETIC/HONEYPOT"
        elif self.coherency_score <= 50:
            return "PROBABLE SYNTHETIC"
        elif self.coherency_score <= 70:
            return "SUSPICIOUS - MIXED SIGNALS"
        else:
            return "LIKELY ORGANIC"


class NetFlowAnalyzer:
    """Analyzes NetFlow CSV data for structural coherency."""

    # Common ports that synthetic data overuses
    COMMON_PORTS = {22, 80, 443, 3389, 8080, 8443}

    # Background noise ports that real networks have
    BACKGROUND_PORTS = {
        53,    # DNS
        123,   # NTP
        161,   # SNMP
        162,   # SNMP Trap
        445,   # SMB
        139,   # NetBIOS
        5353,  # mDNS
        5355,  # LLMNR
        137,   # NetBIOS Name
        138,   # NetBIOS Datagram
        67,    # DHCP Server
        68,    # DHCP Client
    }

    # Cloud metadata IP
    METADATA_IP = "169.254.169.254"

    def __init__(self):
        self.df: Optional[pd.DataFrame] = None
        self.flow_count: int = 0

    def load_csv(self, path: Path) -> None:
        """Load NetFlow data from CSV."""
        self.df = pd.read_csv(path)

        # Normalize column names
        self.df.columns = self.df.columns.str.lower().str.strip()

        # Validate required columns
        required = {'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol', 'bytes', 'packets', 'timestamp'}
        missing = required - set(self.df.columns)
        if missing:
            raise ValueError(f"Missing required columns: {missing}")

        # Convert timestamp to datetime
        self.df['timestamp'] = pd.to_datetime(self.df['timestamp'], format='ISO8601')
        self.df = self.df.sort_values('timestamp')

        self.flow_count = len(self.df)

    def analyze(self) -> AnalysisResult:
        """Run full analysis and return results."""
        if self.df is None or self.df.empty:
            raise ValueError("No data loaded. Call load_csv() first.")

        categories = [
            self._analyze_temporal_distribution(),
            self._analyze_port_diversity(),
            self._analyze_protocol_mix(),
            self._analyze_flow_symmetry(),
            self._analyze_network_topology(),
            self._analyze_failure_signals(),
            self._analyze_background_noise(),
        ]

        # Calculate weighted overall score (higher = more organic)
        total_score = 0
        total_weight = 0
        weights = {
            "Temporal Distribution": 1.3,
            "Port Diversity": 1.2,
            "Protocol Mix": 1.0,
            "Flow Symmetry": 1.1,
            "Network Topology": 1.2,
            "Failure Signals": 1.4,
            "Background Noise": 1.3,
        }

        for cat in categories:
            weight = weights.get(cat.name, 1.0)
            total_score += cat.normalized_score * weight
            total_weight += weight * 100

        coherency_score = (total_score / total_weight) * 100 if total_weight > 0 else 0

        # Determine confidence based on sample size
        if self.flow_count < 100:
            confidence = "low"
        elif self.flow_count < 1000:
            confidence = "medium"
        else:
            confidence = "high"

        result = AnalysisResult(
            coherency_score=coherency_score,
            confidence=confidence,
            categories=categories,
        )
        result.summary = self._generate_summary(result)

        return result

    def _analyze_temporal_distribution(self) -> CategoryScore:
        """Analyze temporal patterns in flow data."""
        flags = []
        score = 100  # Start with perfect score, deduct for synthetic patterns
        max_score = 100

        # Calculate inter-arrival times
        timestamps = self.df['timestamp'].values
        if len(timestamps) > 1:
            # Convert to seconds
            diffs = np.diff(timestamps.astype('datetime64[s]').astype(int))

            # Check for perfect intervals (too regular)
            if len(diffs) > 10:
                cv = np.std(diffs) / np.mean(diffs) if np.mean(diffs) > 0 else 0
                if cv < 0.1:  # Very low coefficient of variation = too regular
                    flags.append(Flag(
                        category="Temporal Distribution",
                        name="Perfect Intervals",
                        severity=0.8,
                        description="Flow intervals are too regular - real traffic has jitter",
                        evidence=[f"Coefficient of variation: {cv:.3f} (expected >0.3)"]
                    ))
                    score -= 30

            # Check for even distribution (should be bursty)
            # Divide into 10 buckets and check uniformity
            if len(self.df) > 50:
                self.df['bucket'] = pd.cut(self.df['timestamp'], bins=10, labels=False)
                bucket_counts = self.df['bucket'].value_counts()
                bucket_cv = bucket_counts.std() / bucket_counts.mean() if bucket_counts.mean() > 0 else 0

                if bucket_cv < 0.2:  # Too uniform across time
                    flags.append(Flag(
                        category="Temporal Distribution",
                        name="Even Distribution",
                        severity=0.7,
                        description="Traffic too evenly distributed - real traffic is bursty",
                        evidence=[f"Bucket CV: {bucket_cv:.3f} (expected >0.4)"]
                    ))
                    score -= 25

        # Check for diurnal patterns (day/night)
        if len(self.df) > 100:
            self.df['hour'] = self.df['timestamp'].dt.hour
            hourly_counts = self.df.groupby('hour').size()

            if len(hourly_counts) > 12:
                # Check if there's variation between business hours and off-hours
                business_hours = hourly_counts[(hourly_counts.index >= 9) & (hourly_counts.index <= 17)]
                off_hours = hourly_counts[(hourly_counts.index < 6) | (hourly_counts.index > 22)]

                if len(business_hours) > 0 and len(off_hours) > 0:
                    ratio = business_hours.mean() / off_hours.mean() if off_hours.mean() > 0 else 1
                    if 0.8 < ratio < 1.2:  # No day/night difference
                        flags.append(Flag(
                            category="Temporal Distribution",
                            name="No Diurnal Pattern",
                            severity=0.6,
                            description="Missing day/night rhythm - real networks show usage patterns",
                            evidence=[f"Business/off-hours ratio: {ratio:.2f} (expected >1.5 or <0.5)"]
                        ))
                        score -= 20

        return CategoryScore("Temporal Distribution", max(score, 0), max_score, flags)

    def _analyze_port_diversity(self) -> CategoryScore:
        """Analyze port usage patterns."""
        flags = []
        score = 100
        max_score = 100

        all_ports = set(self.df['src_port'].unique()) | set(self.df['dst_port'].unique())
        dst_ports = set(self.df['dst_port'].unique())
        src_ports = self.df['src_port'].values

        # Check if only common ports are used
        common_only = dst_ports.issubset(self.COMMON_PORTS | {0})
        if common_only and len(dst_ports) < 10:
            flags.append(Flag(
                category="Port Diversity",
                name="Only Common Ports",
                severity=0.7,
                description="Only standard ports (80, 443, 22, etc.) - missing long-tail diversity",
                evidence=[f"Destination ports: {sorted(dst_ports)[:10]}"]
            ))
            score -= 25

        # Check for missing background noise ports
        background_present = self.BACKGROUND_PORTS & dst_ports
        if len(background_present) < 2:
            flags.append(Flag(
                category="Port Diversity",
                name="Missing Background Ports",
                severity=0.6,
                description="Missing DNS (53), NTP (123), SNMP (161) background traffic",
                evidence=[f"Background ports found: {sorted(background_present)}"]
            ))
            score -= 20

        # Check ephemeral port randomness (source ports)
        high_ports = src_ports[src_ports > 1024]
        if len(high_ports) > 20:
            # Check if they're sequential
            sorted_ports = np.sort(high_ports)
            diffs = np.diff(sorted_ports)
            sequential_count = np.sum(diffs == 1)
            sequential_ratio = sequential_count / len(diffs) if len(diffs) > 0 else 0

            if sequential_ratio > 0.3:
                flags.append(Flag(
                    category="Port Diversity",
                    name="Sequential Ephemeral Ports",
                    severity=0.6,
                    description="Source ports are too sequential - real OS randomizes ephemeral ports",
                    evidence=[f"Sequential ratio: {sequential_ratio:.2f}"]
                ))
                score -= 20

        # Check for port diversity (entropy)
        port_counts = Counter(self.df['dst_port'])
        if len(port_counts) > 5:
            total = sum(port_counts.values())
            entropy = -sum((c/total) * math.log2(c/total) for c in port_counts.values() if c > 0)
            max_entropy = math.log2(len(port_counts))
            normalized_entropy = entropy / max_entropy if max_entropy > 0 else 0

            if normalized_entropy < 0.3:  # Low entropy = few ports dominate
                flags.append(Flag(
                    category="Port Diversity",
                    name="Low Port Entropy",
                    severity=0.5,
                    description="Port usage has low entropy - real traffic is more diverse",
                    evidence=[f"Normalized entropy: {normalized_entropy:.2f}"]
                ))
                score -= 15

        return CategoryScore("Port Diversity", max(score, 0), max_score, flags)

    def _analyze_protocol_mix(self) -> CategoryScore:
        """Analyze protocol distribution."""
        flags = []
        score = 100
        max_score = 100

        protocol_counts = self.df['protocol'].value_counts()
        protocols = set(self.df['protocol'].unique())

        # Normalize protocol names/numbers
        protocol_map = {6: 'TCP', 17: 'UDP', 1: 'ICMP', 'tcp': 'TCP', 'udp': 'UDP', 'icmp': 'ICMP'}
        normalized_protocols = set()
        for p in protocols:
            if p in protocol_map:
                normalized_protocols.add(protocol_map[p])
            elif str(p).upper() in ['TCP', 'UDP', 'ICMP']:
                normalized_protocols.add(str(p).upper())
            else:
                normalized_protocols.add(str(p))

        # Check for missing ICMP
        has_icmp = 'ICMP' in normalized_protocols or 1 in protocols
        if not has_icmp:
            flags.append(Flag(
                category="Protocol Mix",
                name="No ICMP Traffic",
                severity=0.6,
                description="Missing ICMP entirely - real networks have pings, traceroutes, errors",
                evidence=["Zero ICMP flows detected"]
            ))
            score -= 25

        # Check TCP/UDP ratio
        tcp_count = sum(c for p, c in protocol_counts.items() if p in [6, 'TCP', 'tcp'])
        udp_count = sum(c for p, c in protocol_counts.items() if p in [17, 'UDP', 'udp'])
        total_tcp_udp = tcp_count + udp_count

        if total_tcp_udp > 0:
            tcp_ratio = tcp_count / total_tcp_udp
            # Real networks are typically 70-90% TCP, but messy
            if tcp_ratio > 0.95 or tcp_ratio < 0.5:
                flags.append(Flag(
                    category="Protocol Mix",
                    name="Unusual TCP/UDP Ratio",
                    severity=0.5,
                    description=f"TCP ratio is {tcp_ratio:.1%} - real networks are ~80% TCP with variation",
                    evidence=[f"TCP: {tcp_count}, UDP: {udp_count}"]
                ))
                score -= 15

            # Check if ratio is suspiciously round
            if abs(tcp_ratio - 0.8) < 0.01 or abs(tcp_ratio - 0.75) < 0.01:
                flags.append(Flag(
                    category="Protocol Mix",
                    name="Too-Clean TCP/UDP Ratio",
                    severity=0.5,
                    description="TCP/UDP ratio is suspiciously round - real ratios are messy",
                    evidence=[f"TCP ratio: {tcp_ratio:.3f}"]
                ))
                score -= 15

        # Check for protocol diversity
        if len(normalized_protocols) < 2:
            flags.append(Flag(
                category="Protocol Mix",
                name="Single Protocol",
                severity=0.6,
                description="Only one protocol type - real networks have protocol diversity",
                evidence=[f"Protocols: {normalized_protocols}"]
            ))
            score -= 20

        return CategoryScore("Protocol Mix", max(score, 0), max_score, flags)

    def _analyze_flow_symmetry(self) -> CategoryScore:
        """Analyze flow symmetry patterns."""
        flags = []
        score = 100
        max_score = 100

        # Check byte ratio distribution
        bytes_vals = self.df['bytes'].values
        if len(bytes_vals) > 10:
            # Check for too-uniform packet sizes
            byte_cv = np.std(bytes_vals) / np.mean(bytes_vals) if np.mean(bytes_vals) > 0 else 0
            if byte_cv < 0.3:
                flags.append(Flag(
                    category="Flow Symmetry",
                    name="Uniform Packet Sizes",
                    severity=0.6,
                    description="Byte counts too uniform - real traffic has high variance",
                    evidence=[f"Byte CV: {byte_cv:.2f} (expected >0.5)"]
                ))
                score -= 20

        # Check for bidirectional flow pairing
        # Create flow tuples
        forward_flows = set(zip(self.df['src_ip'], self.df['dst_ip'], self.df['dst_port']))
        reverse_flows = set(zip(self.df['dst_ip'], self.df['src_ip'], self.df['src_port']))

        # Count how many forwards have a reverse
        matched = len(forward_flows & reverse_flows)
        match_ratio = matched / len(forward_flows) if forward_flows else 0

        if match_ratio > 0.9:
            flags.append(Flag(
                category="Flow Symmetry",
                name="Perfect Flow Pairing",
                severity=0.7,
                description="Every outbound has matching inbound - real networks have drops/timeouts",
                evidence=[f"Match ratio: {match_ratio:.1%}"]
            ))
            score -= 25

        # Check for balanced request/response bytes
        # Group by conversation and check byte ratios
        self.df['conversation'] = self.df.apply(
            lambda r: tuple(sorted([r['src_ip'], r['dst_ip']])), axis=1
        )
        conv_bytes = self.df.groupby('conversation')['bytes'].agg(['sum', 'std'])

        if len(conv_bytes) > 5:
            # Check if conversations have balanced bytes (suspicious)
            low_variance_convs = (conv_bytes['std'].fillna(0) < conv_bytes['sum'] * 0.1).sum()
            balanced_ratio = low_variance_convs / len(conv_bytes)

            if balanced_ratio > 0.7:
                flags.append(Flag(
                    category="Flow Symmetry",
                    name="Balanced Byte Ratios",
                    severity=0.5,
                    description="Request/response bytes too balanced - real traffic is asymmetric",
                    evidence=[f"Balanced conversations: {balanced_ratio:.1%}"]
                ))
                score -= 15

        return CategoryScore("Flow Symmetry", max(score, 0), max_score, flags)

    def _analyze_network_topology(self) -> CategoryScore:
        """Analyze network topology signals."""
        flags = []
        score = 100
        max_score = 100

        all_ips = set(self.df['src_ip'].unique()) | set(self.df['dst_ip'].unique())

        # Check for sparse IP space
        if len(all_ips) < 10 and self.flow_count > 100:
            flags.append(Flag(
                category="Network Topology",
                name="Sparse IP Space",
                severity=0.6,
                description="Too few unique IPs for flow count - honeypots are sparse",
                evidence=[f"Unique IPs: {len(all_ips)}, Flows: {self.flow_count}"]
            ))
            score -= 20

        # Check for sequential/patterned IPs
        ip_parts = []
        for ip in all_ips:
            try:
                parts = [int(p) for p in ip.split('.')]
                if len(parts) == 4:
                    ip_parts.append(parts)
            except (ValueError, AttributeError):
                continue

        if len(ip_parts) > 5:
            # Check last octet for sequential patterns
            last_octets = sorted([p[3] for p in ip_parts])
            diffs = np.diff(last_octets)
            sequential = np.sum(diffs == 1)
            if sequential / len(diffs) > 0.5:
                flags.append(Flag(
                    category="Network Topology",
                    name="Sequential IP Addresses",
                    severity=0.6,
                    description="IP addresses are sequential - real networks are more scattered",
                    evidence=[f"Sequential ratio: {sequential/len(diffs):.1%}"]
                ))
                score -= 20

        # Check for missing broadcast/multicast
        broadcast_ips = [ip for ip in all_ips if ip.endswith('.255') or ip.startswith('224.')]
        if len(broadcast_ips) == 0 and self.flow_count > 200:
            flags.append(Flag(
                category="Network Topology",
                name="No Broadcast/Multicast",
                severity=0.4,
                description="Missing broadcast or multicast traffic",
                evidence=["Zero .255 or 224.x.x.x addresses"]
            ))
            score -= 15

        # Check for external scanner noise (random external IPs)
        # Assume RFC1918 is internal
        external_ips = [ip for ip in all_ips
                       if not ip.startswith(('10.', '172.16.', '172.17.', '172.18.', '172.19.',
                                            '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
                                            '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
                                            '172.30.', '172.31.', '192.168.', '127.'))]

        if len(external_ips) < 3 and self.flow_count > 500:
            flags.append(Flag(
                category="Network Topology",
                name="No External Scanner Noise",
                severity=0.5,
                description="Missing random external probes - every real network gets scanned",
                evidence=[f"External IPs: {len(external_ips)}"]
            ))
            score -= 15

        # Check for cloud metadata access
        metadata_access = self.df[
            (self.df['dst_ip'] == self.METADATA_IP) | (self.df['src_ip'] == self.METADATA_IP)
        ]
        # This is contextual - only flag if we see cloud-like patterns but no metadata

        return CategoryScore("Network Topology", max(score, 0), max_score, flags)

    def _analyze_failure_signals(self) -> CategoryScore:
        """Analyze for missing failure indicators."""
        flags = []
        score = 100
        max_score = 100

        # Check for flows with zero bytes (failed connections)
        zero_byte_flows = (self.df['bytes'] == 0).sum()
        zero_ratio = zero_byte_flows / self.flow_count if self.flow_count > 0 else 0

        if zero_ratio < 0.01 and self.flow_count > 100:
            flags.append(Flag(
                category="Failure Signals",
                name="No Failed Connections",
                severity=0.8,
                description="No zero-byte flows - real networks have SYN-only failures",
                evidence=[f"Zero-byte flows: {zero_ratio:.2%}"]
            ))
            score -= 30

        # Check for single-packet flows (often failures)
        single_packet = (self.df['packets'] == 1).sum()
        single_ratio = single_packet / self.flow_count if self.flow_count > 0 else 0

        if single_ratio < 0.02 and self.flow_count > 100:
            flags.append(Flag(
                category="Failure Signals",
                name="No Single-Packet Flows",
                severity=0.6,
                description="No single-packet flows - real networks have connection attempts that fail",
                evidence=[f"Single-packet ratio: {single_ratio:.2%}"]
            ))
            score -= 20

        # Check for ICMP unreachables (if we have ICMP data)
        icmp_flows = self.df[self.df['protocol'].isin([1, 'ICMP', 'icmp'])]
        if len(icmp_flows) == 0 and self.flow_count > 200:
            flags.append(Flag(
                category="Failure Signals",
                name="No ICMP Errors",
                severity=0.5,
                description="No ICMP unreachable/error messages - real networks have routing failures",
                evidence=["Zero ICMP flows"]
            ))
            score -= 15

        # Check for perfect success rate (all flows have reasonable bytes)
        successful = self.df[(self.df['bytes'] > 100) & (self.df['packets'] > 2)]
        success_rate = len(successful) / self.flow_count if self.flow_count > 0 else 0

        if success_rate > 0.95 and self.flow_count > 100:
            flags.append(Flag(
                category="Failure Signals",
                name="Perfect Success Rate",
                severity=0.7,
                description="Nearly all flows successful - real networks have ~5-15% failures",
                evidence=[f"Success rate: {success_rate:.1%}"]
            ))
            score -= 25

        return CategoryScore("Failure Signals", max(score, 0), max_score, flags)

    def _analyze_background_noise(self) -> CategoryScore:
        """Analyze for missing background noise."""
        flags = []
        score = 100
        max_score = 100

        dst_ports = set(self.df['dst_port'].unique())

        # Check for Windows SMB chatter
        smb_ports = {445, 139, 137, 138}
        if not (smb_ports & dst_ports) and self.flow_count > 200:
            flags.append(Flag(
                category="Background Noise",
                name="No SMB Traffic",
                severity=0.5,
                description="Missing Windows SMB chatter (445, 139) - common in enterprise networks",
                evidence=["No SMB ports detected"]
            ))
            score -= 15

        # Check for mDNS/LLMNR
        mdns_ports = {5353, 5355}
        if not (mdns_ports & dst_ports) and self.flow_count > 200:
            flags.append(Flag(
                category="Background Noise",
                name="No mDNS/LLMNR",
                severity=0.4,
                description="Missing mDNS (5353) and LLMNR (5355) discovery traffic",
                evidence=["No mDNS/LLMNR ports detected"]
            ))
            score -= 10

        # Check for DNS traffic
        if 53 not in dst_ports and self.flow_count > 100:
            flags.append(Flag(
                category="Background Noise",
                name="No DNS Traffic",
                severity=0.7,
                description="No DNS (port 53) traffic - every network has DNS",
                evidence=["Zero flows to port 53"]
            ))
            score -= 25

        # Check for NTP traffic
        if 123 not in dst_ports and self.flow_count > 300:
            flags.append(Flag(
                category="Background Noise",
                name="No NTP Traffic",
                severity=0.4,
                description="No NTP (port 123) traffic - systems sync time regularly",
                evidence=["Zero flows to port 123"]
            ))
            score -= 10

        # Check for software update patterns (common update ports)
        update_ports = {80, 443}  # Most updates go over HTTP/HTTPS
        # Check for diverse destination IPs on update ports
        update_flows = self.df[self.df['dst_port'].isin(update_ports)]
        if len(update_flows) > 0:
            unique_update_dsts = update_flows['dst_ip'].nunique()
            if unique_update_dsts < 5 and self.flow_count > 500:
                flags.append(Flag(
                    category="Background Noise",
                    name="Limited HTTP/S Destinations",
                    severity=0.4,
                    description="Few unique HTTP/HTTPS destinations - real networks contact many services",
                    evidence=[f"Unique HTTP/S destinations: {unique_update_dsts}"]
                ))
                score -= 10

        # Check for cloud metadata access (if this looks like cloud infra)
        external_ips = self.df[~self.df['dst_ip'].str.startswith(('10.', '192.168.', '172.'))]
        if len(external_ips) > 0:
            metadata_flows = self.df[self.df['dst_ip'] == self.METADATA_IP]
            if len(metadata_flows) == 0 and self.flow_count > 500:
                flags.append(Flag(
                    category="Background Noise",
                    name="No Cloud Metadata Calls",
                    severity=0.3,
                    description="No calls to 169.254.169.254 - cloud instances regularly query metadata",
                    evidence=["Zero metadata service flows"]
                ))
                score -= 10

        return CategoryScore("Background Noise", max(score, 0), max_score, flags)

    def _generate_summary(self, result: AnalysisResult) -> str:
        """Generate a human-readable summary."""
        total_flags = sum(len(cat.flags) for cat in result.categories)

        if result.coherency_score <= 25:
            verdict = "This traffic shows strong indicators of being synthetically generated or from a honeypot."
        elif result.coherency_score <= 50:
            verdict = "This traffic has significant synthetic characteristics lacking organic patterns."
        elif result.coherency_score <= 70:
            verdict = "Mixed signals - some organic patterns present but notable anomalies detected."
        else:
            verdict = "This traffic appears to be from organic network activity with typical noise and failures."

        # Find lowest scoring categories
        worst_categories = sorted(result.categories, key=lambda c: c.normalized_score)[:3]
        concerns = ", ".join(c.name for c in worst_categories if c.normalized_score < 70)

        summary = f"{verdict} "
        if concerns:
            summary += f"Primary concerns: {concerns}. "
        summary += f"Analysis based on {total_flags} anomalies detected across {self.flow_count:,} flows with {result.confidence} confidence."

        return summary
