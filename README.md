# PickAxe

**NetFlow Structural Coherency Analyzer**

PickAxe analyzes NetFlow CSV exports to detect synthetic/honeypot network traffic by examining structural patterns that distinguish real networks from generated data.

## Why PickAxe?

Real network traffic has distinct characteristics - burstiness, failures, background noise, and organic messiness. Synthetic or honeypot networks tend to be suspiciously clean: perfect timing, no failures, only common ports, and missing the chaos of real infrastructure.

PickAxe identifies these telltale patterns to help security researchers, threat hunters, and red teams distinguish real network data from decoys.

## Installation

```bash
pip install pickaxe
```

Or install from source:

```bash
git clone https://github.com/aaron-philipp/pickaxe.git
cd pickaxe
pip install -e .
```

## Quick Start

```bash
# Analyze a NetFlow CSV
pickaxe netflow_export.csv

# Verbose output with detailed anomalies
pickaxe netflow_export.csv -v

# JSON output for automation
pickaxe netflow_export.csv --json

# Just the score (for scripting)
pickaxe netflow_export.csv -q
```

## Input Format

CSV file with the following columns:
- `src_ip` - Source IP address
- `dst_ip` - Destination IP address
- `src_port` - Source port
- `dst_port` - Destination port
- `protocol` - Protocol (6=TCP, 17=UDP, 1=ICMP, or names)
- `bytes` - Byte count
- `packets` - Packet count
- `timestamp` - ISO8601 timestamp

## Score Interpretation

| Score | Verdict | Meaning |
|-------|---------|---------|
| 70-100 | Likely Organic | Real network traffic patterns |
| 50-69 | Suspicious | Mixed signals - warrants investigation |
| 25-49 | Probable Synthetic | Significant synthetic characteristics |
| 0-24 | Highly Likely Synthetic | Strong indicators of honeypot/generated traffic |

**Note:** Lower scores indicate more synthetic/suspicious traffic.

## Detection Heuristics

PickAxe analyzes seven categories of indicators:

### 1. Temporal Distribution
- Flows too evenly distributed (real traffic is bursty)
- Missing diurnal patterns (no day/night rhythm)
- Perfect intervals between flows (real traffic has jitter)
- No clustering around expected events

### 2. Port Diversity
- Only common ports (80, 443, 22, 3389)
- Missing long-tail ports (legacy apps on weird ports)
- No ephemeral port randomness
- Missing DNS (53), NTP (123), SNMP (161) background noise

### 3. Protocol Mix
- TCP/UDP ratio too clean (real is ~80/20 but messy)
- Missing ICMP entirely (no pings, traceroutes, errors)
- No protocol anomalies

### 4. Flow Symmetry
- Request/response byte ratios too balanced
- Perfect bidirectional flow pairing
- Missing asymmetric traffic (drops, timeouts)
- Packet sizes too uniform

### 5. Network Topology
- Too few unique IPs (honeypots are sparse)
- IP addresses too sequential/patterned
- Missing broadcast/multicast traffic
- No external scanner noise

### 6. Failure Signals
- Zero failed connections
- No single-packet flows
- No ICMP unreachables
- Perfect success rate = fake

### 7. Background Noise
- Missing Windows SMB chatter (445, 139)
- No mDNS/LLMNR (5353, 5355)
- Missing DNS/NTP traffic
- No cloud metadata calls (169.254.169.254)

## Example Output

```
╔═════════════════════════════ PickAxe Analysis ══════════════════════════════╗
║ Coherency Score: 44.0/100                                                   ║
║                                                                             ║
║ PROBABLE SYNTHETIC                                                          ║
║                                                                             ║
║ Confidence: HIGH                                                            ║
╚═══════════════════ NetFlow Structural Coherency Analyzer ═══════════════════╝

                          Category Breakdown
┌───────────────────────┬───────┬───────────┬─────────────────────────┐
│ Category              │ Score │ Anomalies │ Top Concern             │
├───────────────────────┼───────┼───────────┼─────────────────────────┤
│ Temporal Distribution │  25%  │     3     │ Perfect Intervals       │
│ Background Noise      │  30%  │     5     │ No SMB Traffic          │
│ Port Diversity        │  35%  │     3     │ Only Common Ports       │
│ Failure Signals       │  35%  │     3     │ No Failed Connections   │
│ Protocol Mix          │  40%  │     3     │ No ICMP Traffic         │
│ Network Topology      │  65%  │     2     │ Sequential IP Addresses │
│ Flow Symmetry         │  85%  │     1     │ Balanced Byte Ratios    │
└───────────────────────┴───────┴───────────┴─────────────────────────┘
```

## Use Cases

- **Threat Hunting**: Identify honeypots and deception infrastructure
- **Red Team Operations**: Validate target network authenticity
- **Security Research**: Analyze suspicious network captures
- **Deception Testing**: Validate your own honeypot traffic looks organic
- **CTF Challenges**: Distinguish real targets from decoys

## Requirements

- Python 3.9+
- Dependencies: `click`, `rich`, `pandas`

## Generating Sample Data

PickAxe includes a sample generator for testing:

```bash
python -m pickaxe.generate_samples
```

This creates:
- `samples/organic_netflow.csv` - Realistic traffic with failures, noise, burstiness
- `samples/synthetic_netflow.csv` - Clean, regular, suspicious traffic

## Contributing

Contributions are welcome! Areas of interest:
- Additional detection heuristics
- Support for other flow formats (IPFIX, sFlow)
- Machine learning enhancements
- Performance optimizations for large datasets

## License

MIT License - see [LICENSE](LICENSE) for details.

## Disclaimer

This tool is intended for authorized security testing, research, and educational purposes only. Always ensure you have proper authorization before analyzing network data you do not own.

## Related Tools

- [CorkScrew](https://github.com/aaron-philipp/corkscrew) - AWS Terraform Synthetic Network Detector

## Author

Created by [Aaron Philipp](https://github.com/aaron-philipp)
