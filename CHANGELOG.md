# Changelog

All notable changes to PickAxe will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2024-11-26

### Added

- Initial release of PickAxe
- Core analysis engine for detecting synthetic NetFlow data
- Seven detection categories:
  - **Temporal Distribution**: Interval regularity, burstiness, diurnal patterns
  - **Port Diversity**: Common ports only, background noise, ephemeral randomness
  - **Protocol Mix**: TCP/UDP ratio, ICMP presence, protocol diversity
  - **Flow Symmetry**: Byte ratios, bidirectional pairing, packet uniformity
  - **Network Topology**: IP sparseness, sequential addressing, broadcast presence
  - **Failure Signals**: Failed connections, single-packet flows, success rate
  - **Background Noise**: SMB, mDNS, DNS, NTP, cloud metadata
- CLI interface with multiple output formats:
  - Pretty terminal output with Rich formatting
  - JSON output for automation
  - Quiet mode for scripting
  - Verbose mode for detailed anomaly information
- Sample data generator for organic and synthetic NetFlow
- Windows console encoding fix for proper Unicode display

### Detection Heuristics

Initial set of 20+ detection flags across all categories, including:

- Perfect interval detection
- Even distribution detection
- Diurnal pattern analysis
- Common ports only detection
- Background port absence
- Sequential ephemeral ports
- Port entropy analysis
- ICMP absence detection
- TCP/UDP ratio analysis
- Protocol diversity checking
- Uniform packet sizes
- Perfect flow pairing
- Balanced byte ratios
- Sparse IP space detection
- Sequential IP detection
- Broadcast/multicast absence
- Failed connection absence
- Single-packet flow absence
- Perfect success rate detection
- SMB/mDNS/DNS/NTP absence
- Cloud metadata absence
