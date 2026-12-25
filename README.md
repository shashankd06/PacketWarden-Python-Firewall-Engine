# PacketWarden

[![CI](https://github.com/shashankd06/PacketWarden-Python-Firewall-Engine/actions/workflows/ci.yml/badge.svg)](https://github.com/shashankd06/PacketWarden-Python-Firewall-Engine/actions)
![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

**PacketWarden** is an offline packet capture (`.pcap`/`.pcapng`) analysis tool, stateful firewall rule engine, and network intrusion detection system built with Python and Scapy.

Designed for systems, infrastructure, and network security roles, PacketWarden demonstrates core systems networking concepts: memory-bounded streaming dissection, canonical bidirectional connection tracking, first-match-wins access control, and sliding-window attack detection algorithms.

> **Offline Inspection Only:** PacketWarden strictly inspects capture files. It does not sniff live traffic, send packets, or access the external network at runtime.

---

## Getting Started

### Installation
Python 3.11+ is required.

```bash
git clone https://github.com/shashankd06/PacketWarden-Python-Firewall-Engine.git
cd PacketWarden-Python-Firewall-Engine
python -m pip install -e .
```

### Quick Run
Analyze the included sample capture with the example ruleset:

```bash
python -m packetwarden analyze examples/sample_capture.pcap --rules examples/rules.txt --report out.json
```

The sample produces 24 simulated allows, 17 denies and one high-severity alert.
Exit status 1 means a high-severity alert fired. The report is still written.
Status 0 means no high-severity alerts and status 2 indicates an analysis or usage error.

Add `--explain` to stream decisions to the terminal. Packet numbers refer to the
original capture, including gaps for skipped frames. Rule numbers refer to the rules file.

```text
Packet 1 ALLOW (rule line 6)
Packet 2 ALLOW (stateful reply)
Packet 3 ALLOW (rule line 6)
```

The tracker observes denied TCP attempts for detection. Only a permitted opening SYN
authorizes stateful replies. If a capture starts mid-connection, stateful mode denies
untracked TCP packets until a valid opening SYN appears. Use `--no-stateful` to
evaluate each packet against the rules alone. Without a rules file the default is
ALLOW. With a rules file the default is DENY unless overridden by a DEFAULT line.

[View the sample JSON report](examples/sample_report.json)

## Architecture

PacketWarden processes packets using a streaming pipeline where raw PCAP frames are normalized, tracked in a bidirectional flow table, evaluated against ordered firewall policies, and correlated through sliding-window attack detectors.

```mermaid
flowchart TD
    PCAP["Capture File (.pcap / .pcapng)"] -->|Streaming PcapReader| PARSER["Streaming Parser (PcapParser)"]
    PARSER -->|Normalized PacketInfo| CONNTRACK["Stateful Flow Tracker (ConnectionTracker)"]
    
    subgraph Engine ["Inspection & Defense Engine"]
        CONNTRACK -->|Flow State & Direction| RULES["Firewall Rule Engine (RuleEngine)"]
        CONNTRACK -->|Stateful Events| DETECTORS["Sliding-Window Detectors"]
        RULES -->|Allowed / Dropped Stats| REPORT["Report Aggregator (WardenReport)"]
        DETECTORS -->|Security Alerts| REPORT
    end

    REPORT --> JSON["Structured JSON Report"]
    REPORT --> TERMINAL["Plaintext Terminal Summary"]
```

---

## Stateful Connection Tracking

In stateless firewalls, permitting an outbound connection requires opening high-port inbound reply holes. In contrast, PacketWarden implements **stateful inspection**:
1. Bidirectional traffic is normalized into an order-independent canonical 5-tuple key: `(proto, min(ip1, ip2), min_port, max(ip1, ip2), max_port)`.
2. Outbound traffic initiated according to local policy transitions through a finite state machine:
   `NEW` (SYN seen) &rarr; `SYN_RECEIVED` (SYN-ACK) &rarr; `ESTABLISHED` (Handshake ACK) &rarr; `CLOSING` (FIN) &rarr; `CLOSED` (FIN-ACK / RST).
3. **Stateful Filtering Rule:** Reply traffic from a pending, established or closing connection initiated in an allowed direction is automatically permitted.
4. **Unsolicited Drop:** Any inbound non-SYN packet (e.g. unsolicited `ACK`, `FIN`, or data) that has no corresponding state in the tracking table is dropped as an unsolicited packet.

```mermaid
stateDiagram-v2
    [*] --> NEW: SYN (from initiator)
    NEW --> SYN_RECEIVED: SYN-ACK (from responder)
    SYN_RECEIVED --> ESTABLISHED: ACK (handshake complete)
    ESTABLISHED --> CLOSING: FIN (initiator or responder)
    CLOSING --> CLOSED: FIN-ACK exchange complete
    NEW --> CLOSED: RST
    SYN_RECEIVED --> CLOSED: RST
    ESTABLISHED --> CLOSED: RST
    CLOSED --> [*]
```

### UDP Flow Tracking (Pseudo-State Approximation)
Unlike TCP, UDP is fundamentally **connectionless**: it has no handshakes (`SYN`/`ACK`), sequence numbers, or explicit teardowns (`FIN`/`RST`). Therefore, UDP "state" in any stateful firewall is an **approximation** based entirely on time:
1. **Flow Initiation:** When an outbound UDP packet matches an `ALLOW` firewall rule, a bidirectional flow entry (`UdpFlow`) is inserted into the table keyed by its canonical 5-tuple.
2. **Stateful Reply:** While the flow remains active, return packets from the destination are permitted automatically without requiring an explicit inbound rule.
3. **Timeout Expiration:** Because UDP has no explicit close signal, flows are considered expired after an idle timeout. PacketWarden uses a configurable idle timeout (default `30s`, with a tighter `5s` timeout for DNS on port 53). New packets matching the flow refresh its `last_seen` timestamp.
4. **Unsolicited UDP:** Inbound UDP packets without an active flow are evaluated against the default firewall policy.

### Table Bounding & Eviction
To prevent Denial of Service (state table exhaustion), the table is capped to a configurable size (default `100,000` entries) using an `OrderedDict` with Least-Recently-Used (LRU) eviction. Connections that exceed the idle timeout (`300s`) or half-open handshake timeout (`30s`) relative to packet timestamps are purged.

---

## Attack Detectors

PacketWarden features 3 streaming detectors using sliding windows backed by `collections.deque` with bounded memory:

| Detector | What It Detects | Threshold & Rationale | Severity |
| :--- | :--- | :--- | :--- |
| **PortScanDetector** | Horizontal sweeps & vertical port scans | Contacts &ge; 15 distinct ports or hosts within 10s. Distinguishes stealth SYN scans (&ge;80% pure SYNs) from legitimate applications (which complete handshakes). | HIGH (SYN) / MEDIUM |
| **SynFloodDetector** | TCP SYN half-open resource exhaustion | &ge; 50 SYNs targeting a destination within 5s with completion ratio &le; 15%. Normal traffic completes handshakes; attack bursts leave states half-open. | HIGH |
| **DnsAnomalyDetector** | Data exfiltration & DNS tunneling | 1. Query length > 65 chars (RFC 1035 label limit is 63 chars; exfiltration payload indicator).<br>2. Rate &ge; 30 queries/10s per host.<br>3. &ge; 15 distinct subdomains under same parent domain within 10s (tunneling heuristic). | HIGH / MEDIUM |

---

## Performance & Benchmark

Run `python benchmark.py` from the repository root. Each workload uses 3,000 packets.
The table shows median throughput from three full analysis runs on Linux with
Python 3.13.13, excluding capture generation. Both revisions used the same benchmark script.

| Workload | Before (737be2d) | Deadline queue |
| --- | ---: | ---: |
| Distinct TCP SYNs | 936.8 packets/s | 5,160.1 packets/s |
| One TCP handshake followed by repeated ACKs | 5,487.7 packets/s | 5,417.4 packets/s |

The queue avoids scanning every active connection on each packet. Its largest gain
here was on the growing table. The single-flow workload was 1.3% slower in this run.

---

## Threat Model and Limitations

### What PacketWarden Simulates and Detects:
- Simulates egress/ingress IP and port access control policies.
- Classifies replies to admitted flows as stateful matches.
- Reports untracked TCP replies as denied in stateful mode.
- Identifies scanning sweeps, SYN flood half-open volumetric attacks, and DNS tunneling/exfiltration.

### Known Limitations:
1. **IPv6:** Current implementation parses and tracks IPv4 only; IPv6 packets are accounted for under `non_ip_packets`.
2. **IP Fragmentation:** PacketWarden does not reassemble fragmented IP packets (vulnerable to fragmentation overlap evasion).
3. **TCP Sequence Validation:** Does not validate 32-bit TCP sequence numbers or ACK validation windows (vulnerable to in-window spoofing).
4. **Application Layer Payloads:** Deep packet inspection (DPI) for encrypted TLS/HTTPS payload inspection is not performed.
