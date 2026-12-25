"""Generates a small valid sample capture for examples/ and runs performance benchmark."""

import os
import time
from statistics import median
from tempfile import TemporaryDirectory

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from packetwarden.cli import run_analysis
from tests.helpers import make_dns_query, make_icmp_echo, make_tcp_handshake


def generate_sample_pcap(path: str) -> None:
    """Generate small (<1MB) realistic multi-protocol capture file for examples/."""
    packets = []
    base_t = 1700000000.0

    # 1. Normal web traffic (Handshake + data)
    for i in range(5):
        handshake = make_tcp_handshake(
            src_ip=f"192.168.1.{10+i}",
            dst_ip="93.184.216.34",
            sport=40000 + i,
            dport=443,
            base_time=base_t + i * 2,
        )
        packets.extend(handshake)

    # 2. DNS queries with matching server replies (demonstrating stateful UDP return flow)
    dns_domains = ["google.com", "github.com", "python.org", "wikipedia.org"]
    for idx, domain in enumerate(dns_domains):
        cport = 53000 + idx
        t_query = base_t + 15.0 + (idx * 0.5)
        # Client query (outbound)
        packets.append(
            make_dns_query(
                qname=domain,
                src_ip="192.168.1.15",
                dst_ip="8.8.8.8",
                sport=cport,
                dport=53,
                time=t_query,
            )
        )
        # Server response (inbound reply permitted statefully)
        packets.append(
            make_dns_query(
                qname=domain,
                src_ip="8.8.8.8",
                dst_ip="192.168.1.15",
                sport=53,
                dport=cport,
                time=t_query + 0.05,
            )
        )

    # 3. ICMP ping
    packets.append(make_icmp_echo(src_ip="192.168.1.20", dst_ip="1.1.1.1", time=base_t + 20.0))

    # 4. Port scan attempt by external reconnaissance IP
    for p in range(1, 18):
        syn = (
            Ether()
            / IP(src="203.0.113.55", dst="192.168.1.1")
            / TCP(sport=50000 + p, dport=p * 50, flags="S")
        )
        syn.time = base_t + 25.0 + (p * 0.05)
        packets.append(syn)

    wrpcap(path, packets)
    print(f"Generated sample capture: {path} ({len(packets)} packets, {os.path.getsize(path)} bytes)")


def benchmark_throughput(num_packets: int = 3000) -> None:
    """Measure the full analysis pipeline, excluding capture generation."""
    if num_packets < 3:
        raise ValueError("Need at least three packets for a TCP handshake")
    with TemporaryDirectory() as directory:
        path = os.path.join(directory, "benchmark.pcap")
        for workload in ("distinct SYNs", "established TCP"):
            if workload == "distinct SYNs":
                packets = []
                for i in range(num_packets):
                    packet = (
                        Ether()
                        / IP(src=f"10.0.{i % 250}.{(i // 250) % 250}", dst="192.168.1.1")
                        / TCP(sport=1024 + i % 60000, dport=80, flags="S")
                    )
                    packet.time = 1000 + i * 0.001
                    packets.append(packet)
            else:
                packets = make_tcp_handshake()
                for i in range(num_packets - 3):
                    packet = packets[2].copy()
                    packet.time = 1000.03 + i * 0.001
                    packets.append(packet)
            for packet in packets:
                packet[Ether].src = "02:00:00:00:00:01"
                packet[Ether].dst = "ff:ff:ff:ff:ff:ff"
            wrpcap(path, packets)
            timings = []
            for _ in range(3):
                start = time.perf_counter()
                report = run_analysis(path)
                timings.append(time.perf_counter() - start)
                assert report.parse_stats.parsed_packets == num_packets
            print(f"{workload} ({num_packets} packets): {num_packets / median(timings):.1f} pps")


if __name__ == "__main__":
    benchmark_throughput()
