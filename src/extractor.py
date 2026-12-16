#!/usr/bin/env python3
"""Extract structured flow and DNS telemetry from PCAP files using TShark."""

import subprocess
from pathlib import Path
import pandas as pd


FLOW_FIELDS = [
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "tcp.dstport",
    "udp.dstport",
    "ip.proto",
    "frame.len",
    "tcp.flags",
    "tls.handshake.extensions_server_name",
    "http.host",
    "http.request.uri",
]

DNS_FIELDS = [
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "dns.qry.name",
    "dns.qry.type",
    "dns.flags.rcode",
]


def _run_tshark(pcap_path: Path, fields: list[str], display_filter: str) -> list[list[str]]:
    if not pcap_path.exists():
        raise FileNotFoundError(f"PCAP not found: {pcap_path}")

    cmd = [
        "tshark",
        "-n",
        "-r", str(pcap_path),
        "-Y", display_filter,
        "-T", "fields",
        "-E", "separator=\t",
        "-E", "occurrence=f",
    ]
    for field in fields:
        cmd.extend(["-e", field])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    rows = []
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < len(fields):
            parts.extend([""] * (len(fields) - len(parts)))
        rows.append(parts[: len(fields)])
    return rows


def extract_flows(pcap_path: Path) -> pd.DataFrame:
    """Extract IPv4 TCP/UDP session packets with TLS SNI and HTTP context."""
    rows = _run_tshark(pcap_path, FLOW_FIELDS, "ip && (tcp || udp)")
    df = pd.DataFrame(rows, columns=FLOW_FIELDS)
    if df.empty:
        return df

    df["ts"] = pd.to_numeric(df["frame.time_epoch"], errors="coerce")
    df["frame_len"] = pd.to_numeric(df["frame.len"], errors="coerce").fillna(0).astype(int)
    df["dst_port"] = df["tcp.dstport"].where(df["tcp.dstport"] != "", df["udp.dstport"])
    df["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce").fillna(0).astype(int)
    df["proto"] = df["ip.proto"].map({"6": "tcp", "17": "udp"}).fillna(df["ip.proto"])

    return df.dropna(subset=["ts", "ip.src", "ip.dst"])


def extract_dns(pcap_path: Path) -> pd.DataFrame:
    """Extract DNS queries (qr == 0) for entropy and tunneling analysis."""
    rows = _run_tshark(pcap_path, DNS_FIELDS, "dns.flags.response == 0 && dns.qry.name")
    df = pd.DataFrame(rows, columns=DNS_FIELDS)
    if df.empty:
        return df

    df["ts"] = pd.to_numeric(df["frame.time_epoch"], errors="coerce")
    return df.dropna(subset=["ts", "ip.src", "dns.qry.name"])
