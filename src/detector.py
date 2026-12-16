#!/usr/bin/env python3
"""Statistical C2 beacon and DNS tunneling detection engine."""

import ipaddress
import math
from collections import Counter
from pathlib import Path
import numpy as np
import pandas as pd
import yaml


def load_allowlist(path: Path | None) -> dict:
    if not path or not path.exists():
        return {
            "ignore_ephemeral_dst_ports_above": 0,
            "allowed_sni_suffixes": [],
            "allowed_cidrs": [],
        }
    with path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data


def _in_allowed_cidr(ip_str: str, networks: list[ipaddress._BaseNetwork]) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in networks)
    except ValueError:
        return False


def shannon_entropy(label: str) -> float:
    if not label:
        return 0.0
    counts = Counter(label)
    length = len(label)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def coalesce_sessions(
    timestamps: np.ndarray, lengths: np.ndarray, gap_sec: float = 1.5
) -> tuple[np.ndarray, np.ndarray]:
    """Collapse multi-packet TLS/HTTP bursts into logical check-in events."""
    order = np.argsort(timestamps)
    ts_sorted = timestamps[order]
    len_sorted = lengths[order]

    session_starts = [ts_sorted[0]]
    session_bytes = [len_sorted[0]]

    for t, b in zip(ts_sorted[1:], len_sorted[1:]):
        if (t - session_starts[-1]) <= gap_sec:
            session_bytes[-1] += b
        else:
            session_starts.append(t)
            session_bytes.append(b)

    return np.array(session_starts), np.array(session_bytes)


def score_beacons(
    flows_df: pd.DataFrame,
    min_sessions: int = 5,
    allowlist: dict | None = None,
    apply_allowlist: bool = True,
) -> pd.DataFrame:
    if flows_df.empty:
        return pd.DataFrame()

    allow = allowlist or load_allowlist(None)
    ephemeral_min = int(allow.get("ignore_ephemeral_dst_ports_above", 0) or 0) if apply_allowlist else 0
    sni_suffixes = (
        [entry["suffix"].lower() for entry in allow.get("allowed_sni_suffixes", []) if entry.get("suffix")]
        if apply_allowlist
        else []
    )
    networks = []
    if apply_allowlist:
        for entry in allow.get("allowed_cidrs", []):
            cidr = entry.get("cidr")
            if cidr:
                try:
                    networks.append(ipaddress.ip_network(cidr, strict=False))
                except ValueError:
                    continue

    mask = (
        ~flows_df["ip.dst"].str.startswith(("224.", "239.", "255."))
        & (flows_df["dst_port"] != 53)
        & (flows_df["dst_port"] != 5353)
    )
    if ephemeral_min > 0:
        mask &= flows_df["dst_port"] < ephemeral_min

    df = flows_df[mask].copy()

    records = []
    for (src, dst, dport, proto), grp in df.groupby(["ip.src", "ip.dst", "dst_port", "proto"]):
        if apply_allowlist and networks:
            if _in_allowed_cidr(src, networks) and _in_allowed_cidr(dst, networks):
                continue

        if len(grp) < min_sessions:
            continue

        sess_ts, sess_bytes = coalesce_sessions(
            grp["ts"].to_numpy(dtype=float),
            grp["frame_len"].to_numpy(dtype=float),
        )
        if len(sess_ts) < min_sessions:
            continue

        iats = np.diff(sess_ts)
        median_iat = float(np.median(iats))
        if median_iat <= 0:
            continue

        mad_iat = float(np.median(np.abs(iats - median_iat)))
        iat_dispersion = mad_iat / median_iat
        iat_score = max(0.0, 1.0 - min(iat_dispersion, 1.0))

        median_bytes = float(np.median(sess_bytes))
        mad_bytes = float(np.median(np.abs(sess_bytes - median_bytes)))
        byte_dispersion = (mad_bytes / median_bytes) if median_bytes > 0 else 0.5
        size_score = max(0.0, 1.0 - min(byte_dispersion, 1.0))

        beacon_score = round((0.65 * iat_score) + (0.35 * size_score), 3)

        snis = [s.lower() for s in grp["tls.handshake.extensions_server_name"].unique() if s]
        hosts = [h.lower() for h in grp["http.host"].unique() if h]

        if apply_allowlist and sni_suffixes and any(s.endswith(suf) for s in snis for suf in sni_suffixes):
            continue

        meta = f"SNI={snis[0]}" if snis else (f"HTTP={hosts[0]}" if hosts else "raw/encrypted")

        records.append({
            "src_ip": src,
            "dst_ip": dst,
            "dst_port": int(dport),
            "proto": proto,
            "sessions": len(sess_ts),
            "median_iat_s": round(median_iat, 2),
            "iat_disp": round(iat_dispersion, 3),
            "median_bytes": int(median_bytes),
            "beacon_score": beacon_score,
            "metadata": meta,
        })

    out = pd.DataFrame(records)
    if not out.empty:
        out = out.sort_values(by=["beacon_score", "sessions"], ascending=[False, False])
    return out


def score_dns_tunnels(dns_df: pd.DataFrame, min_queries: int = 10) -> pd.DataFrame:
    if dns_df.empty:
        return pd.DataFrame()

    findings = []
    for src, grp in dns_df.groupby("ip.src"):
        domain_buckets: dict[str, list[str]] = {}
        for qname in grp["dns.qry.name"]:
            parts = qname.lower().rstrip(".").split(".")
            if len(parts) < 3:
                continue
            base = ".".join(parts[-2:])
            sub = ".".join(parts[:-2])
            domain_buckets.setdefault(base, []).append(sub)

        for base, subs in domain_buckets.items():
            if len(subs) < min_queries:
                continue
            unique_subs = set(subs)
            uniq_ratio = len(unique_subs) / len(subs)
            avg_len = float(np.mean([len(s) for s in unique_subs]))
            avg_ent = float(np.mean([shannon_entropy(s) for s in unique_subs]))

            if avg_ent >= 3.1 and uniq_ratio >= 0.5 and avg_len >= 10:
                findings.append({
                    "src_ip": src,
                    "base_domain": base,
                    "queries": len(subs),
                    "unique_subs": len(unique_subs),
                    "avg_sub_len": round(avg_len, 1),
                    "shannon_entropy": round(avg_ent, 3),
                    "sample": f"{next(iter(unique_subs))[:32]}.{base}",
                })

    out = pd.DataFrame(findings)
    if not out.empty:
        out = out.sort_values(by="shannon_entropy", ascending=False)
    return out
