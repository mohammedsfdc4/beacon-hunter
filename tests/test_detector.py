import numpy as np
import pandas as pd
from src.detector import coalesce_sessions, score_beacons, score_dns_tunnels, shannon_entropy


def test_coalesce_sessions_merges_bursts():
    ts = np.array([100.0, 100.2, 100.5, 160.0, 160.3, 220.1])
    lengths = np.array([66, 120, 300, 66, 110, 66])
    sess_ts, sess_bytes = coalesce_sessions(ts, lengths, gap_sec=1.5)
    assert len(sess_ts) == 3
    assert sess_bytes.tolist() == [486, 176, 66]


def test_score_beacons_detects_periodic_flow():
    rows = []
    for i in range(6):
        rows.append({
            "ts": 1000.0 + i * 30.0,
            "ip.src": "10.0.0.30",
            "ip.dst": "198.51.100.50",
            "dst_port": 443,
            "proto": "tcp",
            "frame_len": 240,
            "tls.handshake.extensions_server_name": "cdn-update-check.example",
            "http.host": "",
        })
    df = pd.DataFrame(rows)
    scored = score_beacons(df, min_sessions=5, apply_allowlist=False)
    assert not scored.empty
    assert scored.iloc[0]["beacon_score"] >= 0.90


def test_score_dns_tunnels_detects_high_entropy_labels():
    rows = []
    for i in range(15):
        label = f"x9k2m7p4q8w1z5v3n6b0c4t8r2y{i:02d}"
        rows.append({
            "ts": 2000.0 + i * 10.0,
            "ip.src": "10.0.0.30",
            "dns.qry.name": f"{label}.exfil-test.invalid",
        })
    df = pd.DataFrame(rows)
    found = score_dns_tunnels(df, min_queries=10)
    assert not found.empty
    assert shannon_entropy(rows[0]["dns.qry.name"].split(".")[0]) > 3.1


def test_allowlist_suppresses_matching_sni():
    rows = []
    for i in range(6):
        rows.append({
            "ts": 1000.0 + i * 15.0,
            "ip.src": "10.0.0.30",
            "ip.dst": "104.19.159.190",
            "dst_port": 443,
            "proto": "tcp",
            "frame_len": 66,
            "tls.handshake.extensions_server_name": "api.nordvpn.com",
            "http.host": "",
        })
    df = pd.DataFrame(rows)
    allow = {
        "ignore_ephemeral_dst_ports_above": 32768,
        "allowed_sni_suffixes": [{"suffix": "nordvpn.com", "reason": "VPN API"}],
        "allowed_cidrs": [],
    }
    scored = score_beacons(df, min_sessions=5, allowlist=allow, apply_allowlist=True)
    assert scored.empty
