#!/usr/bin/env python3
"""CLI entrypoint for beacon-hunter."""

import argparse
from pathlib import Path
from extractor import extract_flows, extract_dns
from detector import load_allowlist, score_beacons, score_dns_tunnels


def main() -> None:
    parser = argparse.ArgumentParser(description="Hunt C2 beacons and DNS tunnels in PCAP files.")
    parser.add_argument("pcap", type=Path, help="Path to .pcap or .pcapng file")
    parser.add_argument("--min-sessions", type=int, default=4, help="Minimum coalesced sessions to score")
    parser.add_argument("--threshold", type=float, default=0.70, help="Score threshold to flag candidates")
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=Path("config/allowlist.yaml"),
        help="Path to allowlist YAML configuration",
    )
    parser.add_argument(
        "--no-allowlist",
        action="store_true",
        help="Disable allowlist suppression for raw/untuned hunting",
    )
    args = parser.parse_args()

    print(f"[*] Parsing {args.pcap} via tshark...")
    flows = extract_flows(args.pcap)
    dns = extract_dns(args.pcap)
    print(f"[*] Extracted {len(flows)} IP packets and {len(dns)} DNS queries.")

    allow = load_allowlist(None if args.no_allowlist else args.allowlist)
    beacons = score_beacons(
        flows,
        min_sessions=args.min_sessions,
        allowlist=allow,
        apply_allowlist=not args.no_allowlist,
    )

    print("\n=== BEACON CANDIDATES (ABOVE THRESHOLD) ===")
    if beacons.empty:
        print("No flows met minimum session threshold.")
    else:
        flagged = beacons[beacons["beacon_score"] >= args.threshold]
        print(flagged.to_string(index=False) if not flagged.empty else "None above threshold.")
        print("\n--- Top 10 Evaluated Flows ---")
        print(beacons.head(10).to_string(index=False))

    tunnels = score_dns_tunnels(dns)
    print("\n=== DNS TUNNELING CANDIDATES ===")
    if tunnels.empty:
        print("No high-entropy DNS tunneling candidates detected.")
    else:
        print(tunnels.to_string(index=False))


if __name__ == "__main__":
    main()
