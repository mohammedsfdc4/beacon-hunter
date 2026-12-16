# beacon-hunter

Passive network threat-hunting CLI (tshark + Python) for spotting periodic C2 beaconing and high-entropy DNS tunneling in PCAP captures while filtering routine application and LAN noise.

## Components
- src/extractor.py: Extracts IPv4 flow and DNS telemetry via tshark.
- src/detector.py: Coalesces burst sessions, scores IAT/byte dispersion via MAD, and measures DNS subdomain Shannon entropy.
- config/allowlist.yaml: Audited suppression rules for multicast, ephemeral ports, LAN CIDRs, and verified SNIs.
- docs/false_positive_guide.md: Real baseline false-positive breakdown.

## Quickstart
1. source .venv/bin/activate
2. python src/hunt.py pcaps/real/sample_c2_subset.pcap --min-sessions 3
3. PYTHONPATH=. pytest -v
