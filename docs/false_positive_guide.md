# False-Positive Field Guide: C2 Beaconing & DNS Tunneling

Periodic network traffic is common in normal operating systems and applications. Scoring raw packet intervals alone produces heavy false positives.

## 1. Local Multicast, mDNS, and LAN Device Polling
* **Symptom:** Low inter-arrival time dispersion (`iat_disp` near `0.000`) with small, regular packets or UDP multicast/broadcasts (`224.0.0.251`, `239.255.255.250`, `255.255.255.255`) or local LAN peers (`10.0.0.0/8`, `192.168.0.0/16`).
* **Example observed:** Local cast/media device polling (`10.0.0.30 -> 10.0.0.95:8009` at ~5s intervals) and mDNS queries (`_googlecast._tcp.local`, `_companion-link._tcp.local`).
* **Handling:** Filter multicast/broadcast addresses and separate RFC1918 LAN chatter from external C2 hunts using `allowed_cidrs` in `config/allowlist.yaml`.

## 2. Ephemeral Return Ports (Reverse-Direction Flows)
* **Symptom:** When a client makes repeated outbound requests to a server or service, return packets arrive on high client ephemeral ports (`>= 32768` on many Linux configurations), creating mirror entries with identical timing scores.
* **Handling:** Set `ignore_ephemeral_dst_ports_above: 32768` when hunting outbound C2 destinations. (Note: keep a separate hunt profile when investigating inbound backdoors or reverse shells listening on high ports.)

## 3. Legitimate App & VPN Control-Plane Heartbeats
* **Symptom:** Steady intervals (e.g., 15s–60s) and consistent payload sizes over TLS (`SNI` visible).
* **Example observed:** VPN control/API checks (`api.nordvpn.com`) and mobile/social telemetry endpoints (`mon16-normal-useast5.tiktokv.us`).
* **Handling:** Verify SNI/domain ownership and add explicit entries with a documented reason in `config/allowlist.yaml` rather than blindly lowering sensitivity across the whole detector.

## 4. High-Entropy DNS Limitations
* **Symptom:** Legitimate CDNs, cloud storage, telemetry, or DoH/mDNS traffic can generate long or varied hostnames.
* **Handling:** Require **all three** signals together—high Shannon entropy (`>= 3.1`), high subdomain uniqueness (`>= 0.5`), and minimum query volume (`>= 10`)—before surfacing a DNS tunnel candidate, and always inspect raw queries before blocking.
