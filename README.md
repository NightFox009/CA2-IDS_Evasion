# IDS Evasion — Attack Scripts

Proof-of-concept scripts used to test how the open-source IDS **Suricata 8.0.0**
holds up against four classic evasion techniques, and the countermeasures that
restore detection. Produced for an academic assignment on a controlled, isolated lab.

> ⚠️ **For authorised lab use only.** These scripts target a controlled testbed
> victim (`10.0.0.100`) and carry a harmless marker string (`NETSEC-T<n>`) in
> place of real exploit content. Running them against any system you do not own
> or have explicit permission to test is illegal. They are published for
> reproducibility and education, not operational use.

## Acknowledgment / AI use

These scripts were developed with **AI assistance (Anthropic's Claude)** as part
of a network security coursework assignment. The testbed configuration, execution,
debugging, and verification of all results were carried out by the author. The
code is published here for reproducibility; it should not be presented as unaided
original work.

## Testbed
- **Attacker:** Kali Linux `10.0.0.25/24` (runs these scripts)
- **Sensor:** Ubuntu 26.04, Suricata 8.0.0, inline transparent Layer-2 bridge (`br0`)
- **Victim:** Windows 11 / IIS `10.0.0.100/24`
- Isolated, internet-free Hyper-V host; single `/24` subnet.

## The four techniques
| # | Script | Technique | Evades | Countermeasure |
|---|--------|-----------|--------|----------------|
| 1 | `overlap_t1.py` | IP fragmentation overlap | content signature | overlap-anomaly rule (`decode-event:ipv4.frag_overlap`) |
| 2 | `overlap_t2.py` | TCP segment overlap | content signature | stream overlap-anomaly rule (`stream-event:reassembly_overlap_different_data`) |
| 3 | `t3_http_obfuscation.sh` | HTTP URI percent-encoding | raw-byte signature | normalised-URI match (`http.uri`) |
| 4 | `slow_t4.py` | low-and-slow timing + fragmentation | timed-out reassembly | align `defrag.timeout` to the host |

Each technique follows a three-phase loop: **baseline** (detected) → **evasion**
(missed) → **countermeasure** (detected again).

## Requirements
- Python 3 + Scapy (`pip install scapy`) for techniques 1, 2 and 4
- `curl` for technique 3
- Run the Scapy scripts as root (e.g. `sudo python3 overlap_t1.py`)

## Suricata rules
`rules/local.rules` contains the four baseline content signatures and the three
countermeasure rules (sids 9000011–9000014 and 9000111–9000113). Copy into
`/var/lib/suricata/rules/local.rules` on the sensor and restart Suricata.

## Technique-specific notes
- **T2** needs the kernel's RSTs suppressed so the crafted stream survives:
  `sudo iptables -A OUTPUT -p tcp --tcp-flags RST RST -d 10.0.0.100 -j DROP`
  (remove with `-D` afterwards).
- **T3** was run as individual `curl` commands during testing; `t3_http_obfuscation.sh`
  bundles those same commands for convenience.
- **T4** requires the sensor's `defrag.timeout` lowered (e.g. to 5s) to model a
  sensor whose reassembly window is shorter than the host's; the countermeasure
  raises it above the victim's ~60s window.
- Disable NIC offloads on the sensor bridge first, or Suricata may not capture
  fragmented traffic: `sudo ethtool -K <iface> gro off lro off tso off gso off`.
