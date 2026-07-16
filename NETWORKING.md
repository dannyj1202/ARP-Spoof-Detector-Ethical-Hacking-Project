# Networking — ARP Protocol Deep Dive

This document explains the ARP protocol mechanics, why it is exploitable, and how each
detection rule maps to the underlying protocol behavior.

---

## The ARP Protocol (RFC 826, 1982)

ARP — Address Resolution Protocol — solves the following problem: your computer knows
the IP address of a host it wants to reach, but Ethernet requires a MAC address to
actually deliver a frame. ARP translates between them.

### ARP Header Structure

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          HTYPE (1=Ethernet)   |          PTYPE (0x0800=IPv4)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   HLEN (6)    |   PLEN (4)    |           OPER (1 or 2)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    SHA (sender hardware address)               |
|                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                               |    SPA (sender protocol addr) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           (SPA continued)     |    THA (target hardware addr) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    (THA continued)                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    TPA (target protocol address)              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field | Scapy name | Meaning |
|---|---|---|
| OPER=1 | `op=1` (WHO_HAS) | ARP Request: "Who has `tpa`? Tell `spa`" |
| OPER=2 | `op=2` (IS_AT) | ARP Reply: "`spa` is at `sha`" |
| SHA | `hwsrc` | Sender's MAC address |
| SPA | `psrc` | Sender's IP address |
| THA | `hwdst` | Target's MAC (zeroes in a request) |
| TPA | `pdst` | Target's IP address |

### The ARP Exchange

```
Host A wants to talk to 192.168.1.1 (the gateway):

1. Host A broadcasts WHO_HAS:
   src MAC: aa:bb:cc:dd:ee:02  (Host A MAC)
   dst MAC: ff:ff:ff:ff:ff:ff  (broadcast)
   SHA: aa:bb:cc:dd:ee:02      (Host A MAC)
   SPA: 192.168.1.100          (Host A IP)
   THA: 00:00:00:00:00:00      (unknown)
   TPA: 192.168.1.1            (target gateway)

2. Gateway unicasts IS_AT back to Host A:
   src MAC: aa:bb:cc:dd:ee:01  (Gateway MAC)
   dst MAC: aa:bb:cc:dd:ee:02  (Host A)
   SHA: aa:bb:cc:dd:ee:01      (Gateway MAC)
   SPA: 192.168.1.1            (Gateway IP)
   THA: aa:bb:cc:dd:ee:02      (Host A MAC)
   TPA: 192.168.1.100          (Host A IP)

3. Host A updates its ARP cache:
   192.168.1.1 → aa:bb:cc:dd:ee:01
```

### Why ARP Has No Authentication

ARP was designed in 1982 for small, trusted LANs where every host was a mainframe
terminal operated by the same organization. There is no:
- Cryptographic signature on ARP packets
- Certificate or key exchange
- Challenge/response protocol
- Sequence number to prevent replay

Any host on a LAN segment can send an ARP IS_AT claiming any IP↔MAC mapping, and
every other host will believe it.

---

## ARP Cache Poisoning — Step by Step

The attacker (MAC `de:ad:be:ef:00:01`) wants to intercept traffic between Host A
and the Gateway:

```
Step 1: Normal state
   Host A ARP cache: 192.168.1.1 → aa:bb:cc:dd:ee:01 (gateway)

Step 2: Attacker sends forged IS_AT to Host A:
   SHA: de:ad:be:ef:00:01   ← attacker MAC
   SPA: 192.168.1.1         ← claims to BE the gateway
   THA: aa:bb:cc:dd:ee:02
   TPA: 192.168.1.100

   Host A ARP cache: 192.168.1.1 → de:ad:be:ef:00:01  ← POISONED

Step 3: Attacker also sends forged IS_AT to the Gateway:
   SHA: de:ad:be:ef:00:01   ← attacker MAC
   SPA: 192.168.1.100       ← claims to BE Host A
   THA: aa:bb:cc:dd:ee:01
   TPA: 192.168.1.1

   Gateway ARP cache: 192.168.1.100 → de:ad:be:ef:00:01  ← POISONED

Step 4: Full MITM established:
   Host A → [traffic for 192.168.1.1] → Attacker → Gateway → Internet
                                              ↑
                                     decrypts/reads/forwards
```

This is MITRE ATT&CK **T1557.002 (Adversary-in-the-Middle: ARP Cache Poisoning)**.

---

## Gratuitous ARP

A **gratuitous ARP** is an IS_AT reply where `SPA == TPA` (sender IP equals target IP).
The host is essentially broadcasting: "My IP is X, and my MAC is Y" without anyone
asking.

**Legitimate uses:**
- Host boot: announcing presence on the network and checking for IP conflicts
- NIC replacement: updating all caches after a MAC change
- VRRP/HSRP failover: virtual router announcing new active MAC

**Malicious use:**
An attacker broadcasts gratuitous ARP IS_AT packets to continuously re-poison every
host's ARP cache. Because ARP entries expire (Linux default: 60s stale, ~5min in-use),
the attacker must keep sending to maintain the poisoned state. The rate at which they
must do so (typically 1–10 packets/sec) is far higher than legitimate gratuitous ARP
activity (1–3 packets at boot).

**Detection:** RULE-003 (Gratuitous ARP Flood) catches this by rate-limiting gratuitous
ARP events per IP within a sliding window.

---

## Why the BPF Filter `"arp"` is Efficient

The Ethernet frame header contains a 16-bit **EtherType** field:
- `0x0800` = IPv4
- `0x0806` = ARP  ← what we want
- `0x86DD` = IPv6

The BPF expression `"arp"` compiles to a program that checks `EtherType == 0x0806` and
discards the frame if false. This check runs inside the kernel's packet socket layer —
before any data is copied to userspace.

```
Without BPF:  NIC → kernel → [copy all frames] → Python → check EtherType → discard 99%
With BPF:     NIC → kernel → [BPF: check EtherType] → [copy ARP only] → Python
```

On a 1 Gbps network with 100,000 pkt/s mixed traffic and 0.1% ARP:
- Without BPF: Python receives 100,000 pkt/s, processes all, discards 99,900
- With BPF: Python receives ~100 pkt/s (ARP only)

The reduction in userspace CPU is roughly proportional to the fraction of ARP traffic —
on typical enterprise networks, this is a **100–1000x reduction**.

---

## MITRE ATT&CK Mapping

| Rule | Technique | Sub-technique |
|---|---|---|
| RULE-001 MAC Mismatch | T1557 — Adversary-in-the-Middle | T1557.002 — ARP Cache Poisoning |
| RULE-002 Gateway Impersonation | T1557 — Adversary-in-the-Middle | T1557.002 — ARP Cache Poisoning |
| RULE-003 Gratuitous ARP Flood | T1557 — Adversary-in-the-Middle | T1557.002 — ARP Cache Poisoning |
| RULE-004 MAC Flapping | T1557 — Adversary-in-the-Middle | T1557.002 — ARP Cache Poisoning |
| RULE-005 IP Sprawl | T1557 — Adversary-in-the-Middle | T1557.002 — ARP Cache Poisoning |
| RULE-006 Reply Rate Anomaly | T1046 — Network Service Discovery | — |

### T1557.002 Reference

> **ARP Cache Poisoning:** Adversaries may poison Address Resolution Protocol (ARP)
> caches to position themselves between the communication of two or more networked devices.
> This activity may be used to enable follow-on behaviors such as Network Sniffing or
> Transmitted Data Manipulation.
>
> — https://attack.mitre.org/techniques/T1557/002/

---

## Defensive Controls (Complementary to Detection)

| Control | Effectiveness | Deployment Complexity |
|---|---|---|
| Dynamic ARP Inspection (DAI) | High — validates ARP against DHCP binding table | Requires managed switch |
| 802.1X port authentication | High — only authenticated devices on network | Requires RADIUS infrastructure |
| Static ARP entries for critical hosts | Very high for pinned hosts | Manual, doesn't scale |
| Network segmentation (VLANs) | Medium — limits blast radius | Moderate |
| End-to-end encryption (TLS, SSH) | High — MITM can intercept but not decrypt | Application-level |

`arpspoofdetection` provides **detection** (alerting when poisoning occurs). The controls
above provide **prevention** (making poisoning harder or impossible). Both layers are
recommended: prevention as the primary defense, detection for when prevention fails.
