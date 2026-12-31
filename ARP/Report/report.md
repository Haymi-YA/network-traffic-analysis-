# Project 1: Local Network Discovery Analysis (Ethernet & ARP)

## Project Overview
This project analyzes Address Resolution Protocol (ARP) traffic on a local area network (LAN) using Wireshark to understand Layer 2 device discovery and distinguish normal background traffic from potential scanning behavior.

## Investigation Objectives
- Capture and isolate ARP frames using Wireshark display filters.
- Verify the difference between broadcast ARP Requests and unicast ARP Replies.
- Evaluate packet timing to assess whether multi-target ARP traffic resembles normal activity or an automated scan.

## Lab Environment and Tools
- **Tool:** Wireshark
- **Traffic Type:** Live local network capture (Layer 2 / Ethernet & ARP)
- **Privacy Note:** Real MAC addresses and IP addresses are redacted from this report.

## Methodology & Wireshark Filters
- `arp` — Used to remove non-ARP traffic and isolate local address resolution frames.
- `arp.opcode == 2` — Used to verify the presence of ARP Reply packets (opcode 2).

## Observations and Evidence
- **Packet Count:** 8 ARP frames observed over a 34.7-second window (`01:18:52` to `01:19:27` UTC).
- **Addressing:** Request frames used Ethernet destination `ff:ff:ff:ff:ff:ff` (Broadcast) asking for 7 different target IP addresses from a single sender IP. Only 1 target device replied.
- **Timing:** Most frames were separated by 1.9 to 11.6 seconds. Two frames occurred simultaneously at `01:19:02.350` (0.05 ms apart).

## Security Analysis & Findings
- **Observed Behavior:** Slow, irregular spacing across 34.7 seconds is consistent with normal local background lookups rather than a high-speed automated ARP scan.
- **Limitations:** Packet timing and ARP headers alone cannot confirm which application generated each request. Further host-level logs would be required for full attribution.

## Lessons Learned
- Ethernet switches require MAC addresses, while applications rely on IP addresses; ARP links the two.
- Always inspect timestamps alongside request counts before labeling multi-target ARP traffic as a network scan.
- Redact sensitive identifiers (MAC and IP addresses) before publishing packet analysis findings.
