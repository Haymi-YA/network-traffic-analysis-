# Internet Connectivity and ICMP Analysis

## Project Overview
This project analyzes Internet Control Message Protocol (ICMP) Echo traffic in Wireshark using a sample packet capture to evaluate Layer 3 reachability, response TTL values, and packet loss.

## Investigation Objectives
- Filter and isolate ICMP ping traffic using Wireshark display filters.
- Distinguish ICMP Echo Requests (Type 8) from Echo Replies (Type 0).
- Identify packet loss and compare returning Time To Live (TTL) values across multiple destinations.

## Lab Environment and Tools
- **Tool:** Wireshark
- **Source:** Wireshark sample capture (ICMP ping traffic)
- **Privacy Note:** Sample capture addresses (`192.168.43.9` and public DNS/test IPs) are retained for reference.

## Methodology & Wireshark Filters
- `icmp` — Isolated all ICMP Echo Requests and Replies from the capture.
- `icmp.type == 8` / `icmp.type == 0` — Used to verify request and reply types.

## Observations and Evidence
- **Traffic Pattern:** Source `192.168.43.9` sent 3 consecutive 98-byte Echo Requests (spaced ~1 second apart) to four public IP addresses: `8.8.8.8`, `8.8.4.4`, `4.2.2.2`, and `174.137.42.65`.
- **Packet Loss:** `8.8.8.8`, `4.2.2.2`, and `174.137.42.65` returned 3/3 replies. `8.8.4.4` returned only 1/3 replies (Packets 12 and 15 marked `no response found!`).
- **TTL Comparison:** All requests started with `ttl=64`. Returning replies showed `ttl=40` (`8.8.8.8`, `8.8.4.4`), `ttl=50` (`4.2.2.2`), and `ttl=48` (`174.137.42.65`).

## Security Analysis & Findings
- **Observed Behavior:** Small 98-byte packets sent at 1-second intervals to well-known public IP addresses are consistent with normal connectivity troubleshooting rather than a high-speed ping sweep.
- **Limitations:** ICMP headers alone cannot confirm whether the 2 missed replies from `8.8.4.4` were caused by congestion, routing drops, or rate limiting.

## Lessons Learned
- `no response found!` in Wireshark does not automatically prove a server is offline; intermittent drops or firewall rules can cause missing replies.
- Comparing request and reply TTL values helps analysts verify normal Layer 3 routing behavior.
