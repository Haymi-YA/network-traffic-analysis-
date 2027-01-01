# Project 3: TCP Session Lifecycle Analysis

## Project Overview
This project analyzes Transmission Control Protocol (TCP) traffic in Wireshark using a sample packet capture to verify the three-way handshake, data transfer, graceful shutdown, and a missing packet artifact.

## Investigation Objectives
- Identify and trace a complete TCP three-way handshake (`SYN`, `SYN-ACK`, `ACK`).
- Verify data transfer acknowledgments (`PSH, ACK` and sequence/acknowledgment numbers).
- Identify the graceful close sequence (`FIN, ACK`) and explain missing packets in a capture.

## Lab Environment and Tools
- **Tool:** Wireshark
- **Source:** Wireshark sample capture (TCP sessions on port `2000`)

## Methodology & Wireshark Filters
- `tcp.flags.syn == 1` — Isolated connection setup packets.
- `tcp.port == 2000` — Focused analysis on the target service port.

## Observations and Evidence
- **Endpoints:** Client `192.168.200.135` (ephemeral ports `6711`, `6712`, `6713`) connected to Server `192.168.200.21` on port `2000`.
- **Sessions 1 & 2:** Show full handshakes (`SYN` → `SYN, ACK` → `ACK`), 6-byte client payloads (`PSH, ACK`, `Len=6`), and graceful closures (`FIN, ACK`) lasting ~13.3 to 14.5 seconds.
- **Session 3:** Begins at Packet 19 with `[SYN, ACK]`, missing the initial `[SYN]` packet from port `6713`.

## Security Analysis & Findings
- **Observed Behavior:** Repeating 6-byte transfers across short, cleanly closed TCP sessions on a single port are consistent with automated health checks or lightweight client-server messaging.
- **Missing Packet Explanation:** Because Packet 19 shows `Ack=1` in response to an unseen `SYN`, the missing `SYN` indicates a capture gap rather than an abnormal handshake.
- **Limitations:** TCP headers alone do not reveal the purpose of port `2000` or the meaning of the 6-byte payload.

## Lessons Learned
- Sequence and acknowledgment numbers (`Ack=1`, `Ack=7`) confirm exact byte delivery even in small captures.
- A missing `SYN` packet at the start of a stream with `SYN, ACK` (`Ack=1`) points to a capture gap rather than malicious behavior.
