# Reliable and Secure UDP Transfer Protocol - Implementation Summary

This document provides a comprehensive overview of the design, module architecture, core algorithms, and testing procedures for the **Reliable and Secure Data Transfer Protocol over UDP with DoS Protection** system.

---

## 1. System Architecture

The implementation is structured as a modular layered stack, separating the network transport logic, the security filter, and the monitoring utilities.

```text
       +---------------------------------------------+
       |             Application Layer               |
       |     (File / Text Message Transmission)      |
       +----------------------|----------------------+
                              |
       +----------------------V----------------------+
       |               Metrics Module                |
       |  (Throughput, PDR, Loss, RTT Accumulation)  |
       +----------------------|----------------------+
                              |
       +----------------------V----------------------+
       |            Reliable UDP Protocol            |
       | (Handshakes, Sequence numbering, ARQ, CRC)  |
       +----------------------|----------------------+
                              |
       +----------------------V----------------------+
       |             DoS Protection Layer            |
       |   (IP Rate Limiting, Suspicious/Blocking)   |
       +----------------------|----------------------+
                              |
       +----------------------V----------------------+
       |                Socket Layer                 |
       |                 (UDP Socket)                |
       +---------------------------------------------+
```

---

## 2. Module Breakdown

The project contains the following core components in the `project/` workspace:

### 1. Configuration & Utilities
*   **`config.json`**: Central storage for all tunable variables, including:
    *   *Server/Socket parameters* (port, buffer size)
    *   *Protocol layer constants* (timeouts, window sizes, max retransmissions)
    *   *DoS limits* (request threshold, monitoring window, block duration)
    *   *Simulation settings* (packet loss rate, delay range, out-of-order rate)
*   **`utils.py`**: Shared utility helper module.
    *   Calculates and verifies **CRC-32 checksums** to guarantee payload integrity.
    *   Implements endian-safe packing/unpacking of uint32, uint16 data.
    *   Provides monotonic timing calculations, byte size formatting, and IP structure validation.
*   **`logger.py`**: Multi-target event logger that logs separate streams to:
    *   `logs/server.log`, `logs/client.log`, `logs/dos_events.log`, and `logs/metrics.log`.
    *   Offers color-coded console logging for developer visibility.
    *   Implements rotating file backups to avoid disk exhaustion.

### 2. Protocol Engine (`protocol.py`)
Defines the wire format and packet operations:
*   **Header Format (32-byte Binary + 32-byte UUID = 64-byte total):**
    *   `Magic Number` (4 bytes, `0xDEADBEEF`)
    *   `Version` (1 byte, `0x01`)
    *   `Packet Type` (1 byte: SYN, SYN-ACK, DATA, ACK, NACK, FIN, FIN-ACK, HB)
    *   `Sequence Number` (4 bytes)
    *   `Message Hash ID` (4 bytes)
    *   `Total Packets` (4 bytes)
    *   `Payload Length` (4 bytes)
    *   `CRC-32 Checksum` (4 bytes)
    *   `Flags` (2 bytes: e.g., LAST_PACKET, RETRANSMIT)
    *   `Timestamp` (4 bytes)
    *   `Message UUID String` (32 bytes ASCII)
*   **`SendWindow`**: Thread-safe sender-side sliding window that buffers outstanding packets and detects expired timers for retransmissions.
*   **`ReceiveBuffer`**: Per-session buffer checking for duplicate packets and sorting out-of-order arrivals to guarantee chronological message reassembly.

### 3. DoS Protection Layer (`dos_protection.py`)
Acts as a security gateway blocking malicious traffic directly at the socket level.
*   Tracks incoming datagram rate dynamically using a rolling window `deque` of arrival timestamps for each IP.
*   **Categorization:**
    *   *Normal (ALLOWED)*
    *   *Suspicious* (exceeds warning threshold): Emits a system alert.
    *   *Blocked* (exceeds blocking threshold): Silent drop of all subsequent packets for `block_duration` seconds.
*   **Auto-Unblocking**: Evaluates block expiry timelines on each request and clears the block window once the expiration window is crossed.
*   **Stale-cleaner daemon thread**: Periodically removes inactive IP tracking contexts to prevent memory bloat.

### 4. Metrics Tracker (`metrics.py`)
Computes transfer analytics for both active sessions and aggregated totals.
*   **Calculations:**
    *   $$\text{Total Packets Attempted} = \text{Delivered Packets} + \text{Failed Packets}$$
    *   $$\text{Packet Delivery Ratio (PDR)} = \left(\frac{\text{Delivered Packets}}{\text{Total Packets Attempted}}\right) \times 100$$
    *   $$\text{Packet Loss Rate} = \left(\frac{\text{Failed Packets}}{\text{Total Packets Attempted}}\right) \times 100$$
    *   $$\text{Throughput} = \frac{\text{Received Kilobytes}}{\text{Elapsed Seconds}}$$
    *   *Average Latency (RTT)*: Tracks elapsed time between data sends and ACK returns.
*   Outputs detailed metrics reports to the console and exports them to JSON files in the `logs/` directory.

### 5. Server & Client Nodes (`server.py`, `client.py`)
*   **`server.py`**: A multi-threaded UDP server using a `ThreadPoolExecutor` worker pool to handle incoming requests concurrently. Intercepts each packet with the DoS filter before parsing it.
*   **`client.py`**: A reliable UDP client implementing ARQ logic, handshakes, and test configurations (artificial packet loss, delay injection, and out-of-order simulation).

---

## 3. Core Mechanisms

### A. Handshake Flow (SYN/FIN)
```text
Client                                           Server
  |                                                |
  | ----------- [SYN] (total_packets) -----------> | (Create ReceiveBuffer & Metrics)
  | <----------------- [SYN-ACK] ----------------- |
  |                                                |
  | ================== DATA TRANSFER ============= |
  |                                                |
  | ------------------ [FIN] --------------------> | (Reassemble & deliver payload)
  | <----------------- [FIN-ACK] ---------------- | (Clean up active session state)
```

### B. ARQ Data Transmission
*   **Client** fragments raw files or text payloads into slices of at most `MAX_PAYLOAD` bytes (typically 960 bytes).
*   Encapsulates each slice in a `DATA` packet with its sequence number and computed payload CRC-32 checksum.
*   Transmits the packet and registers a timeout event in the pending tracker.
*   If `ACK` arrives: cancels the retransmission timer.
*   If `NACK` arrives or the timer expires: retransmits the packet (up to `max_retransmissions` attempts, default: `5`).
*   **Server** receives the packet, verifies the checksum, registers sequence numbers, discards duplicate fragments, and sends back `ACK` or `NACK`.

---

## 4. Performance & Security Testing Results

The backend implementation has been verified across three levels of testing:

### A. Automated Unit Tests
*   **Protocol Tests (`test_protocol.py`):** 48 unit tests verifying packet serialization/deserialization, check-sum calculations, out-of-order reordering, sliding window timeouts, and metrics edge cases. All 48 tests pass successfully.
*   **DoS Protection Tests (`test_dos.py`):** 20 unit tests evaluating sliding rate limits, classification escalations, manual block/unblock tools, thread safety, and auto-unblocking. All 20 tests pass successfully.

### B. Network Simulation Results (`simulate_network.py`)
Evaluating file transfers under 4 distinct simulated channel conditions:
1.  **Scenario 1 (Clean Network):** Baseline transfer. PDR = 100%, retransmissions = 0.
2.  **Scenario 2 (Lossy Network - 15% Packet Loss):** Simulates high packet drops. Retransmissions recover all missing segments. Final PDR = 100% at the application layer.
3.  **Scenario 3 (High Latency - 80-150 ms Delay):** Verifies delay buffering. High average RTT recorded, throughput adjusts correctly.
4.  **Scenario 4 (Combined Impairment):** tests 10% loss, 5% out-of-order, and 50-100ms latency. The client ARQ successfully retransmits lost frames, handles reordering, and completes reassembly with 100% delivery.

### C. DoS Mitigation Verification (`simulate_dos_attack.py`)
*   **Attack Setup**: 3 attacker threads flooding the server with packets (200 packets/sec each).
*   **Legitimate client**: Sends periodic messages to check accessibility.
*   **Result**: The DoS Protection layer immediately detects the flood, escalates the attacker IP addresses to `BLOCKED` status, and drops their packets at the filter interface. The server successfully processes and acknowledges the legitimate client requests without disruption.

---

## 5. Quick-Start Commands

Run all tests and nodes locally:

```bash
# 1. Run unit tests
python test_protocol.py
python test_dos.py

# 2. Run UDP Server (Terminal 1)
python server.py

# 3. Run client to send text message (Terminal 2)
python client.py --message "Hello World"

# 4. Run network simulator (Terminal 2)
python simulate_network.py

# 5. Run DoS flood simulator (Terminal 2)
python simulate_dos_attack.py
```
