# Reliable and Secure Data Transfer Protocol over UDP with DoS Protection

A custom, high-performance UDP-based communication system implemented in Python 3 that features reliable data transfer (using sliding-window/stop-and-wait-based ARQ, checksum validation, duplicates handling, out-of-order reassembly) and built-in protection against Denial-of-Service (DoS) attacks (using a rate-limiting filter layer).

---

## Features

### 1. Reliable UDP Transfer Layer
* **Checksum Integrity:** Utilizes CRC-32 checksums calculated over payloads to ensure zero data corruption during transfer.
* **Stop-and-Wait / ARQ Retransmissions:** Tracks unacknowledged packets and retransmits automatically if an ACK is not received within a configurable timeout duration.
* **Handshake Protocol:** Employs explicit SYN/SYN-ACK and FIN/FIN-ACK handshakes for initiating and ending transfer sessions.
* **Duplicate Detection:** Employs a sequence-tracking receive buffer that ignores duplicate data packets and safely re-acknowledges them.
* **Out-of-Order Reassembly:** Buffers packets received out of order and reassembles them sequentially before delivering the final payload to the application layer.

### 2. Built-in DoS Protection
* **IP Rate Limiting:** Monitors the incoming packet rate for each unique IP address in a configurable sliding time window.
* **Three-tiered Classification:**
  1. `ALLOWED`: Normal traffic.
  2. `SUSPICIOUS`: Request rate exceeds `suspicious_threshold` but remains below the blocking limit.
  3. `BLOCKED`: Request rate exceeds `request_threshold`.
* **Automatic Unblocking:** Temporarily blocks suspicious/attacking IPs, drops all their incoming datagrams silently at the socket boundary, and automatically unblocks them once `block_duration` expires.
* **Thread-Safe Filter:** Designed to handle high-frequency incoming packets concurrently.

### 3. Monitoring & Metrics Module
* **Detailed Logs:** Rotates logs separately for:
  * `server.log`: Server status and lifecycle.
  * `client.log`: Client transfer progress and socket events.
  * `dos_events.log`: Suspicious activity and IP block/unblock actions.
  * `metrics.log`: Summary reports.
  * `all_events.log`: Combined system-wide logs.
* **Comprehensive Performance Metrics:** Computes Packet Delivery Ratio (PDR), Retransmission Count, Average RTT/Delay, Throughput (KB/s), and Blocked Request Counts. Exports metric snapshots as JSON files inside the `logs/` directory.

---

## File Structure

```text
project/
│
├── config.json             # Central configuration file for server/client parameters
├── protocol.py             # Wire format parser, packets, and window/buffer management
├── dos_protection.py       # Rate-limiting, IP status tracking, and DoS detection
├── server.py               # Multithreaded UDP Server with DoS filter & reassembly
├── client.py               # UDP Client supporting handshakes, ARQ, and simulation options
├── metrics.py              # Performance counters, statistics compiler, and JSON exporter
├── logger.py               # Central log manager with color console output & file rotation
├── utils.py                # Helper functions for CRC-32, bytes formatting, & IP checks
│
├── test_protocol.py        # Protocol-level unit tests (checksum, window, buffers)
├── test_dos.py             # DoS manager-level unit tests (blocks, unblocks, concurrency)
├── simulate_dos_attack.py  # Simulation tool for flooding server & verifying client access
├── simulate_network.py     # Simulation tool evaluating transfers across 4 network profiles
│
└── logs/                   # Directory where log files and reports are saved
```

---

## Configuration (`config.json`)

Adjust the values in `config.json` to tune the system:
* **Server Port / Buffer Size**: Host binding parameters.
* **Protocol Timings**: Timeout duration, maximum retransmission count, heartbeat interval.
* **DoS Protection**: Max requests allowed per window, monitoring time window, and block duration.
* **Simulation Profiles**: Default simulated packet loss, delay bounds, and out-of-order probabilities.

---

## Installation & Running

### Requirements
* Python 3.8+
* No external package dependencies are strictly required (uses standard library modules like `socket`, `threading`, `struct`, `unittest`).

### 1. Run Unit Tests
To verify the protocol logic and DoS tracker:
```bash
python test_protocol.py
python test_dos.py
```

### 2. Start the UDP Server
Run the server in a separate terminal:
```bash
python server.py
```
*Optional parameters:*
```bash
python server.py --host 127.0.0.1 --port 9999
```

### 3. Run the Client
In a second terminal, send a message or a file:
```bash
# Send a standard text message
python client.py --message "Hello, world! This is a reliable transfer."

# Send a local file
python client.py --file path/to/somefile.txt
```

### 4. Simulating Adverse Network Conditions
You can inject simulated packet loss, delays, and out-of-order packets via command-line arguments on the client:
```bash
# Simulate 10% packet loss and a 50-150ms delay
python client.py --message "Testing under load" --simulate-loss 0.1 --simulate-delay 50 150
```

To run a pre-packaged suite of scenarios (Clean Network, 15% Loss, 80-150ms Delay, and Combined Impairments) with a comparison table summary:
```bash
python simulate_network.py
```

### 5. Simulating a DoS Attack
To verify the DoS Protection layer, start the server and run:
```bash
python simulate_dos_attack.py --attackers 3 --rate 250 --duration 10 --legitimate 1
```
* This spawns 3 threads flooding the server with packets to trigger a block, alongside 1 legitimate client validating that the server manages to drop the attack packets while reliably responding to legitimate messages.
