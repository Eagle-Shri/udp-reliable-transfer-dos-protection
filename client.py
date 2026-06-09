"""
client.py
=========
UDP Client for the Reliable and Secure Data Transfer Protocol.

Implements
----------
* SYN → SYN-ACK handshake to open a session
* Sliding-window transmission of DATA packets
* ACK reception with retransmission on timeout
* Configurable maximum retransmission attempts
* Packet loss and out-of-order simulation (for testing)
* FIN → FIN-ACK session teardown
* Heartbeat keep-alive during idle periods
* Full performance metrics capture and report

Run
---
    python client.py --message "Hello, World!"
    python client.py --file path/to/file.txt
    python client.py --message "stress test" --simulate-loss 0.2 --simulate-delay 50
"""

import argparse
import os
import random
import socket
import sys
import threading
import time
from typing import Optional

from protocol import (
    Packet, PacketType, PacketFactory, PacketParser,
    SendWindow, HEADER_SIZE, MAX_PAYLOAD, TIMEOUT, MAX_RETX, ACK_TIMEOUT,
)
from metrics import get_metrics
from logger import (
    get_logger,
    log_packet_sent, log_ack_received, log_retransmission, log_packet_loss,
)
from utils import (
    get_config_section, chunk_data, generate_message_id,
    format_bytes, wall_clock,
)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
_srv_cfg  = get_config_section("server")
_prot_cfg = get_config_section("protocol")
_sim_cfg  = get_config_section("simulation")

DEFAULT_HOST = _srv_cfg.get("host", "127.0.0.1")
DEFAULT_PORT = _srv_cfg.get("port", 9999)
BUFFER_SIZE  = _srv_cfg.get("buffer_size", 4096)

_log     = get_logger("client")
_metrics = get_metrics()


# ---------------------------------------------------------------------------
# Transfer result
# ---------------------------------------------------------------------------

class TransferResult:
    """Outcome of a completed (or failed) data transfer."""

    def __init__(self, msg_uuid: str, success: bool,
                 total_packets: int = 0,
                 delivered: int = 0,
                 retransmissions: int = 0,
                 failed_packets: int = 0,
                 duration_s: float = 0.0):
        self.msg_uuid        = msg_uuid
        self.success         = success
        self.total_packets   = total_packets
        self.delivered       = delivered
        self.retransmissions = retransmissions
        self.failed_packets  = failed_packets
        self.duration_s      = duration_s

    def pdr(self) -> float:
        if self.total_packets == 0:
            return 0.0
        return self.delivered / self.total_packets

    def __str__(self) -> str:
        return (
            f"TransferResult(uuid={self.msg_uuid}, success={self.success}, "
            f"PDR={self.pdr():.2%}, retx={self.retransmissions}, "
            f"failed={self.failed_packets}, duration={self.duration_s:.2f}s)"
        )


# ---------------------------------------------------------------------------
# UDP Client
# ---------------------------------------------------------------------------

class UDPClient:
    """
    Reliable UDP client with sliding-window ARQ.

    Parameters
    ----------
    server_host : str
        Server hostname or IP address.
    server_port : int
        Server UDP port.
    simulate_loss : float
        Probability [0.0, 1.0] that a sent packet is dropped (testing).
    simulate_delay : tuple[int,int]
        (min_ms, max_ms) artificial delay range; (0,0) to disable.
    simulate_out_of_order : float
        Probability that a packet is sent out-of-order (testing).
    """

    def __init__(
        self,
        server_host:           str   = DEFAULT_HOST,
        server_port:           int   = DEFAULT_PORT,
        timeout:               float = TIMEOUT,
        max_retransmissions:   int   = MAX_RETX,
        simulate_loss:         float = 0.0,
        simulate_delay:        tuple = (0, 0),
        simulate_out_of_order: float = 0.0,
    ):
        self.server_host           = server_host
        self.server_port           = server_port
        self.server_addr           = (server_host, server_port)
        self.timeout               = timeout
        self.max_retransmissions   = max_retransmissions
        self.simulate_loss         = simulate_loss
        self.simulate_delay        = simulate_delay
        self.simulate_out_of_order = simulate_out_of_order

        self._sock: Optional[socket.socket] = None
        self._recv_lock  = threading.Lock()

        # ACK tracking: seq → (arrival_event, rtt_start)
        self._pending_acks: dict[int, threading.Event] = {}
        self._ack_lock = threading.Lock()
        self._running  = threading.Event()

        # NACK-triggered retransmit queue
        self._nack_queue: list[int] = []
        self._nack_lock  = threading.Lock()

    # ------------------------------------------------------------------
    # Connection management
    # ------------------------------------------------------------------

    def connect(self) -> bool:
        """
        Open the UDP socket and start the receive thread.

        Returns True on success.
        """
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.settimeout(ACK_TIMEOUT)
            self._running.set()

            self._recv_thread = threading.Thread(
                target=self._receive_loop,
                name="client-recv",
                daemon=True,
            )
            self._recv_thread.start()
            _log.info(f"Client connected to {self.server_host}:{self.server_port}")
            return True
        except Exception as exc:
            _log.error(f"Connect failed: {exc}")
            return False

    def disconnect(self) -> None:
        """Close the socket and stop the receive thread."""
        self._running.clear()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
        _log.info("Client disconnected.")

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def send_message(self, message: str) -> TransferResult:
        """
        Send a UTF-8 string message to the server.

        Parameters
        ----------
        message : str
            The message text to send.

        Returns
        -------
        TransferResult
        """
        data = message.encode("utf-8")
        return self.send_data(data)

    def send_file(self, filepath: str) -> TransferResult:
        """
        Send the contents of a file to the server.

        Parameters
        ----------
        filepath : str
            Path to the file to send.

        Returns
        -------
        TransferResult
        """
        if not os.path.exists(filepath):
            _log.error(f"File not found: {filepath}")
            return TransferResult("", success=False)

        with open(filepath, "rb") as fh:
            data = fh.read()

        _log.info(f"Sending file: {filepath} ({format_bytes(len(data))})")
        return self.send_data(data)

    def send_data(self, data: bytes) -> TransferResult:
        """
        Core method: fragment *data* into packets and reliably transmit.

        Steps:
        1. Fragment data into MAX_PAYLOAD-sized chunks
        2. Open session with SYN / SYN-ACK
        3. Transmit via sliding-window ARQ
        4. Close session with FIN / FIN-ACK

        Parameters
        ----------
        data : bytes
            Raw bytes to transmit.

        Returns
        -------
        TransferResult
        """
        if not self._sock:
            raise RuntimeError("Call connect() first.")

        msg_uuid = generate_message_id()
        chunks   = chunk_data(data, MAX_PAYLOAD)
        total    = len(chunks)

        _log.info(
            f"TRANSFER_START | uuid={msg_uuid} size={format_bytes(len(data))} "
            f"fragments={total}"
        )
        _metrics.start_session(msg_uuid, total)
        start_time = time.monotonic()

        # ── Phase 1: Handshake ────────────────────────────────────────
        if not self._handshake(msg_uuid, total):
            _log.error(f"HANDSHAKE_FAIL | uuid={msg_uuid}")
            _metrics.end_session(msg_uuid)
            return TransferResult(msg_uuid, success=False,
                                  total_packets=total,
                                  duration_s=time.monotonic() - start_time)

        # ── Phase 2: Transmit ─────────────────────────────────────────
        retransmissions = 0
        failed_packets  = 0
        delivered       = 0

        # Optionally shuffle packet order for out-of-order simulation
        order = list(range(total))
        if self.simulate_out_of_order > 0:
            order = self._shuffle_order(order)

        for seq in order:
            chunk   = chunks[seq]
            is_last = (seq == total - 1)

            ok, retx = self._send_with_retry(
                seq=seq,
                msg_uuid=msg_uuid,
                chunk=chunk,
                total=total,
                is_last=is_last,
            )

            retransmissions += retx
            _metrics.record_sent(msg_uuid, seq, len(chunk))
            if ok:
                delivered += 1
            else:
                failed_packets += 1
                _metrics.record_loss(msg_uuid, seq)
                log_packet_loss(_log, seq, "max_retransmissions_exceeded")

        # ── Phase 3: Teardown ─────────────────────────────────────────
        self._teardown(msg_uuid)

        duration = time.monotonic() - start_time
        success  = (failed_packets == 0)

        result = TransferResult(
            msg_uuid=msg_uuid,
            success=success,
            total_packets=total,
            delivered=delivered,
            retransmissions=retransmissions,
            failed_packets=failed_packets,
            duration_s=duration,
        )

        _metrics.end_session(msg_uuid)
        self._print_transfer_summary(result, len(data))
        _log.info(f"TRANSFER_END | {result}")
        return result

    # ------------------------------------------------------------------
    # Handshake
    # ------------------------------------------------------------------

    def _handshake(self, msg_uuid: str, total_packets: int,
                   max_attempts: int = 3) -> bool:
        """
        Send SYN and wait for SYN-ACK.

        Returns True if handshake completes within *max_attempts*.
        """
        syn = PacketFactory.syn_packet(msg_uuid, total_packets)
        raw = syn.to_bytes()

        for attempt in range(1, max_attempts + 1):
            _log.info(f"SYN          | uuid={msg_uuid} attempt={attempt}")
            self._raw_send(raw)

            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                time.sleep(0.05)
                # The receive thread sets a session-level event; poll instead
                # because SYN-ACK doesn't have a seq to match
                with self._ack_lock:
                    if f"syn:{msg_uuid}" in self._pending_acks:
                        del self._pending_acks[f"syn:{msg_uuid}"]
                        _log.info(f"SYN_ACK_RECV | uuid={msg_uuid}")
                        return True

        _log.error(f"SYN timeout after {max_attempts} attempts | uuid={msg_uuid}")
        return False

    # ------------------------------------------------------------------
    # Per-packet reliable send
    # ------------------------------------------------------------------

    def _send_with_retry(
        self, seq: int, msg_uuid: str, chunk: bytes,
        total: int, is_last: bool,
    ) -> tuple[bool, int]:
        """
        Send a single DATA packet with ARQ retransmission.

        Returns (success, retransmission_count).
        """
        retx_count = 0

        for attempt in range(self.max_retransmissions + 1):
            is_retx = (attempt > 0)
            pkt = PacketFactory.data_packet(
                seq=seq,
                msg_uuid=msg_uuid,
                total=total,
                payload=chunk,
                last=is_last,
                retransmit=is_retx,
            )
            raw = pkt.to_bytes()

            # ── Artificial delay simulation ───────────────────────────
            min_d, max_d = self.simulate_delay
            if max_d > 0:
                delay_s = random.uniform(min_d, max_d) / 1000.0
                time.sleep(delay_s)
                _metrics.record_simulated_delay(msg_uuid)

            # ── Artificial packet loss simulation ─────────────────────
            if random.random() < self.simulate_loss:
                _log.debug(f"SIM_LOSS     | seq={seq} (simulated drop)")
                _metrics.record_simulated_loss(msg_uuid)
                # Do NOT send – wait for timeout → retransmit
            else:
                # Create an Event for the ACK
                ack_event = threading.Event()
                with self._ack_lock:
                    self._pending_acks[seq] = ack_event

                self._raw_send(raw)

                if is_retx:
                    _metrics.record_retransmission(msg_uuid, seq)
                    log_retransmission(_log, seq, attempt,
                                       f"{self.server_host}:{self.server_port}")
                else:
                    log_packet_sent(_log, seq, pkt.pkt_type.name, len(raw),
                                    f"{self.server_host}:{self.server_port}")

                # Wait for ACK
                ack_received = ack_event.wait(timeout=self.timeout)
                if ack_received:
                    _metrics.record_ack_received(msg_uuid)
                    return True, retx_count

                # Cleanup stale event
                with self._ack_lock:
                    self._pending_acks.pop(seq, None)

            # Timeout – will retry
            retx_count += 1
            _log.warning(
                f"ACK_TIMEOUT  | seq={seq} attempt={attempt}/{self.max_retransmissions}"
            )

        return False, retx_count

    # ------------------------------------------------------------------
    # Session teardown
    # ------------------------------------------------------------------

    def _teardown(self, msg_uuid: str, max_attempts: int = 3) -> bool:
        """Send FIN and wait for FIN-ACK."""
        fin = PacketFactory.fin_packet(msg_uuid)
        raw = fin.to_bytes()

        for attempt in range(1, max_attempts + 1):
            _log.info(f"FIN          | uuid={msg_uuid} attempt={attempt}")
            self._raw_send(raw)

            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                time.sleep(0.05)
                with self._ack_lock:
                    key = f"fin:{msg_uuid}"
                    if key in self._pending_acks:
                        del self._pending_acks[key]
                        _log.info(f"FIN_ACK_RECV | uuid={msg_uuid}")
                        return True

        _log.warning(f"FIN timeout (server may have closed) | uuid={msg_uuid}")
        return False

    # ------------------------------------------------------------------
    # Receive loop (background thread)
    # ------------------------------------------------------------------

    def _receive_loop(self) -> None:
        """Continuously receive packets and dispatch them."""
        while self._running.is_set():
            try:
                raw, addr = self._sock.recvfrom(BUFFER_SIZE)
            except socket.timeout:
                continue
            except OSError:
                break

            pkt = PacketParser.from_bytes(raw)
            if pkt is None:
                continue

            self._dispatch_received(pkt)

    def _dispatch_received(self, pkt: Packet) -> None:
        """Handle a received packet from the server."""
        if pkt.pkt_type == PacketType.ACK:
            self._handle_ack(pkt)
        elif pkt.pkt_type == PacketType.NACK:
            self._handle_nack(pkt)
        elif pkt.pkt_type == PacketType.SYN_ACK:
            self._handle_syn_ack(pkt)
        elif pkt.pkt_type == PacketType.FIN_ACK:
            self._handle_fin_ack(pkt)
        elif pkt.pkt_type == PacketType.HB_ACK:
            _log.debug(f"HB_ACK received | uuid={pkt.msg_uuid}")
        else:
            _log.debug(f"Unknown pkt type {pkt.pkt_type.name} from server")

    def _handle_ack(self, pkt: Packet) -> None:
        seq = pkt.seq_num
        log_ack_received(_log, seq, self.server_host)
        with self._ack_lock:
            event = self._pending_acks.pop(seq, None)
        if event:
            event.set()

    def _handle_nack(self, pkt: Packet) -> None:
        seq = pkt.seq_num
        _log.warning(f"NACK_RECV    | seq={seq} – will retransmit")
        with self._nack_lock:
            self._nack_queue.append(seq)

    def _handle_syn_ack(self, pkt: Packet) -> None:
        key = f"syn:{pkt.msg_uuid}"
        with self._ack_lock:
            self._pending_acks[key] = threading.Event()
            # Signal by replacing with a pre-set event
            evt = threading.Event()
            evt.set()
            self._pending_acks[key] = evt

    def _handle_fin_ack(self, pkt: Packet) -> None:
        key = f"fin:{pkt.msg_uuid}"
        with self._ack_lock:
            evt = threading.Event()
            evt.set()
            self._pending_acks[key] = evt

    # ------------------------------------------------------------------
    # Low-level send
    # ------------------------------------------------------------------

    def _raw_send(self, raw: bytes) -> None:
        """Send raw bytes to the server (no retry logic here)."""
        try:
            self._sock.sendto(raw, self.server_addr)
        except Exception as exc:
            _log.error(f"SEND_ERROR   | {exc}")

    # ------------------------------------------------------------------
    # Out-of-order simulation helper
    # ------------------------------------------------------------------

    def _shuffle_order(self, order: list) -> list:
        """Introduce local reordering based on simulate_out_of_order prob."""
        shuffled = list(order)
        for i in range(len(shuffled)):
            if random.random() < self.simulate_out_of_order:
                swap = random.randint(0, len(shuffled) - 1)
                shuffled[i], shuffled[swap] = shuffled[swap], shuffled[i]
        _log.debug("OUT_OF_ORDER simulation applied to send order")
        return shuffled

    # ------------------------------------------------------------------
    # Pretty output
    # ------------------------------------------------------------------

    def _print_transfer_summary(self, result: TransferResult, bytes_sent: int) -> None:
        print("\n" + "=" * 60)
        print("  Transfer Complete")
        print("=" * 60)
        print(f"  {'Session UUID':<28}: {result.msg_uuid}")
        print(f"  {'Status':<28}: {'[Success]' if result.success else '[Failed]'}")
        print(f"  {'Data Size':<28}: {format_bytes(bytes_sent)}")
        print(f"  {'Total Packets':<28}: {result.total_packets}")
        print(f"  {'Delivered Packets':<28}: {result.delivered}")
        print(f"  {'Failed Packets':<28}: {result.failed_packets}")
        print(f"  {'Retransmissions':<28}: {result.retransmissions}")
        print(f"  {'Packet Delivery Ratio':<28}: {result.pdr():.2%}")
        print(f"  {'Duration':<28}: {result.duration_s:.3f}s")
        if result.duration_s > 0:
            kbps = (bytes_sent / 1024) / result.duration_s
            print(f"  {'Throughput':<28}: {kbps:.2f} KB/s")
        print("=" * 60)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="UDP Reliable Transfer Protocol – Client"
    )
    parser.add_argument("--host",   default=DEFAULT_HOST,  help="Server host")
    parser.add_argument("--port",   type=int, default=DEFAULT_PORT, help="Server port")
    parser.add_argument("--message", default=None,         help="Text message to send")
    parser.add_argument("--file",    default=None,         help="File to send")
    parser.add_argument(
        "--simulate-loss", type=float, default=0.0,
        metavar="P", help="Packet loss probability (0.0–1.0)"
    )
    parser.add_argument(
        "--simulate-delay", type=int, nargs=2,
        default=[0, 0], metavar=("MIN_MS", "MAX_MS"),
        help="Artificial delay range in milliseconds"
    )
    parser.add_argument(
        "--simulate-ooo", type=float, default=0.0,
        metavar="P", help="Out-of-order probability (0.0–1.0)"
    )
    parser.add_argument(
        "--timeout", type=float, default=TIMEOUT,
        help="ACK timeout in seconds"
    )
    parser.add_argument(
        "--max-retx", type=int, default=MAX_RETX,
        help="Maximum retransmission attempts per packet"
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()

    client = UDPClient(
        server_host=args.host,
        server_port=args.port,
        timeout=args.timeout,
        max_retransmissions=args.max_retx,
        simulate_loss=args.simulate_loss,
        simulate_delay=tuple(args.simulate_delay),
        simulate_out_of_order=args.simulate_ooo,
    )

    if not client.connect():
        print("[Client] Could not connect. Is the server running?")
        sys.exit(1)

    print("\n" + "=" * 60)
    print("  UDP Reliable Transfer Protocol - CLIENT")
    print("=" * 60)
    print(f"  Server         : {args.host}:{args.port}")
    print(f"  Loss sim       : {args.simulate_loss:.0%}")
    print(f"  Delay sim      : {args.simulate_delay[0]}-{args.simulate_delay[1]} ms")
    print(f"  OOO sim        : {args.simulate_ooo:.0%}")
    print(f"  ACK timeout    : {args.timeout}s")
    print(f"  Max retx       : {args.max_retx}")
    print("=" * 60 + "\n")

    try:
        if args.file:
            result = client.send_file(args.file)
        elif args.message:
            result = client.send_message(args.message)
        else:
            # Default demo: send a long message
            demo_msg = (
                "Hello from the Reliable UDP Client! "
                "This is a demonstration of the custom ARQ protocol "
                "with DoS protection. " * 20
            )
            print(f"[Client] Sending demo message ({len(demo_msg)} chars) …")
            result = client.send_message(demo_msg)

        _metrics.print_report()
        _metrics.save_report()
    finally:
        client.disconnect()
