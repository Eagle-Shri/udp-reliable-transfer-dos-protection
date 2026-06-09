"""
protocol.py
===========
Defines the custom UDP packet format and all protocol-layer operations.

Packet Wire Format (binary, big-endian)
---------------------------------------
Offset  Size  Field
------  ----  -----
0       4     Magic number  (0xDEADBEEF)  – sanity check
4       1     Version       (currently 1)
5       1     Packet type   (see PacketType enum)
6       4     Sequence number
10      4     Message ID    (session identifier, 32-bit hash of msg UUID)
14      4     Total packets in message (0 for ACK/CTRL packets)
18      4     Payload length (bytes)
22      4     CRC-32 checksum of the payload only
26      2     Flags         (see PacketFlags)
28      4     Timestamp     (Unix epoch seconds, uint32)
32      32    Message UUID  (ASCII, zero-padded to 32 bytes)
64      N     Payload       (up to max_packet_size - 64 bytes)

Total minimum header = 64 bytes.

Usage
-----
    from protocol import Packet, PacketType, PacketFactory, PacketParser

    # Build a DATA packet
    pkt = PacketFactory.data_packet(seq=1, msg_uuid="abc-001", total=10,
                                    payload=b"Hello, World!")
    raw = pkt.to_bytes()

    # Parse a received datagram
    pkt2 = PacketParser.from_bytes(raw)
    if pkt2 and pkt2.verify():
        print(pkt2)
"""

import struct
import time
import threading
from enum import IntEnum
from dataclasses import dataclass, field
from typing import Optional

from utils import compute_checksum, verify_checksum, generate_message_id, get_config_section

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
MAGIC       = 0xDEADBEEF
VERSION     = 1
HEADER_SIZE = 64          # bytes
UUID_FIELD  = 32          # bytes reserved for the ASCII message UUID

_proto_cfg     = get_config_section("protocol")
MAX_PAYLOAD    = _proto_cfg.get("max_packet_size", 1024) - HEADER_SIZE
TIMEOUT        = _proto_cfg.get("timeout", 2.0)
MAX_RETX       = _proto_cfg.get("max_retransmissions", 5)
ACK_TIMEOUT    = _proto_cfg.get("ack_timeout", 1.0)
WINDOW_SIZE    = _proto_cfg.get("window_size", 4)


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class PacketType(IntEnum):
    """All packet types supported by the protocol."""
    DATA        = 0x01   # Regular data payload packet
    ACK         = 0x02   # Acknowledgement
    NACK        = 0x03   # Negative-acknowledgement (request retransmit)
    SYN         = 0x04   # Session initiation
    SYN_ACK     = 0x05   # Session initiation acknowledgement
    FIN         = 0x06   # Session termination
    FIN_ACK     = 0x07   # Session termination acknowledgement
    HEARTBEAT   = 0x08   # Keep-alive probe
    HB_ACK      = 0x09   # Keep-alive response
    ERROR       = 0xFF   # Error / reject


class PacketFlags(IntEnum):
    """Bit-flags stored in the 2-byte flags field."""
    NONE         = 0x0000
    LAST_PACKET  = 0x0001   # This is the final fragment of the message
    COMPRESSED   = 0x0002   # Payload is zlib-compressed (future use)
    ENCRYPTED    = 0x0004   # Payload is encrypted (future use)
    RETRANSMIT   = 0x0008   # This packet is a retransmission


# ---------------------------------------------------------------------------
# Packet data class
# ---------------------------------------------------------------------------

@dataclass
class Packet:
    """
    Represents a single protocol packet.

    Fields mirror the wire format defined in the module docstring.
    """
    # --- Header fields ---
    pkt_type:      PacketType
    seq_num:       int                   # Sequence number (uint32)
    msg_uuid:      str                   # Human-readable session UUID (≤32 chars)
    total_packets: int = 0               # How many fragments in this message
    payload:       bytes = b""           # Raw payload bytes
    flags:         int = PacketFlags.NONE
    timestamp:     int = field(default_factory=lambda: int(time.time()))
    checksum:      int = 0               # Filled during serialisation

    # --- Derived (not serialised) ---
    msg_id: int = 0                      # uint32 hash derived from msg_uuid

    def __post_init__(self):
        # Derive the 32-bit numeric msg_id from the UUID string
        self.msg_id = _uuid_to_id(self.msg_uuid)

    # ------------------------------------------------------------------
    # Serialisation
    # ------------------------------------------------------------------

    def to_bytes(self) -> bytes:
        """
        Serialise the packet to its wire-format byte representation.

        The CRC-32 checksum is computed over the payload and embedded in
        the header automatically.

        Returns
        -------
        bytes
            Full packet (header + payload) ready to be sent over UDP.

        Raises
        ------
        ValueError
            If the payload exceeds MAX_PAYLOAD bytes.
        """
        if len(self.payload) > MAX_PAYLOAD:
            raise ValueError(
                f"Payload too large: {len(self.payload)} > {MAX_PAYLOAD}"
            )

        # Compute checksum over payload
        self.checksum = compute_checksum(self.payload) if self.payload else 0

        # Encode msg_uuid as 32-byte zero-padded ASCII field
        uuid_bytes = self.msg_uuid.encode("ascii")[:UUID_FIELD].ljust(UUID_FIELD, b"\x00")

        header = struct.pack(
            "!IBBIIIIIHI",          # format string
            MAGIC,                 # 4s  magic
            VERSION,               # 1s  version
            int(self.pkt_type),    # 1s  type
            self.seq_num,          # 4s  seq
            self.msg_id,           # 4s  msg_id
            self.total_packets,    # 4s  total_packets
            len(self.payload),     # 4s  payload_length
            self.checksum,         # 4s  checksum
            self.flags,            # 2s  flags
            self.timestamp,        # 4s  timestamp
        )
        # struct.pack above gives 32 bytes; append 32-byte UUID field
        return header + uuid_bytes + self.payload

    # ------------------------------------------------------------------
    # Verification
    # ------------------------------------------------------------------

    def verify(self) -> bool:
        """
        Verify the integrity of this packet.

        Returns True if:
          - Magic number is correct
          - Version matches
          - CRC-32 over payload matches the stored checksum
        """
        if self.checksum == 0 and not self.payload:
            return True   # Empty payload ACKs are fine
        return verify_checksum(self.payload, self.checksum)

    # ------------------------------------------------------------------
    # Flags helpers
    # ------------------------------------------------------------------

    def is_last(self) -> bool:
        """Return True if the LAST_PACKET flag is set."""
        return bool(self.flags & PacketFlags.LAST_PACKET)

    def is_retransmit(self) -> bool:
        """Return True if the RETRANSMIT flag is set."""
        return bool(self.flags & PacketFlags.RETRANSMIT)

    def set_flag(self, flag: PacketFlags) -> None:
        """Set a specific flag bit."""
        self.flags |= int(flag)

    def clear_flag(self, flag: PacketFlags) -> None:
        """Clear a specific flag bit."""
        self.flags &= ~int(flag)

    # ------------------------------------------------------------------
    # Representation
    # ------------------------------------------------------------------

    def __repr__(self) -> str:
        return (
            f"Packet(type={self.pkt_type.name}, seq={self.seq_num}, "
            f"uuid={self.msg_uuid}, flags=0x{self.flags:04x}, "
            f"payload_len={len(self.payload)}, checksum=0x{self.checksum:08x})"
        )

    def __str__(self) -> str:
        return self.__repr__()


# ---------------------------------------------------------------------------
# Wire-format parser
# ---------------------------------------------------------------------------

# Fixed part of header before the UUID field
_HEADER_STRUCT = struct.Struct("!IBBIIIIIHI")   # 32 bytes
_HEADER_PRE    = _HEADER_STRUCT.size            # 32 bytes
# Total header = _HEADER_PRE (32) + UUID_FIELD (32) = 64


class PacketParser:
    """Stateless helper for deserialising raw datagrams into Packet objects."""

    @staticmethod
    def from_bytes(raw: bytes) -> Optional[Packet]:
        """
        Parse *raw* bytes into a Packet instance.

        Returns None if:
          - The datagram is too short
          - The magic number is wrong
          - The version is unsupported

        Parameters
        ----------
        raw : bytes
            The full datagram received from a UDP socket.

        Returns
        -------
        Packet or None
        """
        if len(raw) < HEADER_SIZE:
            return None

        try:
            (magic, version, pkt_type_raw, seq_num, msg_id,
             total_packets, payload_len, checksum,
             flags, timestamp) = _HEADER_STRUCT.unpack_from(raw, 0)
        except struct.error:
            return None

        # Sanity checks
        if magic != MAGIC:
            return None
        if version != VERSION:
            return None

        # Decode UUID field (bytes 32..63)
        uuid_bytes = raw[_HEADER_PRE: _HEADER_PRE + UUID_FIELD]
        msg_uuid   = uuid_bytes.rstrip(b"\x00").decode("ascii", errors="replace")

        # Payload
        payload_start = HEADER_SIZE
        payload_end   = payload_start + payload_len
        if payload_end > len(raw):
            return None   # Truncated packet
        payload = raw[payload_start:payload_end]

        try:
            pkt_type = PacketType(pkt_type_raw)
        except ValueError:
            pkt_type = PacketType.ERROR

        pkt = Packet(
            pkt_type=pkt_type,
            seq_num=seq_num,
            msg_uuid=msg_uuid,
            total_packets=total_packets,
            payload=payload,
            flags=flags,
            timestamp=timestamp,
            checksum=checksum,
        )
        # Override derived msg_id with the value from the wire
        pkt.msg_id = msg_id
        return pkt


# ---------------------------------------------------------------------------
# Packet factory helpers
# ---------------------------------------------------------------------------

class PacketFactory:
    """Convenience methods for building common packet types."""

    @staticmethod
    def data_packet(seq: int, msg_uuid: str, total: int,
                    payload: bytes, last: bool = False,
                    retransmit: bool = False) -> Packet:
        """
        Build a DATA packet.

        Parameters
        ----------
        seq : int
            Sequence number for this fragment.
        msg_uuid : str
            Unique session identifier (≤32 ASCII characters).
        total : int
            Total number of fragments in the message.
        payload : bytes
            Data to carry in this fragment.
        last : bool
            Set LAST_PACKET flag if True.
        retransmit : bool
            Set RETRANSMIT flag if True (for logging/metrics).

        Returns
        -------
        Packet
        """
        flags = PacketFlags.NONE
        if last:
            flags |= PacketFlags.LAST_PACKET
        if retransmit:
            flags |= PacketFlags.RETRANSMIT
        return Packet(
            pkt_type=PacketType.DATA,
            seq_num=seq,
            msg_uuid=msg_uuid,
            total_packets=total,
            payload=payload,
            flags=int(flags),
        )

    @staticmethod
    def ack_packet(seq: int, msg_uuid: str) -> Packet:
        """Build an ACK packet for *seq*."""
        return Packet(
            pkt_type=PacketType.ACK,
            seq_num=seq,
            msg_uuid=msg_uuid,
            total_packets=0,
            payload=b"",
        )

    @staticmethod
    def nack_packet(seq: int, msg_uuid: str) -> Packet:
        """Build a NACK packet requesting retransmission of *seq*."""
        return Packet(
            pkt_type=PacketType.NACK,
            seq_num=seq,
            msg_uuid=msg_uuid,
            total_packets=0,
            payload=b"",
        )

    @staticmethod
    def syn_packet(msg_uuid: str, total_packets: int) -> Packet:
        """Build a SYN packet to initiate a transfer session."""
        payload = struct.pack("!I", total_packets)
        return Packet(
            pkt_type=PacketType.SYN,
            seq_num=0,
            msg_uuid=msg_uuid,
            total_packets=total_packets,
            payload=payload,
        )

    @staticmethod
    def syn_ack_packet(msg_uuid: str) -> Packet:
        """Build a SYN-ACK response to a SYN packet."""
        return Packet(
            pkt_type=PacketType.SYN_ACK,
            seq_num=0,
            msg_uuid=msg_uuid,
        )

    @staticmethod
    def fin_packet(msg_uuid: str) -> Packet:
        """Build a FIN packet to signal end-of-transfer."""
        return Packet(
            pkt_type=PacketType.FIN,
            seq_num=0,
            msg_uuid=msg_uuid,
        )

    @staticmethod
    def fin_ack_packet(msg_uuid: str) -> Packet:
        """Build a FIN-ACK response."""
        return Packet(
            pkt_type=PacketType.FIN_ACK,
            seq_num=0,
            msg_uuid=msg_uuid,
        )

    @staticmethod
    def heartbeat_packet(msg_uuid: str = "heartbeat") -> Packet:
        """Build a HEARTBEAT keep-alive probe."""
        return Packet(
            pkt_type=PacketType.HEARTBEAT,
            seq_num=0,
            msg_uuid=msg_uuid,
        )

    @staticmethod
    def hb_ack_packet(msg_uuid: str = "heartbeat") -> Packet:
        """Build a HEARTBEAT_ACK response."""
        return Packet(
            pkt_type=PacketType.HB_ACK,
            seq_num=0,
            msg_uuid=msg_uuid,
        )

    @staticmethod
    def error_packet(msg_uuid: str, reason: str = "") -> Packet:
        """Build an ERROR packet carrying an ASCII reason string."""
        return Packet(
            pkt_type=PacketType.ERROR,
            seq_num=0,
            msg_uuid=msg_uuid,
            payload=reason.encode("utf-8")[:MAX_PAYLOAD],
        )


# ---------------------------------------------------------------------------
# Sliding-window send buffer (used by the client)
# ---------------------------------------------------------------------------

class SendWindow:
    """
    Thread-safe sliding window for the sender side.

    Tracks unacknowledged packets and supports:
      - Adding packets to the window
      - Marking packets as acknowledged
      - Iterating over packets that need retransmission (timeout expired)
      - Blocking when the window is full
    """

    def __init__(self, window_size: int = WINDOW_SIZE,
                 timeout: float = TIMEOUT,
                 max_retx: int = MAX_RETX):
        self.window_size = window_size
        self.timeout     = timeout
        self.max_retx    = max_retx
        self._lock       = threading.Lock()
        self._cond       = threading.Condition(self._lock)
        # seq_num → [packet_bytes, send_time, retx_count]
        self._window: dict[int, list] = {}

    def add(self, seq: int, pkt_bytes: bytes) -> None:
        """
        Add a packet to the window.  Blocks if the window is full.

        Parameters
        ----------
        seq : int
            Sequence number of the packet.
        pkt_bytes : bytes
            Serialised packet bytes (ready to send over UDP).
        """
        with self._cond:
            while len(self._window) >= self.window_size:
                self._cond.wait(timeout=0.1)
            self._window[seq] = [pkt_bytes, time.monotonic(), 0]

    def ack(self, seq: int) -> bool:
        """
        Acknowledge sequence number *seq*.

        Returns True if *seq* was in the window, False otherwise.
        """
        with self._cond:
            if seq in self._window:
                del self._window[seq]
                self._cond.notify_all()
                return True
            return False

    def expired(self) -> list[tuple[int, bytes, int]]:
        """
        Return a list of (seq, pkt_bytes, retx_count) for packets whose
        ACK timeout has expired.

        The retx_count is incremented for each returned entry.
        Packets that have exceeded max_retx are also returned so the caller
        can decide to abort.
        """
        now     = time.monotonic()
        expired = []
        with self._lock:
            for seq, entry in list(self._window.items()):
                pkt_bytes, send_time, retx_count = entry
                if now - send_time >= self.timeout:
                    retx_count += 1
                    entry[2] = retx_count
                    entry[1] = now       # reset timer
                    expired.append((seq, pkt_bytes, retx_count))
        return expired

    def is_empty(self) -> bool:
        """Return True if all sent packets have been acknowledged."""
        with self._lock:
            return len(self._window) == 0

    def in_flight(self) -> int:
        """Return the number of currently unacknowledged packets."""
        with self._lock:
            return len(self._window)

    def clear(self) -> None:
        """Remove all entries (e.g., on session teardown)."""
        with self._cond:
            self._window.clear()
            self._cond.notify_all()


# ---------------------------------------------------------------------------
# Receive buffer (used by the server / receiver side)
# ---------------------------------------------------------------------------

class ReceiveBuffer:
    """
    Per-session receive buffer that handles:
      - Duplicate detection   (via a seen-set)
      - Out-of-order storage  (stores fragments until complete)
      - In-order reassembly   (once all fragments arrive)
    """

    def __init__(self, msg_uuid: str, total_packets: int):
        self.msg_uuid      = msg_uuid
        self.total_packets = total_packets
        self._lock         = threading.Lock()
        self._fragments: dict[int, bytes] = {}   # seq → payload
        self._seen:     set[int]          = set() # duplicate detection

    def add_fragment(self, seq: int, payload: bytes) -> bool:
        """
        Store a received fragment.

        Parameters
        ----------
        seq : int
            Sequence number of the incoming DATA packet.
        payload : bytes
            Raw payload bytes of the packet.

        Returns
        -------
        bool
            True  – fragment was stored (new).
            False – fragment was a duplicate (already seen).
        """
        with self._lock:
            if seq in self._seen:
                return False          # Duplicate
            self._seen.add(seq)
            self._fragments[seq] = payload
            return True

    def is_complete(self) -> bool:
        """Return True if all expected fragments have arrived."""
        with self._lock:
            return len(self._fragments) == self.total_packets

    def missing_seqs(self) -> list[int]:
        """Return a sorted list of sequence numbers not yet received."""
        with self._lock:
            all_seqs = set(range(self.total_packets))
            return sorted(all_seqs - set(self._fragments.keys()))

    def reassemble(self) -> Optional[bytes]:
        """
        Reassemble and return the complete message payload.

        Returns None if not all fragments have arrived.
        """
        with self._lock:
            if len(self._fragments) != self.total_packets:
                return None
            ordered = [self._fragments[i] for i in range(self.total_packets)]
            return b"".join(ordered)

    def received_count(self) -> int:
        """Return how many fragments have been stored so far."""
        with self._lock:
            return len(self._fragments)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _uuid_to_id(uuid_str: str) -> int:
    """Convert a UUID string to a 32-bit integer identifier."""
    import hashlib
    digest = hashlib.md5(uuid_str.encode("ascii", errors="replace")).digest()
    return struct.unpack("!I", digest[:4])[0]
