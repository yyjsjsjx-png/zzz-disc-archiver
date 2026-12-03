"""Passive UDP capture through the built-in Windows Packet Monitor API, plus PCAPNG I/O.

- Listens only to UDP 20501 on local adapters; sends nothing, touches no game process,
  needs no Npcap/WinDivert driver (``pktmonapi.dll`` ships with Windows 10 2004+ / 11).
- Real-time stream callback, no intermediate .etl file.
- Parses Ethernet / VLAN / Wi-Fi 802.11 / raw IPv4 & IPv6 frames; de-duplicates by pktGroupId.
- PCAPNG writer/reader for recording samples and offline replay.
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator


ZZZ_GAME_PORT = 20501
_PKTMON_API_VERSION = 0x00010000
_FILETIME_EPOCH_DIFF = 116444736000000000  # 1601-01-01 -> 1970-01-01 (100ns ticks)


@dataclass(frozen=True)
class UdpPacket:
    timestamp: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    payload: bytes

    @property
    def direction(self) -> str:
        if self.src_port == ZZZ_GAME_PORT:
            return "incoming"
        if self.dst_port == ZZZ_GAME_PORT:
            return "outgoing"
        return "incoming"

    @property
    def flow_id(self) -> str:
        a = (self.src_ip, self.src_port)
        b = (self.dst_ip, self.dst_port)
        lo, hi = (a, b) if a <= b else (b, a)
        return f"{lo[0]}:{lo[1]}-{hi[0]}:{hi[1]}"


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------- generic L2/L3/UDP frame parsing (Ethernet / Wi-Fi 802.11 / raw IP / VLAN) ----------

def parse_udp_from_frame(raw: bytes, packet_type: int = 1, target_port: int = ZZZ_GAME_PORT) -> tuple[str, int, str, int, bytes] | None:
    """Extract the UDP datagram for ``target_port`` from a raw L2/L3 frame.

    packet_type: 1=Ethernet, 2=Wi-Fi (802.11), 3=raw IP, 0=sniff
    """
    if len(raw) < 28:
        return None

    # 1. Raw IP (packet_type == 3)
    if packet_type == 3:
        return _parse_ip(raw, 0, target_port)

    # 2. Ethernet (packet_type == 1)
    if packet_type == 1 and len(raw) >= 14:
        eth_type = struct.unpack_from(">H", raw, 12)[0]
        off = 14
        # 802.1Q / QinQ VLAN tags
        while eth_type in (0x8100, 0x88A8) and off + 4 <= len(raw):
            eth_type = struct.unpack_from(">H", raw, off + 2)[0]
            off += 4
        if eth_type in (0x0800, 0x86DD):
            res = _parse_ip(raw, off, target_port)
            if res is not None:
                return res

    # 3. Wi-Fi 802.11 (packet_type == 2, or Wi-Fi frames Windows labels as Ethernet)
    res_wifi = _parse_wifi_80211(raw, target_port)
    if res_wifi is not None:
        return res_wifi

    # 4. last resort: raw IP at offset 0
    return _parse_ip(raw, 0, target_port)


def _parse_wifi_80211(raw: bytes, target_port: int) -> tuple[str, int, str, int, bytes] | None:
    if len(raw) < 32:
        return None
    fc = struct.unpack_from("<H", raw, 0)[0]
    ftype = (fc >> 2) & 0x3
    subtype = (fc >> 4) & 0xF
    if ftype != 2:  # Data frame
        return None
    to_ds = (fc >> 8) & 1
    from_ds = (fc >> 9) & 1
    hdr_len = 24
    if to_ds and from_ds:
        hdr_len += 6
    if subtype & 0x8:  # QoS data
        hdr_len += 2
    if fc & 0x8000:  # Order / HT Control
        hdr_len += 4
    if hdr_len + 8 > len(raw):
        return None
    # LLC/SNAP: AA AA 03 00 00 00 + EtherType(2B)
    if raw[hdr_len : hdr_len + 3] == b"\xaa\xaa\x03":
        eth_type = struct.unpack_from(">H", raw, hdr_len + 6)[0]
        if eth_type in (0x0800, 0x86DD):
            return _parse_ip(raw, hdr_len + 8, target_port)
    return None


def _parse_ip(raw: bytes, off: int, target_port: int) -> tuple[str, int, str, int, bytes] | None:
    if off >= len(raw):
        return None
    ver = raw[off] >> 4
    if ver == 4:
        if off + 20 > len(raw):
            return None
        ihl = (raw[off] & 0x0F) * 4
        if ihl < 20 or off + ihl + 8 > len(raw):
            return None
        total_len = struct.unpack_from(">H", raw, off + 2)[0]
        proto = raw[off + 9]
        if proto != 17:  # UDP
            return None
        src_ip = f"{raw[off + 12]}.{raw[off + 13]}.{raw[off + 14]}.{raw[off + 15]}"
        dst_ip = f"{raw[off + 16]}.{raw[off + 17]}.{raw[off + 18]}.{raw[off + 19]}"
        udp_off = off + ihl
        ip_end = min(len(raw), off + total_len) if total_len >= ihl + 8 else len(raw)
    elif ver == 6:
        if off + 48 > len(raw):
            return None
        payload_len = struct.unpack_from(">H", raw, off + 4)[0]
        nxt = raw[off + 6]
        if nxt != 17:
            return None
        src_ip = str(ipaddress.IPv6Address(raw[off + 8 : off + 24]))
        dst_ip = str(ipaddress.IPv6Address(raw[off + 24 : off + 40]))
        udp_off = off + 40
        ip_end = min(len(raw), udp_off + payload_len)
    else:
        return None

    if udp_off + 8 > ip_end:
        return None
    src_port, dst_port, udp_len, _ = struct.unpack_from(">HHHH", raw, udp_off)
    if src_port != target_port and dst_port != target_port:
        return None
    if udp_len < 8:
        return None
    data_end = min(ip_end, udp_off + udp_len)
    return src_ip, src_port, dst_ip, dst_port, raw[udp_off + 8 : data_end]


# ---------- pktmonapi.dll structures (64-bit ABI) ----------

class _PktMonIpAddress(ctypes.Union):
    _fields_ = [
        ("ipv4", ctypes.c_uint32),
        ("ipv4_bytes", ctypes.c_uint8 * 4),
        ("ipv6", ctypes.c_uint64 * 2),
        ("ipv6_bytes", ctypes.c_uint8 * 16),
    ]


class _PktMonProtocolConstraint(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_wchar * 64),
        ("is_present_value", ctypes.c_uint32),
        ("mac1", ctypes.c_uint8 * 6),
        ("mac2", ctypes.c_uint8 * 6),
        ("vlan_id", ctypes.c_uint16),
        ("ether_type", ctypes.c_uint16),
        ("dscp", ctypes.c_uint16),
        ("transport_protocol", ctypes.c_uint8),
        ("ip1", _PktMonIpAddress),
        ("ip2", _PktMonIpAddress),
        ("prefix_length1", ctypes.c_uint8),
        ("prefix_length2", ctypes.c_uint8),
        ("port1", ctypes.c_uint16),
        ("port2", ctypes.c_uint16),
        ("tcp_flags", ctypes.c_uint8),
        ("encap_type", ctypes.c_uint32),
        ("vxlan_port", ctypes.c_uint16),
        ("packets", ctypes.c_uint64),
        ("bytes", ctypes.c_uint64),
    ]


class _PktMonStreamMetadata(ctypes.Structure):
    _fields_ = [
        ("pkt_group_id", ctypes.c_uint64),
        ("pkt_count", ctypes.c_uint16),
        ("appearance_count", ctypes.c_uint16),
        ("direction_name", ctypes.c_uint16),
        ("packet_type", ctypes.c_uint16),
        ("component_id", ctypes.c_uint16),
        ("edge_id", ctypes.c_uint16),
        ("reserved", ctypes.c_uint16),
        ("drop_reason", ctypes.c_uint32),
        ("drop_location", ctypes.c_uint32),
        ("processor", ctypes.c_uint16),
        ("timestamp", ctypes.c_int64),
    ]


class _PktMonStreamDataDescriptor(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.c_void_p),
        ("data_size", ctypes.c_uint32),
        ("metadata_offset", ctypes.c_uint32),
        ("packet_offset", ctypes.c_uint32),
        ("packet_length", ctypes.c_uint32),
        ("missed_write_count", ctypes.c_uint32),
        ("missed_read_count", ctypes.c_uint32),
    ]


# Offline replay can import this module on platforms without the Windows callback ABI.
_CALLBACK_TYPE = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
_EVENT_CB_TYPE = _CALLBACK_TYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int)
_DATA_CB_TYPE = _CALLBACK_TYPE(None, ctypes.c_void_p, ctypes.POINTER(_PktMonStreamDataDescriptor))


class _PktMonRealtimeStreamConfig(ctypes.Structure):
    _fields_ = [
        ("user_context", ctypes.c_void_p),
        ("event_callback", _EVENT_CB_TYPE),
        ("data_callback", _DATA_CB_TYPE),
        ("buffer_size_multiplier", ctypes.c_uint16),
        ("truncation_size", ctypes.c_uint16),
    ]


class PktMonRealtimeCapture:
    """Real-time UDP capture via ``pktmonapi.dll`` (requires administrator rights)."""

    def __init__(
        self,
        port: int = ZZZ_GAME_PORT,
        on_packet: Callable[[UdpPacket], None] | None = None,
        on_log: Callable[[str], None] | None = None,
    ) -> None:
        self.port = port
        self.on_packet = on_packet
        self.on_log = on_log or (lambda _: None)

        self._dll = None
        self._handle = ctypes.c_void_p()
        self._session = ctypes.c_void_p()
        self._stream = ctypes.c_void_p()
        self._running = False
        self._lock = threading.Lock()

        # PktMon reports the same pktGroupId at several stack layers; duplicates across adapters
        # are merged later by KCP (conv, token, sn).
        self._seen_groups: set[tuple[int, int]] = set()
        self._seen_order: deque[tuple[int, int]] = deque()
        self._max_seen = 16384

        self._event_cb_ref = None
        self._data_cb_ref = None
        self._stream_cfg_ref = None

        self.raw_events = 0
        self.udp_delivered = 0
        self.missed_writes = 0
        self.missed_reads = 0
        self.ring_buffer_bytes = 0

    def start(self) -> None:
        if os.name != "nt":
            raise OSError("Packet Monitor live capture requires Windows")
        if ctypes.sizeof(_PktMonProtocolConstraint) != 216 or _PktMonProtocolConstraint.port1.offset != 0xBA:
            raise OSError("Packet Monitor capture requires a compatible 64-bit Python runtime")
        if not is_admin():
            raise PermissionError("Packet Monitor capture requires administrator rights (run from an elevated terminal)")
        dll_path = Path(r"C:\Windows\System32\pktmonapi.dll")
        if not dll_path.is_file():
            raise RuntimeError("C:\\Windows\\System32\\pktmonapi.dll not found (needs Windows 10 2004+ / Windows 11)")

        dll = ctypes.WinDLL(str(dll_path))
        dll.PacketMonitorInitialize.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        dll.PacketMonitorInitialize.restype = ctypes.c_long
        dll.PacketMonitorUninitialize.argtypes = [ctypes.c_void_p]
        dll.PacketMonitorUninitialize.restype = None

        dll.PacketMonitorCreateLiveSession.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p)]
        dll.PacketMonitorCreateLiveSession.restype = ctypes.c_long
        dll.PacketMonitorCloseSessionHandle.argtypes = [ctypes.c_void_p]
        dll.PacketMonitorCloseSessionHandle.restype = None

        dll.PacketMonitorAddCaptureConstraint.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PktMonProtocolConstraint)]
        dll.PacketMonitorAddCaptureConstraint.restype = ctypes.c_long

        dll.PacketMonitorCreateRealtimeStream.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_PktMonRealtimeStreamConfig),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        dll.PacketMonitorCreateRealtimeStream.restype = ctypes.c_long
        dll.PacketMonitorCloseRealtimeStream.argtypes = [ctypes.c_void_p]
        dll.PacketMonitorCloseRealtimeStream.restype = None

        dll.PacketMonitorAttachOutputToSession.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        dll.PacketMonitorAttachOutputToSession.restype = ctypes.c_long

        dll.PacketMonitorSetSessionActive.argtypes = [ctypes.c_void_p, ctypes.c_int]
        dll.PacketMonitorSetSessionActive.restype = ctypes.c_long

        self._dll = dll

        hr = dll.PacketMonitorInitialize(_PKTMON_API_VERSION, None, ctypes.byref(self._handle))
        if hr < 0 or not self._handle.value:
            raise RuntimeError(f"PacketMonitorInitialize failed: HRESULT=0x{hr & 0xFFFFFFFF:08X}")

        try:
            sess_name = f"zzz-disc-archiver-{os.getpid()}"
            hr = dll.PacketMonitorCreateLiveSession(self._handle, sess_name, ctypes.byref(self._session))
            if hr < 0 or not self._session.value:
                raise RuntimeError(f"PacketMonitorCreateLiveSession failed: HRESULT=0x{hr & 0xFFFFFFFF:08X}")

            # filter UDP <port> only (bit 5 = transportProtocol, bit 11 = port1)
            constraint = _PktMonProtocolConstraint()
            constraint.name = f"ZZZ-UDP-{self.port}"
            constraint.is_present_value = (1 << 5) | (1 << 11)
            constraint.transport_protocol = 17  # UDP
            constraint.port1 = self.port
            hr = dll.PacketMonitorAddCaptureConstraint(self._session, ctypes.byref(constraint))
            if hr < 0:
                raise RuntimeError(f"PacketMonitorAddCaptureConstraint failed: HRESULT=0x{hr & 0xFFFFFFFF:08X}")

            self._event_cb_ref = _EVENT_CB_TYPE(self._on_stream_event)
            self._data_cb_ref = _DATA_CB_TYPE(self._on_stream_data)
            # kernel ring buffer = 256 KB x multiplier (1..10); the real size is reported by the Started event
            created_mult = 10
            hr = -1
            for mult in (10, 4, 1):
                cfg = _PktMonRealtimeStreamConfig(
                    user_context=None,
                    event_callback=self._event_cb_ref,
                    data_callback=self._data_cb_ref,
                    buffer_size_multiplier=mult,
                    truncation_size=9000,
                )
                self._stream_cfg_ref = cfg
                self._stream = ctypes.c_void_p()
                hr = dll.PacketMonitorCreateRealtimeStream(self._handle, ctypes.byref(cfg), ctypes.byref(self._stream))
                if hr >= 0 and self._stream.value:
                    created_mult = mult
                    break
            if hr < 0 or not self._stream.value:
                raise RuntimeError(f"PacketMonitorCreateRealtimeStream failed: HRESULT=0x{hr & 0xFFFFFFFF:08X}")

            hr = dll.PacketMonitorAttachOutputToSession(self._session, self._stream)
            if hr < 0:
                raise RuntimeError(f"PacketMonitorAttachOutputToSession failed: HRESULT=0x{hr & 0xFFFFFFFF:08X}")

            hr = dll.PacketMonitorSetSessionActive(self._session, 1)
            if hr < 0:
                raise RuntimeError(f"PacketMonitorSetSessionActive failed: HRESULT=0x{hr & 0xFFFFFFFF:08X}")

            self._running = True
            self.on_log(f"Packet Monitor stream started (UDP {self.port} only, buffer x{created_mult}, passive)")
        except Exception:
            self.stop()
            raise

    def stop(self) -> None:
        with self._lock:
            self._running = False
            dll = self._dll
            if dll is not None:
                if self._session.value:
                    try:
                        dll.PacketMonitorSetSessionActive(self._session, 0)
                    except Exception:
                        pass
                if self._stream.value:
                    try:
                        dll.PacketMonitorCloseRealtimeStream(self._stream)
                    except Exception:
                        pass
                    self._stream = ctypes.c_void_p()
                if self._session.value:
                    try:
                        dll.PacketMonitorCloseSessionHandle(self._session)
                    except Exception:
                        pass
                    self._session = ctypes.c_void_p()
                if self._handle.value:
                    try:
                        dll.PacketMonitorUninitialize(self._handle)
                    except Exception:
                        pass
                    self._handle = ctypes.c_void_p()
            self._dll = None

    def _on_stream_event(self, _ctx, info, event_kind: int) -> None:
        # 0=Started, 1=Stopped, 2=FatalError, 3=ProcessInfo (PACKETMONITOR_STREAM_EVENT_KIND)
        try:
            if event_kind == 0 and info:
                # PACKETMONITOR_STREAM_START_INFO_OUT { ULONG PacketBufferSizeInBytes; UINT16 TruncationSize; }
                buf_bytes = ctypes.c_uint32.from_address(info).value
                self.ring_buffer_bytes = int(buf_bytes)
                self.on_log(f"Packet Monitor ring buffer: {buf_bytes / 1024 / 1024:.1f} MB")
            elif event_kind == 2:
                self.on_log("warning: Packet Monitor stream hit a fatal error and stopped; restart the capture")
            elif event_kind == 3 and info:
                # PACKETMONITOR_STREAM_PROCESS_INFO_OUT { BOOLEAN IsWarning; DWORD Reason; UINT64 PacketLength; }
                reason = ctypes.c_uint32.from_address(info + 4).value
                self.on_log(f"Packet Monitor notice: reason={reason}")
        except Exception:
            pass

    def _on_stream_data(self, _ctx, desc_ptr) -> None:
        if not self._running or not desc_ptr:
            return
        try:
            desc = desc_ptr.contents
            if not desc.data or desc.packet_length < 28:
                return
            if desc.packet_offset > desc.data_size or desc.packet_length > desc.data_size - desc.packet_offset:
                return

            self.raw_events += 1
            if desc.missed_write_count:
                self.missed_writes += int(desc.missed_write_count)
            if desc.missed_read_count:
                self.missed_reads += int(desc.missed_read_count)
            meta_size = desc.packet_offset - desc.metadata_offset
            pkt_type = 1
            pkt_group_id = 0
            unix_ts = time.time()

            if meta_size >= ctypes.sizeof(_PktMonStreamMetadata):
                meta = _PktMonStreamMetadata.from_address(desc.data + desc.metadata_offset)
                pkt_type = int(meta.packet_type)
                pkt_group_id = int(meta.pkt_group_id)
                if meta.timestamp > _FILETIME_EPOCH_DIFF:
                    unix_ts = (meta.timestamp - _FILETIME_EPOCH_DIFF) / 1e7

            raw_pkt = ctypes.string_at(desc.data + desc.packet_offset, desc.packet_length)
            parsed = parse_udp_from_frame(raw_pkt, packet_type=pkt_type, target_port=self.port)
            if parsed is None:
                return

            src_ip, src_port, dst_ip, dst_port, payload = parsed
            # cheap de-dup on (pkt_group_id, len(payload)) to keep the callback fast
            if pkt_group_id:
                dedup_key = (pkt_group_id, len(payload))
                if dedup_key in self._seen_groups:
                    return
                self._seen_groups.add(dedup_key)
                self._seen_order.append(dedup_key)
                if len(self._seen_order) > self._max_seen:
                    old = self._seen_order.popleft()
                    self._seen_groups.discard(old)

            self.udp_delivered += 1
            if self.on_packet:
                self.on_packet(
                    UdpPacket(
                        timestamp=unix_ts,
                        src_ip=src_ip,
                        src_port=src_port,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        payload=payload,
                    )
                )
        except Exception:
            pass


# ---------- dependency-free PCAPNG writer (Wireshark compatible) ----------


def _pad4(data: bytes) -> bytes:
    rem = len(data) & 3
    return data if rem == 0 else data + b"\x00" * (4 - rem)


def _pcapng_block(btype: int, body: bytes) -> bytes:
    padded = _pad4(body)
    total_len = 12 + len(padded)
    return struct.pack("<II", btype, total_len) + padded + struct.pack("<I", total_len)


def _build_raw_ip_udp_frame(pkt: UdpPacket) -> bytes:
    src = ipaddress.ip_address(pkt.src_ip)
    dst = ipaddress.ip_address(pkt.dst_ip)
    udp_len = 8 + len(pkt.payload)
    udp_hdr = struct.pack(">HHHH", pkt.src_port, pkt.dst_port, udp_len, 0)
    if src.version == 4 and dst.version == 4:
        total_len = 20 + udp_len
        ip_hdr = struct.pack(
            ">BBHHHBBH4s4s",
            0x45,
            0,
            total_len,
            0,
            0,
            64,
            17,
            0,
            src.packed,
            dst.packed,
        )
        return ip_hdr + udp_hdr + pkt.payload
    # IPv6
    src6 = src if src.version == 6 else ipaddress.IPv6Address(f"::ffff:{pkt.src_ip}")
    dst6 = dst if dst.version == 6 else ipaddress.IPv6Address(f"::ffff:{pkt.dst_ip}")
    ip6_hdr = struct.pack(">IHBB16s16s", 0x60000000, udp_len, 17, 64, src6.packed, dst6.packed)
    return ip6_hdr + udp_hdr + pkt.payload


class PcapngWriter:
    """Thread-safe PCAPNG writer (LinkType 101, raw IP)."""

    def __init__(self, path: Path, *, overwrite: bool = True) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._fh = self.path.open("wb" if overwrite else "xb")
        self.packet_count = 0
        self.started_at = time.time()
        # Section Header Block (SHB)
        shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        self._fh.write(_pcapng_block(0x0A0D0D0A, shb_body))
        # Interface Description Block (IDB): LinkType=101 (LINKTYPE_RAW), snaplen=65535
        idb_body = struct.pack("<HHI", 101, 0, 65535)
        self._fh.write(_pcapng_block(0x00000001, idb_body))
        self._fh.flush()

    def write_udp(self, pkt: UdpPacket) -> None:
        frame = _build_raw_ip_udp_frame(pkt)
        ts_us = max(0, int(pkt.timestamp * 1_000_000))
        ts_hi = (ts_us >> 32) & 0xFFFFFFFF
        ts_lo = ts_us & 0xFFFFFFFF
        epb_body = struct.pack("<IIIII", 0, ts_hi, ts_lo, len(frame), len(frame)) + frame
        block = _pcapng_block(0x00000006, epb_body)
        with self._lock:
            if self._fh is None:
                return
            self._fh.write(block)
            self.packet_count += 1
            if self.packet_count % 32 == 0:
                self._fh.flush()

    def close(self) -> int:
        with self._lock:
            if self._fh is not None:
                try:
                    self._fh.flush()
                    self._fh.close()
                finally:
                    self._fh = None
            return self.packet_count


# ---------- PCAPNG reader (offline replay) ----------

def iter_pcapng_udp(path: Path, target_port: int = ZZZ_GAME_PORT) -> Iterator[UdpPacket]:
    """Yield UDP packets for ``target_port`` from a PCAPNG file (Ethernet / Wi-Fi / raw IP)."""
    data = path.read_bytes()
    pos = 0
    total = len(data)
    if_link_types: list[int] = []
    if_ts_resols: list[float] = []

    while pos + 12 <= total:
        btype, blen = struct.unpack_from("<II", data, pos)
        if blen < 12 or pos + blen > total:
            break
        body = data[pos + 8 : pos + blen - 4]
        pos += blen

        if btype == 0x0A0D0D0A:  # Section Header Block
            if_link_types.clear()
            if_ts_resols.clear()
        elif btype == 0x00000001:  # Interface Description Block
            link_type = struct.unpack_from("<H", body, 0)[0] if len(body) >= 2 else 1
            resol = 1e-6
            # optional if_tsresol (opt_code 9)
            opt_off = 8
            while opt_off + 4 <= len(body):
                oc, ol = struct.unpack_from("<HH", body, opt_off)
                opt_off += 4
                if oc == 0:
                    break
                if oc == 9 and ol >= 1 and opt_off < len(body):
                    val = body[opt_off]
                    resol = (2.0 ** -(val & 0x7F)) if (val & 0x80) else (10.0 ** -val)
                opt_off += (ol + 3) & ~3
            if_link_types.append(link_type)
            if_ts_resols.append(resol)
        elif btype == 0x00000006 and len(body) >= 20:  # Enhanced Packet Block
            if_id, ts_hi, ts_lo, cap_len, _orig_len = struct.unpack_from("<IIIII", body, 0)
            frame = body[20 : 20 + cap_len]
            lt = if_link_types[if_id] if if_id < len(if_link_types) else 1
            resol = if_ts_resols[if_id] if if_id < len(if_ts_resols) else 1e-6
            ts = ((ts_hi << 32) | ts_lo) * resol
            pkt_type = 2 if lt == 105 else (3 if lt in (101, 228, 229) else 1)
            parsed = parse_udp_from_frame(frame, packet_type=pkt_type, target_port=target_port)
            if parsed is not None:
                src_ip, src_port, dst_ip, dst_port, payload = parsed
                yield UdpPacket(ts, src_ip, src_port, dst_ip, dst_port, payload)
