"""样例以太网帧的手工编解码。

演练中所有 ``127.0.0.1`` UDP 数据报的载荷都是完整的 Ethernet II 帧字节：

* 探测帧：Ethernet + IPv4 + ICMP Echo Request（目的为虚拟网关 VIP）；
* 应答帧：Ethernet + IPv4 + ICMP Echo Reply（源为虚拟网关 VIP）；
* 无偿 ARP：Ethernet + ARP Request，SPA=TPA=虚拟 IP，源 MAC=虚拟 MAC。

不依赖 scapy，仅用标准库 ``struct`` 拼装/解析，便于在精简容器中运行，
也方便对照抓包字段逐字节核对。
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

ETH_P_IP = 0x0800
ETH_P_ARP = 0x0806

BROADCAST_MAC = b"\xff\xff\xff\xff\xff\xff"
ZERO_MAC = b"\x00\x00\x00\x00\x00\x00"

ICMP_ECHO_REPLY = 0
ICMP_ECHO_REQUEST = 8

ARP_OP_REQUEST = 1
ARP_OP_REPLY = 2

# 探测 ICMP 标识符（"VG"）
PROBE_IDENT = 0x5647

# 探测载荷魔数与结构：GVPN + 32 位完整探测序号 + 64 位发送 monotonic。
# 线上 ICMP 首部的 seq 字段只有 16 位、序号变大时会自然回绕；
# 主机匹配应答以载荷里的完整 32 位序号为准（见 parse_probe_payload）。
PROBE_MAGIC = b"GVPN"
PROBE_PAYLOAD_FMT = "!4sId"
PROBE_PAYLOAD_SIZE = struct.calcsize(PROBE_PAYLOAD_FMT)


# --------------------------------------------------------------------------- #
# 地址工具
# --------------------------------------------------------------------------- #
def mac_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def str_mac(text: str) -> bytes:
    parts = text.strip().split(":")
    if len(parts) != 6:
        raise ValueError(f"非法 MAC 地址: {text!r}")
    return bytes(int(p, 16) for p in parts)


def ip_str(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def str_ip(text: str) -> bytes:
    parts = text.strip().split(".")
    if len(parts) != 4 or any(not (0 <= int(p) <= 255) for p in parts):
        raise ValueError(f"非法 IPv4 地址: {text!r}")
    return bytes(int(p) for p in parts)


def internet_checksum(data: bytes) -> int:
    """RFC 1071 互联网校验和（16 位反码求和）。"""
    if len(data) % 2:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


# --------------------------------------------------------------------------- #
# 帧结构
# --------------------------------------------------------------------------- #
@dataclass
class EthernetFrame:
    dst_mac: bytes
    src_mac: bytes
    ethertype: int
    payload: bytes

    @property
    def is_broadcast(self) -> bool:
        return self.dst_mac == BROADCAST_MAC or (self.dst_mac[0] & 0x01) == 1


def parse_ethernet(data: bytes) -> EthernetFrame:
    if len(data) < 14:
        raise ValueError(f"以太网帧过短: {len(data)} 字节")
    dst = data[0:6]
    src = data[6:12]
    ethertype = struct.unpack("!H", data[12:14])[0]
    return EthernetFrame(dst, src, ethertype, data[14:])


def build_ethernet(dst_mac: bytes, src_mac: bytes, ethertype: int, payload: bytes) -> bytes:
    if len(dst_mac) != 6 or len(src_mac) != 6:
        raise ValueError("MAC 必须为 6 字节")
    return dst_mac + src_mac + struct.pack("!H", ethertype) + payload


# --------------------------------------------------------------------------- #
# IPv4 / ICMP
# --------------------------------------------------------------------------- #
def build_ipv4(src_ip: bytes, dst_ip: bytes, proto: int, payload: bytes,
                ident: int = 0x4000, ttl: int = 64) -> bytes:
    """构造 20 字节无选项 IPv4 首部并自动计算首部校验和。"""
    total_length = 20 + len(payload)
    # !BBHHHBBH = 1+1+2+2+2+1+1+2 = 12 字节，再加 8 字节地址
    header = struct.pack(
        "!BBHHHBBH",
        0x45,          # version=4, IHL=5
        0,             # DSCP/ECN
        total_length,
        ident & 0xFFFF,
        0,             # 不分片
        ttl,
        proto,
        0,             # 校验和占位
    ) + src_ip + dst_ip
    checksum = internet_checksum(header)
    header = struct.pack(
        "!BBHHHBBH",
        0x45, 0, total_length, ident & 0xFFFF, 0, ttl, proto, checksum,
    ) + src_ip + dst_ip
    return header + payload


def build_icmp_echo(icmp_type: int, ident: int, seq: int, data: bytes) -> bytes:
    """构造 ICMP Echo Request/Reply（自动校验和）。"""
    head = struct.pack("!BBHHH", icmp_type, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    checksum = internet_checksum(head + data)
    return struct.pack("!BBHHH", icmp_type, 0, checksum, ident & 0xFFFF, seq & 0xFFFF) + data


@dataclass
class IcmpInfo:
    icmp_type: int
    code: int
    ident: int
    seq: int
    data: bytes


@dataclass
class Ipv4Info:
    src: bytes
    dst: bytes
    proto: int
    ttl: int
    icmp: Optional[IcmpInfo] = None


def parse_ipv4(packet: bytes) -> Optional[Ipv4Info]:
    if len(packet) < 20:
        return None
    version_ihl = packet[0]
    if (version_ihl >> 4) != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl:
        return None
    proto = packet[9]
    src = packet[12:16]
    dst = packet[16:20]
    info = Ipv4Info(src=src, dst=dst, proto=proto, ttl=packet[8])
    if proto == 1 and len(packet) >= ihl + 8:
        icmp_type, code, _csum, ident, seq = struct.unpack(
            "!BBHHH", packet[ihl:ihl + 8]
        )
        info.icmp = IcmpInfo(
            icmp_type=icmp_type,
            code=code,
            ident=ident,
            seq=seq,
            data=packet[ihl + 8:],
        )
    return info


def build_probe_frame(host_mac: str, vmac: str, host_ip: str, vip: str,
                      seq: int, send_mono: float) -> bytes:
    """主机发出的探测帧：ICMP Echo Request，载荷携带完整序号与发送单调时钟。

    ``seq`` 为演练内单调递增的完整序号（不回绕）；ICMP 首部只放低 16 位，
    完整 32 位序号写入载荷，供应答匹配时认准对应探测（首部序号回绕也不串号）。
    """
    data = struct.pack(PROBE_PAYLOAD_FMT, PROBE_MAGIC, seq, send_mono)
    icmp = build_icmp_echo(ICMP_ECHO_REQUEST, PROBE_IDENT, seq & 0xFFFF, data)
    ip = build_ipv4(str_ip(host_ip), str_ip(vip), 1, icmp, ident=PROBE_IDENT)
    return build_ethernet(str_mac(vmac), str_mac(host_mac), ETH_P_IP, ip)


@dataclass
class ProbePayload:
    seq: int
    sent_mono: float


def parse_probe_payload(data: bytes) -> Optional[ProbePayload]:
    """解析 ICMP 载荷中的 GVPN 探测信息；非本探测载荷返回 None。

    序号按无符号 32 位完整解析（与发送端一致，不依赖 16 位 ICMP 首部序号），
    因此 ICMP 首部序号回绕后仍能认准对应的探测。
    """
    if len(data) != PROBE_PAYLOAD_SIZE:
        return None
    magic, seq, sent_mono = struct.unpack(PROBE_PAYLOAD_FMT, data)
    if magic != PROBE_MAGIC:
        return None
    return ProbePayload(seq=seq, sent_mono=sent_mono)


# --------------------------------------------------------------------------- #
# ARP / 无偿 ARP
# --------------------------------------------------------------------------- #
@dataclass
class ArpInfo:
    opcode: int
    sender_mac: bytes
    sender_ip: bytes
    target_mac: bytes
    target_ip: bytes


def build_arp(opcode: int, sender_mac: bytes, sender_ip: bytes,
              target_mac: bytes, target_ip: bytes) -> bytes:
    return (
        struct.pack("!HHBBH", 1, ETH_P_IP, 6, 4, opcode)
        + sender_mac + sender_ip
        + target_mac + target_ip
    )


def parse_arp(payload: bytes) -> Optional[ArpInfo]:
    if len(payload) < 28:
        return None
    htype, ptype, hlen, plen, opcode = struct.unpack("!HHBBH", payload[0:8])
    if htype != 1 or ptype != ETH_P_IP or hlen != 6 or plen != 4:
        return None
    sender_mac = payload[8:14]
    sender_ip = payload[14:18]
    target_mac = payload[18:24]
    target_ip = payload[24:28]
    return ArpInfo(opcode, sender_mac, sender_ip, target_mac, target_ip)


def build_garp_frame(vmac: str, vip: str) -> bytes:
    """无偿 ARP 通告：ARP Request，SPA=TPA=VIP，SHA=虚拟 MAC，目的 MAC 广播。

    交换机按实收帧的源 MAC 学习，因此该帧到达哪个端口，虚拟 MAC 就迁移到哪个端口。
    """
    vmac_b = str_mac(vmac)
    vip_b = str_ip(vip)
    arp = build_arp(ARP_OP_REQUEST, vmac_b, vip_b, ZERO_MAC, vip_b)
    return build_ethernet(BROADCAST_MAC, vmac_b, ETH_P_ARP, arp)


def build_arp_request_frame(sender_mac: str, sender_ip: str,
                            target_ip: str) -> bytes:
    sm = str_mac(sender_mac)
    return build_ethernet(
        BROADCAST_MAC, sm, ETH_P_ARP,
        build_arp(ARP_OP_REQUEST, sm, str_ip(sender_ip), ZERO_MAC, str_ip(target_ip)),
    )


def build_arp_reply_frame(sender_mac: str, sender_ip: str,
                          target_mac: bytes, target_ip: bytes) -> bytes:
    sm = str_mac(sender_mac)
    arp = build_arp(ARP_OP_REPLY, sm, str_ip(sender_ip), target_mac, target_ip)
    return build_ethernet(target_mac, sm, ETH_P_ARP, arp)
