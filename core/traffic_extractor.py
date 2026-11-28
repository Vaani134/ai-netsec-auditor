from collections import defaultdict
from pathlib import Path
import pandas as pd
from scapy.all import IP, TCP, UDP, ICMP, rdpcap

PROTO_MAP = {6: "tcp", 17: "udp", 1: "icmp"}


def _canonical_flow_key(pkt) -> tuple | None:
    """Create a bidirectional 5-tuple key so forward/reverse packets group together."""
    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP]
    proto_num = int(ip.proto)
    proto_name = PROTO_MAP.get(proto_num, "other")

    sport, dport = 0, 0
    if pkt.haslayer(TCP):
        sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
    elif pkt.haslayer(UDP):
        sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)

    ep1 = (ip.src, sport)
    ep2 = (ip.dst, dport)
    # Sort endpoints to group both directions into one flow
    if ep1 <= ep2:
        return (ep1[0], ep2[0], ep1[1], ep2[1], proto_name)
    return (ep2[0], ep1[0], ep2[1], ep1[1], proto_name)


def compute_flow_features(flow_key: tuple, packets: list) -> dict:
    """Compute UNSW-NB15-aligned statistical features for a single bidirectional flow."""
    first_pkt = packets[0]
    src_ip = first_pkt[IP].src
    dst_ip = first_pkt[IP].dst
    _, _, sport, dport, proto_name = flow_key

    timestamps = [float(p.time) for p in packets]
    dur = max(timestamps) - min(timestamps) if len(timestamps) > 1 else 0.0
    safe_dur = max(dur, 1e-6)

    spkts, dpkts = 0, 0
    sbytes, dbytes = 0, 0

    for p in packets:
        pkt_len = len(p)
        if p[IP].src == src_ip:
            spkts += 1
            sbytes += pkt_len
        else:
            dpkts += 1
            dbytes += pkt_len

    total_pkts = spkts + dpkts
    rate = total_pkts / safe_dur
    smean = sbytes / spkts if spkts > 0 else 0.0
    dmean = dbytes / dpkts if dpkts > 0 else 0.0
    sload = (sbytes * 8.0) / safe_dur
    dload = (dbytes * 8.0) / safe_dur

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": sport,
        "dst_port": dport,
        "proto": proto_name,
        "dur": round(dur, 6),
        "spkts": spkts,
        "dpkts": dpkts,
        "sbytes": sbytes,
        "dbytes": dbytes,
        "rate": round(rate, 4),
        "sload": round(sload, 4),
        "dload": round(dload, 4),
        "smean": round(smean, 4),
        "dmean": round(dmean, 4),
    }


def extract_flows_from_pcap(pcap_path: str | Path, max_packets: int = 50000) -> pd.DataFrame:
    """Read a PCAP file and return a DataFrame of bidirectional flow features."""
    packets = rdpcap(str(pcap_path), count=max_packets)
    grouped: dict[tuple, list] = defaultdict(list)

    for pkt in packets:
        key = _canonical_flow_key(pkt)
        if key is not None:
            grouped[key].append(pkt)

    if not grouped:
        return pd.DataFrame()

    rows = [compute_flow_features(k, pkts) for k, pkts in grouped.items()]
    return pd.DataFrame(rows)