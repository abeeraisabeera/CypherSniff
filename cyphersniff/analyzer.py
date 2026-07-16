"""Packet parsing — converts Scapy packets into structured dictionaries."""

from datetime import datetime

from scapy.layers.inet import IP, TCP, UDP

PROTOCOL_MAP = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}


class Analyzer:
    """Extracts relevant fields from captured network packets."""

    def analyze(self, scapy_packet) -> dict | None:
        if not scapy_packet.haslayer(IP):
            return None

        ip = scapy_packet[IP]
        source_port = None
        destination_port = None

        if scapy_packet.haslayer(TCP):
            source_port = scapy_packet[TCP].sport
            destination_port = scapy_packet[TCP].dport
        elif scapy_packet.haslayer(UDP):
            source_port = scapy_packet[UDP].sport
            destination_port = scapy_packet[UDP].dport

        return {
            "packetid": ip.id,
            "sourceip": ip.src,
            "destinationip": ip.dst,
            "protocol": PROTOCOL_MAP.get(ip.proto, "UNKNOWN"),
            "size": len(scapy_packet),
            "hour": datetime.fromtimestamp(float(scapy_packet.time)).hour,
            "destinationport": destination_port,
            "sourceport": source_port,
        }
