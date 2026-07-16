"""CLI entry point for CypherSniff packet capture."""

import argparse
import logging
import sys

from scapy.all import conf

from cyphersniff import CaptureSession
from cyphersniff.capture import live_capture_hint


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="CypherSniff — lightweight network intrusion detection system",
    )
    parser.add_argument(
        "-c", "--count",
        type=int,
        default=100,
        help="Number of packets to capture (default: 100)",
    )
    parser.add_argument(
        "-i", "--interface",
        type=str,
        default=None,
        help="Network interface to sniff on (default: system default)",
    )
    parser.add_argument(
        "-r", "--pcap",
        type=str,
        default=None,
        help="Path to a PCAP file for offline analysis",
    )
    parser.add_argument(
        "--bandwidth-threshold",
        type=int,
        default=50_000,
        help="High-bandwidth alert threshold in bytes (default: 50000)",
    )
    parser.add_argument(
        "--ddos-threshold",
        type=int,
        default=100,
        help="DDoS alert threshold in packets per hour (default: 100)",
    )
    parser.add_argument(
        "--port-scan-threshold",
        type=int,
        default=10,
        help="Port scan alert threshold in unique ports (default: 10)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose logging",
    )
    return parser


def print_summary(session: CaptureSession) -> None:
    stats = session.stats
    print("\n" + "=" * 50)
    print("  CypherSniff — Capture Summary")
    print("=" * 50)
    print(f"  Packets:       {stats.total_packets:,}")
    print(f"  Total bytes:   {stats.totalbytes:,}")
    print(f"  Top protocol:  {stats.get_top_protocol()}")
    print(f"  Top talker:    {stats.get_top_device()}")
    print(f"  Top source:    {stats.get_top_sourceip()}")
    print(f"  Top dest:      {stats.get_top_destinationip()}")
    print(f"  Protocols:     {stats.protocol_counts}")

    if session.alert_history:
        print(f"\n  Alerts ({len(session.alert_history)}):")
        for alert in session.alert_history:
            print(f"    [{alert['type']}] {alert['message']}")
    else:
        print("\n  No alerts detected.")
    print("=" * 50 + "\n")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )

    session = CaptureSession(
        bandwidth_threshold=args.bandwidth_threshold,
        ddos_threshold=args.ddos_threshold,
        port_scan_threshold=args.port_scan_threshold,
    )

    try:
        if args.pcap:
            count = session.capture_pcap(args.pcap)
            logging.info("Processed %d packets from %s", count, args.pcap)
        else:
            if not conf.use_pcap and sys.platform == "win32":
                logging.warning("%s", live_capture_hint())
            logging.info("Starting live capture (%d packets)...", args.count)
            session.capture_live(count=args.count, interface=args.interface)
    except PermissionError:
        logging.error(
            "Permission denied. Live capture requires administrator privileges "
            "and Npcap (Windows) or libpcap (Linux/macOS)."
        )
        return 1
    except OSError as exc:
        if "administrator" in str(exc).lower() or "npcap" in str(exc).lower():
            logging.error("%s", live_capture_hint())
        else:
            logging.error("Capture failed: %s", exc)
        return 1
    except Exception as exc:
        logging.error("Capture failed: %s", exc)
        return 1

    print_summary(session)
    return 0


if __name__ == "__main__":
    sys.exit(main())
