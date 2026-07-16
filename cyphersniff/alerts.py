"""Rule-based intrusion detection alerts."""


class Alerts:
    """Evaluates traffic statistics against configurable IDS rules."""

    def __init__(
        self,
        bandwidth_threshold: int = 50_000,
        ddos_threshold: int = 100,
        port_scan_threshold: int = 10,
    ) -> None:
        self.bandwidth_threshold = bandwidth_threshold
        self.ddos_threshold = ddos_threshold
        self.port_scan_threshold = port_scan_threshold

    def check(self, stats) -> dict | None:
        for checker in (
            self.check_bandwidth,
            self.check_dos,
            self.check_port_scan,
        ):
            alert = checker(stats)
            if alert:
                return alert
        return None

    def check_all(self, stats) -> list[dict]:
        """Return every rule that currently fires (for dashboard log)."""
        alerts = []
        for checker in (
            self.check_bandwidth,
            self.check_dos,
            self.check_port_scan,
        ):
            result = checker(stats)
            if result:
                alerts.append(result)
        return alerts

    def check_bandwidth(self, stats) -> dict | None:
        for device, bytes_used in stats.bytes_per_device.items():
            if bytes_used > self.bandwidth_threshold:
                return {
                    "type": "High Bandwidth",
                    "message": (
                        f"Device {device} transferred {bytes_used:,} bytes "
                        f"(threshold: {self.bandwidth_threshold:,})"
                    ),
                    "bytes": bytes_used,
                    "device": device,
                }
        return None

    def check_dos(self, stats) -> dict | None:
        for (device, hour), packets in stats.packets_per_sourceip_per_hour.items():
            if packets > self.ddos_threshold:
                return {
                    "type": "DDoS Suspected",
                    "message": (
                        f"Device {device} sent {packets:,} packets in hour {hour} "
                        f"(threshold: {self.ddos_threshold:,})"
                    ),
                    "device": device,
                    "hour": hour,
                    "packets": packets,
                }
        return None

    def check_port_scan(self, stats) -> dict | None:
        for device, ports in stats.ports_per_sourceip.items():
            ports = {p for p in ports if p is not None}
            if len(ports) >= self.port_scan_threshold:
                return {
                    "type": "Port Scan",
                    "message": (
                        f"Device {device} contacted {len(ports)} unique destination "
                        f"ports (threshold: {self.port_scan_threshold})"
                    ),
                    "device": device,
                    "ports": sorted(ports),
                }
        return None
