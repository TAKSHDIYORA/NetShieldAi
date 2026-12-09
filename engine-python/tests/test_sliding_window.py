from schemas import PacketEvent
from sliding_window import VelocityGuard

BASE = {
    "src_ip": "10.0.0.9",
    "dst_ip": "192.168.1.10",
    "src_port": 52000,
    "dst_port": 443,
    "protocol": "TCP",
    "flags": ["SYN"],
    "payload_bytes": 0,
}


def test_detects_syn_flood_inside_window():
    guard = VelocityGuard(window_sec=5.0, syn_threshold=3, port_threshold=10)

    for ts in [100.0, 100.5, 101.0]:
        res = guard.inspect(PacketEvent(**BASE, timestamp=ts))
        assert res is None

    alert = guard.inspect(PacketEvent(**BASE, timestamp=101.5))
    assert alert is not None
    assert alert["verdict"] == "ALERT"
    assert "SYN flood" in alert["reason"]


def test_evicts_expired_syns_outside_window():
    guard = VelocityGuard(window_sec=5.0, syn_threshold=3, port_threshold=10)

    for ts in [10.0, 10.5, 11.0]:
        assert guard.inspect(PacketEvent(**BASE, timestamp=ts)) is None

    # At t=16.5, cutoff=11.5 -> all 3 old SYNs are evicted, so count becomes 1
    res = guard.inspect(PacketEvent(**BASE, timestamp=16.5))
    assert res is None


def test_detects_port_scan_distinct_ports():
    guard = VelocityGuard(window_sec=5.0, syn_threshold=20, port_threshold=3)

    # Hitting the SAME port 5 times must NOT trigger a port scan
    for _ in range(5):
        pkt = PacketEvent(**{**BASE, "dst_port": 80, "flags": ["ACK"]}, timestamp=100.0)
        assert guard.inspect(pkt) is None

    # Hitting 3 MORE distinct ports (total = 4 > threshold 3) MUST trigger alert
    assert guard.inspect(PacketEvent(**{**BASE, "dst_port": 22}, timestamp=100.1)) is None
    assert guard.inspect(PacketEvent(**{**BASE, "dst_port": 443}, timestamp=100.2)) is None

    alert = guard.inspect(PacketEvent(**{**BASE, "dst_port": 3306}, timestamp=100.3))
    assert alert is not None
    assert alert["verdict"] == "ALERT"
    assert "Port scan" in alert["reason"]