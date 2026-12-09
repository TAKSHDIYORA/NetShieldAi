from pipeline import SecurityPipeLine
from schemas import PacketEvent

BASE = {
    "src_ip": "10.0.0.5",
    "dst_ip": "192.168.1.10",
    "src_port": 51000,
    "dst_port": 443,
    "protocol": "TCP",
    "payload_bytes": 120,
}


def test_pipeline_blocks_malicious_domain():
    pipe = SecurityPipeLine()
    pipe.domain_filter.add_domain("evil-c2.xyz")

    res = pipe.run(PacketEvent(**BASE, domain="evil-c2.xyz"))
    assert res["verdict"] == "BLOCK"
    assert res["stage"] == "BLOOM_FILTER"


def test_pipeline_blocks_cidr_subnet():
    pipe = SecurityPipeLine()
    pipe.cidr_filter.add_cidr("45.33.12.0/24")

    res = pipe.run(PacketEvent(**{**BASE, "src_ip": "45.33.12.88"}))
    assert res["verdict"] == "BLOCK"
    assert res["stage"] == "IP_TRIE"


def test_pipeline_short_circuits_at_first_match():
    pipe = SecurityPipeLine()
    pipe.cidr_filter.add_cidr("45.33.12.0/24")

    # Packet matches BOTH CIDR Trie (Stage 2) AND risky SSH port 22 (Stage 4)
    # Chain of Responsibility MUST stop at IP_TRIE first!
    pkt = PacketEvent(**{**BASE, "src_ip": "45.33.12.88", "dst_port": 22})
    res = pipe.run(pkt)

    assert res["verdict"] == "BLOCK"
    assert res["stage"] == "IP_TRIE"