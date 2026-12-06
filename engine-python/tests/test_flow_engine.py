from flow_engine import reconstruct_flows
from schemas import PacketEvent

BASE = {
    "src_ip": "10.0.0.5",
    "dst_ip": "192.168.1.10",
    "src_port": 51000,
    "dst_port": 443,
    "protocol": "TCP",
    "payload_bytes": 100,
}

def test_merges_same_five_tuple():
    
    packets = [
        PacketEvent(**BASE, flags = ["SYN"]),
        PacketEvent(**BASE,flags = ["SYN","ACK"]),
        PacketEvent(**BASE,flags = ["ACK"])
    ]
    
    flows = reconstruct_flows(packets);
    assert len(flows)==1 and flows[0].packet_count == 3 and flows[0].syn_count ==1 and flows[0].ack_count == 2
    

def test_separates_different_ports() :
     packets = [
            PacketEvent(**{**BASE, "flags" : ["SYN"],"dst_port" : 433}),
            PacketEvent(**{**BASE, "flags" : ["SYN"]})
            ]
     flows = reconstruct_flows(packets) 
     assert len(flows) == 2  