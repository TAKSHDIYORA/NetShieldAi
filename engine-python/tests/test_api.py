from fastapi.testclient import TestClient
from main import app

client = TestClient(app)
BASE_PACKET = {
    "src_ip": "10.0.0.5",
    "dst_ip": "192.168.1.10",
    "src_port": 54321,
    "dst_port": 443,
    "protocol": "TCP",
    "payload_bytes": 120,
}
def test_health_check():
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status" : "ok" , "service" : "engine-python"}

def test_normal_https_packet() :
    res = client.post("/inspect/packet",json={**BASE_PACKET,
        "dst_port":443,
        "protocol" : "TCP"        
    })
    assert res.status_code == 200
    assert res.json()["verdict"] ==  "ALLOW"   
    
def test_risky_ssh_port():
    res = client.post("/inspect/packet",json={**BASE_PACKET,
        "dst_port" : 22,
        "protocol" : "TCP"
    })     
    assert res.status_code == 200
    assert res.json()["verdict"] ==  "ALERT"
    
def test_dns_tunneling_packet() :
    res = client.post("/inspect/packet",json={**BASE_PACKET,
        "dst_port" : 53,
        "protocol" : "UDP",
        "payload_bytes": 1024
    })    
    assert res.status_code == 200
    assert res.json()["verdict"] ==  "ALERT"
    
def test_invalid_port_rejected() :
    res = client.post("/inspect/packet",json={**BASE_PACKET,
        "dst_port" : 70000
    })    
    assert res.status_code == 422