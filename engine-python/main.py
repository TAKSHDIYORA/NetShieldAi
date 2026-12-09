from fastapi import FastAPI
from schemas import PacketEvent
from flow_engine import reconstruct_flows
from ip_trie import ip_to_int
app = FastAPI(title="netshield-AI")

@app.get("/health")
def health():
        return {"status":"ok","service":"engine-python"}
    
@app.post("/inspect/packet")
def inspect_packet(pkt:PacketEvent):
        if pkt.dst_port in [22,23,3306,6379] :
            return {"verdict" : "ALERT","reason" : "High-risk service port probe"}
        elif pkt.protocol == "UDP" and pkt.dst_port == 53 and pkt.payload_bytes > 512 :
            return {"verdict" : "ALERT","reason" : "Possible DNS tunneling (oversized DNS payload)"}
        else :
            return {"verdict" : "ALLOW","reason" : "Normal packet"}
 
@app.post("/flows/reconstruct")
def flows_reconstruct(packets : list[PacketEvent]):
       
       flows = reconstruct_flows(packets)
       return {"flow_count" : len(flows), "flows" : flows}
       
            

def main():
   print()      
            
if __name__ == "__main__":
    main()
    ip = ip_to_int("193.12.16.1")
    print(ip)
