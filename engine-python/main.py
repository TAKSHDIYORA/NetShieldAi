from fastapi import FastAPI
from schemas import PacketEvent
from flow_engine import reconstruct_flows
from ip_trie import ip_to_int
from pipeline import SecurityPipeLine
app = FastAPI(title="netshield-AI")
pipeline = SecurityPipeLine()

@app.get("/health")
def health():
        return {"status":"ok","service":"engine-python"}
    
@app.post("/inspect/packet")
def inspect_packet(pkt:PacketEvent):
        return pipeline.run(pkt)
 
@app.post("/flows/reconstruct")
def flows_reconstruct(packets : list[PacketEvent]):
       
       flows = reconstruct_flows(packets)
       return {"flow_count" : len(flows), "flows" : flows}
    
