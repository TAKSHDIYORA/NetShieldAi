from collections import deque
from schemas import PacketEvent

class VelocityGuard :
    def __init__(self,window_sec = 5.0,syn_threshold: int = 10,port_threshold:int = 5):
        self.syn_logs : dict[str,deque[float]] = {}
        self.port_logs: dict[str,deque[tuple[float,int]]] = {}
        self.port_counts : dict[str,dict[int,int]] = {}
        self.window_sec = window_sec
        self.syn_threshold = syn_threshold
        self.port_threshold = port_threshold
        
    def inspect(self,pkt:PacketEvent) -> dict | None :
        now = pkt.timestamp
        cutoff = now - self.window_sec
        if "SYN" in pkt.flags and "ACK" not in pkt.flags:
         dq = self.syn_logs.setdefault(pkt.src_ip,deque())
         while dq and dq[0]<cutoff : dq.popleft()
         dq.append(now)
         if len(dq) > self.syn_threshold :
           return {"verdict" : "ALERT", "stage" : "SLIDING_WINDOW","reason" : f"SYN flood detected from {pkt.src_ip}"}
        p_dq = self.port_logs.setdefault(pkt.src_ip,deque())
        counts = self.port_counts.setdefault(pkt.src_ip,{})
        while p_dq and p_dq[0][0] < cutoff:
            _,old_port = p_dq.popleft()
            counts[old_port] -=1
            if counts[old_port] == 0:
                del counts[old_port]
        
        p_dq.append((now,pkt.dst_port))
        counts[pkt.dst_port] = counts.get(pkt.dst_port,0)+1
        if len(counts) > self.port_threshold : 
            return {"verdict" : "ALERT","stage" : "SLIDING_WINDOW","reason" : f"Port scan detected from {pkt.src_ip}"}
        return None        