from schemas import PacketEvent,FlowSummary

def reconstruct_flows(packets: list[PacketEvent]) -> list[FlowSummary] :
    flow_map: dict[tuple[str,str,int,int,str],dict] = {}
    
    for pkt in packets :
        key = (pkt.src_ip,pkt.dst_ip,pkt.src_port,pkt.dst_port,pkt.protocol)
        
        if key not in flow_map :
            flow_map[key] = {
                "flow_id" : f"{pkt.src_ip}:{pkt.dst_ip}:{pkt.src_port}:{pkt.dst_port}:{pkt.protocol}",
                "src_ip" : pkt.src_ip,
                "dst_ip" : pkt.dst_ip,
                "src_port" : pkt.src_port,
                "dst_port" : pkt.dst_port,
                "protocol" : pkt.protocol,
                "packet_count" : 0,
                "syn_count" : 0,
                "ack_count" : 0,
                "total_bytes" : 0,
            }
            
        acc = flow_map[key]
        acc["packet_count"] +=1
        acc["total_bytes"] += pkt.payload_bytes
        
        if "SYN" in pkt.flags and "ACK" not in pkt.flags :
            acc["syn_count"] +=1
        
        if "ACK" in pkt.flags:
            acc["ack_count"] +=1
                            
    return [FlowSummary(**entry) for entry in flow_map.values()]
