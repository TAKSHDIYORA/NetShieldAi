from typing import Literal
from pydantic import BaseModel, Field
import time

class PacketEvent(BaseModel) :
    src_ip : str
    dst_ip : str
    src_port : int = Field(ge=0,le=65535)
    dst_port : int = Field(ge=0,le=65535)
    protocol : Literal["TCP","UDP","ICMP"]
    flags : list[str] = Field(default_factory=list)
    payload_bytes : int = Field(ge=0)
    domain : str | None = None
    timestamp : float = Field(default_factory = time.time)
    
class FlowSummary(BaseModel):
    flow_id : str
    src_ip : str
    dst_ip : str
    src_port : int = Field(ge=0,le=65535)
    dst_port : int = Field(ge=0,le=65535)
    protocol: Literal["TCP", "UDP", "ICMP"]   
    packet_count : int = Field(ge=1)
    syn_count : int = Field(ge=0)
    ack_count  : int = Field(default=0,ge=0)
    total_bytes : int = Field(ge=0)    