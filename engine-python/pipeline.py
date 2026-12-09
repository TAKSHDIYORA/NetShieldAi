from bloom_filter import DomainBloomFilter
from ip_trie import IPPrefixTrie
from schemas import PacketEvent
from sliding_window import VelocityGuard


class DomainFilter:
    def __init__(self):
        self.bloom = DomainBloomFilter(size=1000, num_hashes=3)
        self.exact_domains: set[str] = set()

    def add_domain(self, domain: str):
        self.bloom.add(domain)
        self.exact_domains.add(domain)

    def check(self, pkt: PacketEvent):
        if pkt.domain is None:
            return None
        if not self.bloom.might_contain(pkt.domain):
            return None
        if pkt.domain in self.exact_domains:
            return {
                "verdict": "BLOCK",
                "stage": "BLOOM_FILTER",
                "reason": f"Blocked malicious domain: {pkt.domain}",
            }
        else:
            return None


class CIDRFilter:
    def __init__(self):
        self.trie = IPPrefixTrie()

    def add_cidr(self, cidr: str):
        self.trie.insert_cidr(cidr)

    def check(self, pkt: PacketEvent):
        blocked, rule = self.trie.check_ip(pkt.src_ip)
        if blocked:
            return {
                "verdict": "BLOCK",
                "stage": "IP_TRIE",
                "reason": f"IP {pkt.src_ip} matched {rule}",
            }
        return None    


class VelocityFilter:
    def __init__(self):
        self.guard = VelocityGuard()

    def check(self, pkt: PacketEvent):
        return self.guard.inspect(pkt)


class StaticRuleFilter:

    def check(self, pkt: PacketEvent):
        if pkt.dst_port in {22, 23, 3306, 6379}:
            return {"verdict": "ALERT","stage": "STATIC_RULE" , "reason": "High-risk service port probe"}
        elif pkt.protocol == "UDP" and pkt.dst_port == 53 and pkt.payload_bytes > 512:
            return {
                "verdict": "ALERT",
                "stage": "STATIC_RULE" , 
                "reason": "Possible DNS tunneling (oversized DNS payload)",
            }
        return None

class SecurityPipeLine :
    def __init__(self) :
        self.domain_filter = DomainFilter()
        self.cidr_filter = CIDRFilter()
        self.velocity_filter = VelocityFilter()
        self.static_filter = StaticRuleFilter()
        self.filters = [self.domain_filter,self.cidr_filter,self.velocity_filter,self.static_filter]
        
    def run(self,pkt:PacketEvent)->dict:
        for filter in self.filters :
            res = filter.check(pkt)
            if res is not None :
                return res
        
        return {"verdict": "ALLOW", "stage": "PASSED_ALL", "reason": "Normal traffic"}             
        