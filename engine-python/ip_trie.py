def ip_to_int(ip_str:str) -> int :
    ip_in_list = ip_str.split('.')
    if len(ip_in_list) != 4:
        raise ValueError("Invalid IPv4 address")
    a,b,c,d = [int(p) for p in ip_in_list]
    if not all(0 <= x <= 255 for x in (a, b, c, d)):
        raise ValueError(f"Octets must be between 0 and 255: {ip_str}")
    
    
    ip_in_number = (a<<24) | (b<<16) | (c<<8) | d
    return ip_in_number


class TrieNode :
 def __init__(self):
    self.children : list[TrieNode | None] = [None,None]
    self.is_blocked : bool = False
    self.rule : str| None=None
    
class IPPrefixTrie:
    def __init__(self):
        self.root = TrieNode()
        
    def insert_cidr(self,cidr: str) -> None:
        ip_str = ""
        prefix_len = 0
        if "/" in cidr :
              ip_str,prefix_len_str = cidr.split("/")
              prefix_len = int(prefix_len_str)
        else :
              ip_str = cidr
              prefix_len = 32
        if 0>=prefix_len or prefix_len>32:
            raise ValueError("prefix_len is not valid")
        ip_int = ip_to_int(ip_str)
        curr = self.root
        for pos in range(31,31-prefix_len,-1):
            bit = (ip_int >> pos) &1
            if curr.children[bit] is None:
                curr.children[bit] = TrieNode()
            curr = curr.children[bit]
        curr.is_blocked = True
        curr.rule = cidr
    def check_ip(self,ip:str) -> tuple[bool,str|None]:
        ip_int = ip_to_int(ip)
        curr = self.root
        for pos in range(31,-1,-1):
            if curr.is_blocked :  
                return (True,curr.rule)   
            bit = (ip_int >> pos) &1
            curr = curr.children[bit]
            if curr is None:
                return (False,None)
        
        if curr.is_blocked :
            return (True,curr.rule)
        return (False,None)                                       
                                
    


