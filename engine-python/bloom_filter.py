import hashlib

class DomainBloomFilter :
    def __init__(self,size:int=100,num_hashes:int=3):
        if size<=0 or num_hashes<=0 :
            raise ValueError("size or num_hashes must >0")
        self.size = size
        self.num_hashes = num_hashes
        self.bits = bytearray(size)
    
    def _get_indices(self,item:str) -> list[int] :
        indices = []
        for seed in range(self.num_hashes):
            indices.append(int(hashlib.sha256(f"{seed}:{item}".encode("utf-8")).hexdigest
                               (),16)%self.size)
        return indices    
            
    def add(self,item:str) ->None :
        indices = self._get_indices(item)
        for idx in indices:
            self.bits[idx]=1      
    
    def might_contain(self,item:str) -> bool :
        indices = self._get_indices(item)       
        for idx in indices:
            if self.bits[idx]==0: 
                return False
        return True    