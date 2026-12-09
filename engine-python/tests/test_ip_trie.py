import pytest
from ip_trie import IPPrefixTrie

def test_blocks_slash_24():
    trie = IPPrefixTrie()
    trie.insert_cidr("45.33.12.0/24")
    assert trie.check_ip("45.33.12.1")[0] == True
    assert trie.check_ip("46.33.12.1")[0]==False
    assert trie.check_ip("46.33.13.1")[0] == False
    
def test_blocks_slash_16():
    trie = IPPrefixTrie()
    trie.insert_cidr("10.20.0.0/16")
    assert trie.check_ip("10.20.99.4") == (True, "10.20.0.0/16")
    assert trie.check_ip("10.21.0.1") == (False, None)

def test_blocks_exact_slash_32():
    trie = IPPrefixTrie()
    trie.insert_cidr("8.8.8.8/32")
    assert trie.check_ip("8.8.8.8") == (True, "8.8.8.8/32")
    assert trie.check_ip("8.8.8.9") == (False, None)

def test_invalid_ip_and_prefix_raise_error():
    trie = IPPrefixTrie()
    with pytest.raises(ValueError):
        trie.check_ip("999.1.1.1")
    with pytest.raises(ValueError):
        trie.insert_cidr("192.168.1.0/33")    