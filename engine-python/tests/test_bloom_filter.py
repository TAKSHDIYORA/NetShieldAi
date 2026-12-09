import pytest
from bloom_filter import DomainBloomFilter

def  test_added_domains_return_true():
    bloomFilter = DomainBloomFilter()
    bloomFilter.add("evil-c2.xyz")
    bloomFilter.add("phish-bank.ru")
    assert bloomFilter.might_contain("evil-c2.xyz") == True
    assert bloomFilter.might_contain("phish-bank.ru") == True

def test_unseen_safe_domains_return_false():
    bloomFilter = DomainBloomFilter(size=1000)
    bloomFilter.add("evil-c2.xyz")
    bloomFilter.add("phish-bank.ru")
    bloomFilter.add("spam.xyz")
    assert bloomFilter.might_contain("google.com") == False
    assert bloomFilter.might_contain("github.com") == False    
    
def test_tiny_saturated_filter_triggers_false_positive():
    bloomFilter = DomainBloomFilter(size=4,num_hashes=2)
    for i in range(10):
        bloomFilter.add(f"bad{i}.com")
    assert bloomFilter.might_contain("innocent.org") == True        