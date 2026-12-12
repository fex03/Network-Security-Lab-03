from scapy.all import rdpcap
from scapy.layers.dot11 import Dot11, Dot11Encrypted, Dot11CCMP
from scapy.layers.eap import EAPOL, EAPOL_KEY

pcap = rdpcap("capture-5.pcap")
message_3 = {}

for idx, pkt in enumerate(pcap):
    if pkt.haslayer(EAPOL):
        print(idx)
        
        if pkt.haslayer(Dot11):
            print(pkt[Dot11].addr1, pkt[Dot11].addr2)
            
            # Identify message 3
            if pkt[Dot11].FCfield == "from_DS" and pkt[EAPOL_KEY].install == 1:
                
                if pkt[Dot11].addr1 not in message_3:
                    message_3[pkt[Dot11].addr1] = []
                    message_3[pkt[Dot11].addr1].append(idx)
                else:
                    message_3[pkt[Dot11].addr1].append(idx)
                
        print(pkt.summary())
            
            
def find_target_mac():            
    for addr in message_3:
        if len(message_3[addr]) > 1:
            return addr

target_mac = find_target_mac()
print(target_mac, message_3[target_mac])

target_pkts_idx = []

for idx, pkt in enumerate(pcap):
    if not (pkt.haslayer(Dot11) and pkt.haslayer(Dot11CCMP)):
        continue
    
    dot11 = pkt[Dot11]
    
    if dot11.type == 2 and bool(dot11.FCfield.protected):
        
        # Lab's Beware: not every pair of frames with the same PN is useful.
        if dot11.addr2 == target_mac and not bool(dot11.FCfield.retry):
            target_pkts_idx.append(idx)
            
print(target_pkts_idx)
