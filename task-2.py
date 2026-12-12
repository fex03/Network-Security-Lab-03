from scapy.all import rdpcap
from scapy.layers.dot11 import Dot11, Dot11Encrypted, Dot11CCMP
from scapy.layers.eap import EAPOL

pcap = rdpcap("capture-5.pcap")

for idx, pkt in enumerate(pcap):
    if pkt.haslayer(EAPOL):
        print(idx)
        if pkt.haslayer(Dot11):
            print(pkt[Dot11].addr1, pkt[Dot11].addr2)
        print(pkt.summary())

