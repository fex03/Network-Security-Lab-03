from scapy.all import rdpcap

pcap = rdpcap("capture-5.pcap")
indexed_pcap = enumerate(pcap)

for pkt in indexed_pcap:
    if pkt[1].haslayer("EAPOL"):
        print(pkt[0])
        if pkt[1].haslayer("Dot11"):
            print(pkt[1]["Dot11"].addr1, pkt[1]["Dot11"].addr2)
        print(pkt[1].summary())
