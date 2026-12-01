from scapy.all import sniff, IP, TCP, UDP, Raw, conf

def packet_analyzer(packet):
    if not packet.haslayer(IP):
        return

    print("\n==============================")
    print("Source IP:", packet[IP].src)
    print("Destination IP:", packet[IP].dst)

    if packet.haslayer(TCP):
        print("Protocol: TCP")
        print("Source Port:", packet[TCP].sport)
        print("Destination Port:", packet[TCP].dport)
    elif packet.haslayer(UDP):
        print("Protocol: UDP")
        print("Source Port:", packet[UDP].sport)
        print("Destination Port:", packet[UDP].dport)
    else:
        print("Protocol: Other (proto number", packet[IP].proto, ")")

    # Raw holds the actual application data
    if packet.haslayer(Raw):
        print("Payload:", bytes(packet[Raw].load)[:100])  # first 100 bytes

print("Interface:", conf.iface)
print("Starting Network Sniffer...")
sniff(prn=packet_analyzer, count=10, store=False, filter="ip")
