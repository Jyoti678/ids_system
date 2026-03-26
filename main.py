from scapy.all import IP, TCP, ICMP
from collections import defaultdict
import random
import time
print("Starting the IDS System...")


def generate_dummy_packets(n=50):
    packets = []

    for _ in range(n):
        attack_type = random.choices(['syn', 'icmp', 'normal'], weights=[0.5, 0.3, 0.2])[0]

        src_ip = f"192.168.1.{random.randint(2, 10)}"  # kam range taaki repeat ho
        dst_ip = "192.168.1.1"
        sport = random.randint(1024, 65535)
        dport = random.choice([21, 22, 23, 25, 80, 443])

        if attack_type == 'syn':
            pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="S")
        elif attack_type == 'icmp':
            pkt = IP(src=src_ip, dst=dst_ip) / ICMP()
        else:
            pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="A")

        packets.append(pkt)

    return packets

def detect_syn_flood(packets, threshold=5):
    print("Running SYN Flood Detection...")  
    syn_count = defaultdict(int)
    for pkt in packets:
        if pkt.haslayer(TCP) and pkt[TCP].flags == "S":
            syn_count[pkt[IP].src] += 1
    for src, count in syn_count.items():
        print(f"[DEBUG] {src} sent {count} SYN packets")
        if count > threshold:
            print(f"⚠️ SYN FLOOD DETECTED from {src} ({count} SYN packets)")

def detect_port_scan(packets, threshold=3):
    port_dict = defaultdict(set)
    for pkt in packets:
        if pkt.haslayer(TCP) and pkt[TCP].flags == "S":
            port_dict[pkt[IP].src].add(pkt[TCP].dport)
    for src, ports in port_dict.items():
        print(f"[DEBUG] {src} scanned ports: {ports}")
        if len(ports) > threshold:
            print(f"⚠️ PORT SCAN DETECTED from {src} (scanned ports: {ports})")

def detect_icmp_flood(packets, threshold=3):
    icmp_count = defaultdict(int)
    for pkt in packets:
        if pkt.haslayer(ICMP):
            icmp_count[pkt[IP].src] += 1
    for src, count in icmp_count.items():
        print(f"[DEBUG] {src} sent {count} ICMP packets")
        if count > threshold:
            print(f"⚠️ ICMP FLOOD DETECTED from {src} ({count} ICMP packets)")

if __name__ == "__main__":
    print("🛡️ Intrusion Detection System Started...\n")

    for i in range(3):
        print(f"\n🌐 Analyzing traffic batch {i+1}...\n")
        packets = generate_dummy_packets(50)
        print(f"📦 Total packets generated: {len(packets)}")

        print("🔍 Packet types:")
        for pkt in packets[:10]:
            if pkt.haslayer(TCP) and pkt[TCP].flags == "S":
                print(f"  [SYN] {pkt[IP].src} -> {pkt[IP].dst}")
            elif pkt.haslayer(ICMP):
                print(f"  [ICMP] {pkt[IP].src} -> {pkt[IP].dst}")
            else:
                print(f"  [NORMAL] {pkt[IP].src} -> {pkt[IP].dst}")

        detect_syn_flood(packets, threshold=5)
        detect_port_scan(packets, threshold=3)
        detect_icmp_flood(packets, threshold=3)

        time.sleep(2)
