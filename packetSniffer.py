# Import for raw socket data and IPs, unpacks it, and gives a timestamp on each
import socket
import struct
import datetime
import csv

# parses the IP header from the raw data packet
def parse_ip_header(data):
    ip_header= struct.unpack("!BBHHHBBH4s4s", data[:20])
    protocol= ip_header[6]
    source_ip= socket.inet_ntoa(ip_header[8])
    dest_ip= socket.inet_ntoa(ip_header[9])
    return protocol, source_ip, dest_ip

def resolve_hostname(ip):
    try:
        hostname= socket.gethostbyaddr(ip)[0]
        return hostname
    
    except:
        return ip
    

#Reads raw bites and shows the port num
def parse_ports(data):
    source_port, dest_port= struct.unpack ("!HH", data[20:24])
    return source_port,dest_port

# The look-up table 
def get_protocol_name(protocol_num):
    protocols= {
        1:"ICMP",
        6:"TCP",
        17:"UDP"
    }
    return protocols.get(protocol_num, "OTHER")
    

# How the information is going to be displayed
def display_packet(packet_num, timestamp, protocol_name, source_ip, dest_ip, source_port, dest_port,hostname):
    print(f"===================")
    print(f"  Packet#{packet_num} |  {timestamp}  ")
    print(f"===================")
    print(f"Protocol: {protocol_name}  ")
    print(f"Source IP: {source_ip} ")
    print(f"Destination IP: {dest_ip}")
    print(f"Host Name:  {hostname}")
    print(f"Source Port: {source_port} ")
    print(f"Dest Port: {dest_port} ")
    print(f"==================")

def log_to_csv(timestamp,protocol_name, source_ip, dest_ip, source_port, dest_port, alert):
    with open("packet_log.csv","a", newline="") as f:
        writer=csv.writer(f)
        writer.writerow([timestamp, protocol_name, source_ip, dest_ip, source_port,dest_port, alert ])
        print("Logging to: ", open("packet_log.csv", "a").name)
           




# this makes the packet sniffer
def create_sniffer():
    sniffer= socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    host = socket.gethostbyname(socket.gethostname())
    sniffer.bind((host, 0))
    sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
    return sniffer

def check_suspicious_port(dest_port):
    if dest_port in [4444,1337,8080,23,445,3389]:
        print(f"ALERT: Suspicious port decteted- Port {dest_port} is open")




# How the capture process starts
def start_capture(protocol_filter, packet_limit):
    counter = 0
    tcp_count=0
    udp_count=0
    icmp_count=0
    sniffer = create_sniffer()
    print(f"Sniffer started on {socket.gethostbyname(socket.gethostname())} — waiting for packets...")
    while counter < packet_limit:
        raw_packet, addr= sniffer.recvfrom(65565)
        protocol_num, source_ip, dest_ip = parse_ip_header (raw_packet)
        protocol_name= get_protocol_name (protocol_num)
        if protocol_name=="TCP":
            tcp_count += 1
        elif protocol_name=="UDP":
            udp_count += 1
        elif protocol_name=="ICMP":
            icmp_count += 1
        if protocol_filter != "ALL" and protocol_filter != protocol_name:
            continue
        source_port, dest_port =parse_ports(raw_packet)
        timestamp= datetime.datetime.now().strftime("%H:%M:%S")
        hostname=resolve_hostname(dest_ip)
        display_packet(counter +1, timestamp, protocol_name, source_ip, dest_ip,source_port, dest_port,hostname)
        alert= "YES" if dest_port in [4444,1337,8080,23,445,3389] else "NO"
        if alert== "YES":
            check_suspicious_port(dest_port)
        log_to_csv(timestamp, protocol_name, source_ip, dest_ip, source_port, dest_port, alert)    
        counter += 1
    print(f"\n======== Capture Summary ======")
    print(f"Total packets: {counter}")
    print(f"TCP: {tcp_count}")
    print(f"UDP: {udp_count}")
    print(f"ICMP: {icmp_count}")
    print(f"============")


    
         
        





#Input buttons for the protocol filter and packet limit.
protocol_filter = input("Filter by protocol (TCP/UDP/ICMP/ALL): ")

packet_limit= int(input("How many packets do you want to see? "))

ip_filtering= input("Would you like to filter the IP's? ")
# Prints an error if the packet limit is under 1
if packet_limit < 1:
    print("Error: The limit is too low")
    exit()

# bring it all together
start_capture(protocol_filter, packet_limit)


packet_limit= int(input("How many packets do you want to see? "))

ip_filtering= input("Would you like to filter the IP's? ")
# Prints an error if the packet limit is under 1
if packet_limit < 1:
    print("Error: The limit is too low")
    exit()

# bring it all together
start_capture(protocol_filter, packet_limit)
