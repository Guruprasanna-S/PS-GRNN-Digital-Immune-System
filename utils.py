# utils.py

import os
import json
from scapy.all import IP, DNS, DNSQR, TCP, UDP, Raw

try:
    from scapy.layers.http import HTTP
except ImportError:
    HTTP = None
try:
    from scapy.contrib.smb import SMB
except ImportError:
    SMB = None

try:
    from config import PROTOCOL_CONFIGS, MODELS_DIR
except ImportError as e:
    print(f"[ERROR] Could not import from config.py: {e}")
    PROTOCOL_CONFIGS = {}
    MODELS_DIR = "models"

def extract_features(packet, protocol_name):
    """Extracts numerical features from a packet."""
    config = PROTOCOL_CONFIGS.get(protocol_name)
    if not config:
        return None
    try:
        features = config["feature_extractor"](packet)
        if isinstance(features, list) and all(isinstance(f, (int, float)) for f in features):
            return features
        else:
            print(f"[WARNING] Feature extractor for {protocol_name} did not return list of numbers.")
            return None
    except Exception as e:
        print(f"[ERROR] Feature extraction failed for {protocol_name}: {e}")
        return None

def identify_protocol(packet):
    """
    Identifies protocol for a given packet:
    DNS, HTTP, HTTPS, SMB, ICMP, FTP, SSH, SMTP, POP3, IMAP, Telnet, NTP, DHCP,
    otherwise TCP, UDP, ICMP, or Other.
    """
    # Priority matching for known protocols
    if "DNS" in PROTOCOL_CONFIGS and PROTOCOL_CONFIGS["DNS"]["identifier_func"](packet):
        return "DNS"
    if "HTTP" in PROTOCOL_CONFIGS and PROTOCOL_CONFIGS["HTTP"]["identifier_func"](packet):
        return "HTTP"
    if "HTTPS" in PROTOCOL_CONFIGS and PROTOCOL_CONFIGS["HTTPS"]["identifier_func"](packet):
        return "HTTPS"
    if "SMB" in PROTOCOL_CONFIGS and PROTOCOL_CONFIGS["SMB"]["identifier_func"](packet):
        return "SMB"
    # ICMP
    if packet.haslayer("ICMP"):
        return "ICMP"
    # FTP
    if packet.haslayer(TCP):
        sport = packet[TCP].sport
        dport = packet[TCP].dport
        if sport in [20, 21] or dport in [20, 21]:
            return "FTP"
    # SSH
    if packet.haslayer(TCP):
        sport = packet[TCP].sport
        dport = packet[TCP].dport
        if sport == 22 or dport == 22:
            return "SSH"
    # SMTP
    if packet.haslayer(TCP):
        sport = packet[TCP].sport
        dport = packet[TCP].dport
        if sport == 25 or dport == 25:
            return "SMTP"
    # POP3
    if packet.haslayer(TCP):
        sport = packet[TCP].sport
        dport = packet[TCP].dport
        if sport == 110 or dport == 110:
            return "POP3"
    # IMAP
    if packet.haslayer(TCP):
        sport = packet[TCP].sport
        dport = packet[TCP].dport
        if sport == 143 or dport == 143:
            return "IMAP"
    # Telnet
    if packet.haslayer(TCP):
        sport = packet[TCP].sport
        dport = packet[TCP].dport
        if sport == 23 or dport == 23:
            return "TELNET"
    # NTP
    if packet.haslayer(UDP):
        sport = packet[UDP].sport
        dport = packet[UDP].dport
        if sport == 123 or dport == 123:
            return "NTP"
        if sport in [67, 68] or dport in [67, 68]:
            return "DHCP"
    # If TCP and none above
    if packet.haslayer(TCP):
        return "TCP"
    # If UDP and none above
    if packet.haslayer(UDP):
        return "UDP"
    # If ICMP (extra catch)
    if packet.haslayer("ICMP"):
        return "ICMP"
    # If truly unknown
    return "Other"

def load_dfa_grammar(protocol_name):
    """Loads the DFA grammar JSON file for a given protocol."""
    config = PROTOCOL_CONFIGS.get(protocol_name)
    if not config or "model_name" not in config:
        raise ValueError(f"Protocol {protocol_name} not configured.")
    model_name = config['model_name']
    dfa_path = os.path.join(MODELS_DIR, f"{model_name}_grammar.json")
    if not os.path.exists(dfa_path):
        raise FileNotFoundError(f"DFA grammar for {protocol_name} not found at {dfa_path}.")
    with open(dfa_path, 'r') as f:
        dfa_data = json.load(f)
    if 'states' not in dfa_data or 'start_state' not in dfa_data:
        raise ValueError(f"DFA grammar file '{dfa_path}' is missing keys.")
    return dfa_data

def get_num_features(protocol_name):
    """Determines the expected number of features for a given protocol."""
    config = PROTOCOL_CONFIGS.get(protocol_name)
    if not config or "feature_extractor" not in config:
        raise ValueError(f"Feature extractor not defined for {protocol_name}.")
    try:
        dummy_packet = None
        if protocol_name == "DNS":
            dummy_packet = IP()/UDP()/DNS(qd=DNSQR(qname="test.com"))
        elif protocol_name == "HTTP" and HTTP:
            dummy_packet = IP()/TCP()/HTTP()/Raw(load="GET / HTTP/1.1\r\n\r\n")
        elif protocol_name == "HTTP":
            dummy_packet = IP()/TCP(dport=80)/Raw(load="GET / HTTP/1.1\r\n\r\n")
        elif protocol_name == "HTTPS":
            dummy_packet = IP()/TCP(dport=443)/Raw(load="TLS HANDSHAKE")
        elif protocol_name == "SMB" and SMB:
            dummy_packet = IP()/TCP(dport=445)/SMB()
        elif protocol_name == "FTP":
            dummy_packet = IP()/TCP(dport=21)/Raw(load="USER test\r\n")
        elif protocol_name == "SSH":
            dummy_packet = IP()/TCP(dport=22)/Raw(load="SSH-2.0-Test\r\n")
        elif protocol_name == "SMTP":
            dummy_packet = IP()/TCP(dport=25)/Raw(load="EHLO test.com\r\n")
        elif protocol_name == "POP3":
            dummy_packet = IP()/TCP(dport=110)/Raw(load="USER test\r\n")
        elif protocol_name == "IMAP":
            dummy_packet = IP()/TCP(dport=143)/Raw(load="A001 LOGIN test test\r\n")
        elif protocol_name == "TELNET":
            dummy_packet = IP()/TCP(dport=23)/Raw(load="telnet test\r\n")
        elif protocol_name == "NTP":
            dummy_packet = IP()/UDP(dport=123)/Raw(load="NTP")
        elif protocol_name == "DHCP":
            dummy_packet = IP()/UDP(dport=67)/Raw(load="DHCP")
        else:
            dummy_packet = IP()/TCP()/Raw(load="test")
        features = config["feature_extractor"](dummy_packet)
    except Exception as e:
        print(f"[ERROR] Dummy feature extraction for '{protocol_name}' failed: {e}")
        features = None
    if features is None or not isinstance(features, list):
        raise ValueError(f"Feature extractor for {protocol_name} is invalid.")
    return len(features)
