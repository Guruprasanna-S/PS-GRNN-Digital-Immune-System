# grammar_inference.py (Corrected for a simple, fast DFA)

import json
import os
import sys
from collections import defaultdict
from scapy.all import rdpcap, DNS, Raw, IP
from scapy.layers.http import HTTP
try:
    from scapy.contrib.smb import SMB
except ImportError:
    SMB = None

try:
    from config import PROTOCOL_CONFIGS, MODELS_DIR
except ImportError:
    print("Error: config.py not found or has an error.")
    sys.exit(1)

os.makedirs(MODELS_DIR, exist_ok=True)

def get_symbol_from_packet(packet, protocol_name):
    """
    Generates a symbolic representation (e.g., "DNS_QUERY") from a packet.
    """
    if protocol_name == "DNS":
        if packet.haslayer(DNS):
            return "DNS_QUERY" if packet[DNS].qr == 0 else "DNS_RESPONSE"
    elif protocol_name == "HTTP":
        if packet.haslayer(HTTP) and packet.haslayer(Raw):
            raw_load = packet[Raw].load.decode(errors='ignore')
            if raw_load.startswith("GET"): return "HTTP_GET"
            if raw_load.startswith("POST"): return "HTTP_POST"
            if raw_load.startswith("HTTP/"): return "HTTP_RESPONSE"
        return "HTTP_PACKET"
    return "GENERIC_PACKET"

def infer_simple_dfa(symbols_found):
    """
    Infers a simple DFA based on unique symbols found.
    This creates one state per unique symbol, plus a start state.
    """
    dfa = {
        "start_state": "S0_Start",
        "states": ["S0_Start"],
        "transitions": defaultdict(dict)
    }
    
    unique_symbols = sorted(list(symbols_found))
    state_map = {} # Map symbol to a unique state
    
    print(f"[*] Found {len(unique_symbols)} unique symbols: {unique_symbols}")
    
    # Create one state for each unique symbol
    for i, symbol in enumerate(unique_symbols):
        state_name = f"S{i+1}_{symbol}"
        dfa["states"].append(state_name)
        state_map[symbol] = state_name

    # Create simple transitions:
    # From Start, can go to any symbol's state
    for symbol, state_name in state_map.items():
        dfa["transitions"]["S0_Start"][symbol] = state_name
        
    # From any symbol's state, can transition to any other symbol's state
    for from_symbol, from_state in state_map.items():
        for to_symbol, to_state in state_map.items():
            dfa["transitions"][from_state][to_symbol] = to_state
            
    return dfa

if __name__ == '__main__':
    if len(sys.argv) < 3: sys.exit("Usage: python grammar_inference.py <PROTOCOL_NAME> <path_to_pcap>")
    protocol_name, input_pcap = sys.argv[1].upper(), sys.argv[2]
    if protocol_name not in PROTOCOL_CONFIGS: sys.exit(f"Error: Protocol '{protocol_name}' not defined.")

    try:
        packets = rdpcap(input_pcap)
    except FileNotFoundError:
        sys.exit(f"Error: Pcap file not found at '{input_pcap}'")

    identifier_function = PROTOCOL_CONFIGS[protocol_name]["identifier_func"]
    
    print(f"[*] Inferring DFA for {protocol_name} from {len(packets)} total packets...")
    
    # --- FIX: Don't build sequences, just find all unique symbols ---
    symbols_found = set()
    packet_count = 0
    for pkt in packets:
        if identifier_function(pkt):
            symbol = get_symbol_from_packet(pkt, protocol_name)
            symbols_found.add(symbol)
            packet_count += 1
            
    if not symbols_found: 
        sys.exit(f"No {protocol_name} symbols were found in the {packet_count} relevant packets.")
    # --- END FIX ---
    
    # --- Use the new, simple DFA inferrer ---
    dfa_data = infer_simple_dfa(symbols_found)
    
    output_path = os.path.join(MODELS_DIR, f"{PROTOCOL_CONFIGS[protocol_name]['model_name']}_grammar.json")
    with open(output_path, 'w') as f: json.dump(dfa_data, f, indent=4)
    print(f"[*] Simple DFA for {protocol_name} saved to {output_path} with {len(dfa_data['states'])} states.")