# grammar_inference.py (Corrected)

import json
import os
import sys
from collections import defaultdict

# --- Corrected Scapy Imports ---
from scapy.all import rdpcap, DNS, Raw, IP
from scapy.layers.http import HTTP
try:
    from scapy.contrib.smb import SMB
except ImportError:
    SMB = None
# --- End Imports ---

from config import PROTOCOL_CONFIGS, MODELS_DIR
# We don't need extract_features in this script, only the identifier
# from utils import extract_features # This line is not needed here

os.makedirs(MODELS_DIR, exist_ok=True)

class RPNI: # Simplified for this project
    def __init__(self):
        self.states = {}; self.transitions = defaultdict(dict)
        self.next_state_id = 1; self.start_state = "S0" # Start with S0

    def _get_or_create_state(self, suffix):
        for state_id, s_set in self.states.items():
            if suffix in s_set: return state_id
        new_id = f"S{self.next_state_id}"; self.next_state_id += 1
        self.states[new_id] = {suffix}; return new_id

    def infer_dfa(self, sequences):
        self.states[self.start_state] = set()
        for seq in sequences:
            current_s = self.start_state
            for i, symbol in enumerate(seq):
                if symbol not in self.transitions[current_s]:
                    # Create a new state based on the suffix (what comes next)
                    next_s = self._get_or_create_state(tuple(seq[i+1:]))
                    self.transitions[current_s][symbol] = next_s
                    current_s = next_s
                else:
                    current_s = self.transitions[current_s][symbol]
        
        # Ensure all states (including start) are in the final list
        all_states_in_transitions = set(self.transitions.keys()).union(set(s for v in self.transitions.values() for s in v.values()))
        self.states = {s: self.states.get(s, set()) for s in all_states_in_transitions.union({self.start_state})}


    def to_json(self):
        return {"start_state": self.start_state, "states": list(self.states.keys()), "transitions": dict(self.transitions)}

def get_symbol_from_packet(packet, protocol_name):
    """
    Generates a symbolic representation from a packet for DFA inference.
    """
    if protocol_name == "DNS":
        if packet.haslayer(DNS):
            return "DNS_QUERY" if packet[DNS].qr == 0 else "DNS_RESPONSE"
        return "UNKNOWN_DNS_PACKET"
    elif protocol_name == "HTTP":
        if packet.haslayer(HTTP) and packet.haslayer(Raw):
            raw_load = packet[Raw].load.decode(errors='ignore')
            if raw_load.startswith("GET"): return "HTTP_GET"
            if raw_load.startswith("POST"): return "HTTP_POST"
            if raw_load.startswith("HTTP/1.1 200"): return "HTTP_RESP_200"
            if raw_load.startswith("HTTP/"): return "HTTP_RESP_OTHER"
        return "HTTP_PACKET" # Generic HTTP packet if no raw load matches
    elif protocol_name == "SMB" and SMB:
        if packet.haslayer(SMB):
            return f"SMB_CMD_{packet[SMB].command}"
        return "NON_SMB_PACKET"
    return "GENERIC_PACKET"

if __name__ == '__main__':
    if len(sys.argv) < 3: sys.exit("Usage: python grammar_inference.py <PROTOCOL_NAME> <path_to_pcap>")
    protocol_name, input_pcap = sys.argv[1].upper(), sys.argv[2]
    if protocol_name not in PROTOCOL_CONFIGS: sys.exit(f"Error: Protocol '{protocol_name}' not defined in config.py.")

    try:
        packets = rdpcap(input_pcap)
    except FileNotFoundError:
        sys.exit(f"Error: Pcap file not found at '{input_pcap}'")

    sequences, current_seq = [], []
    
    # --- FIX: Use identifier_func from config ---
    identifier_function = PROTOCOL_CONFIGS[protocol_name]["identifier_func"]
    # --- END FIX ---
    
    print(f"[*] Inferring DFA for {protocol_name} from {len(packets)} total packets...")
    
    for pkt in packets:
        # --- FIX: Check packet using the identifier function ---
        if identifier_function(pkt):
        # --- END FIX ---
            symbol = get_symbol_from_packet(pkt, protocol_name)
            current_seq.append(symbol)
        elif current_seq:
            # If the packet is not our protocol, the current sequence ends
            sequences.append(tuple(current_seq)); current_seq = []
            
    if current_seq: sequences.append(tuple(current_seq)) # Add the last sequence

    if not sequences: sys.exit(f"No {protocol_name} sequences were found in the pcap.")
    
    # Use only unique sequences to build the DFA
    unique_sequences = list(set(sequences))
    print(f"[*] Found {len(sequences)} total sequences, {len(unique_sequences)} unique sequences.")
    
    rpnid = RPNI(); rpnid.infer_dfa(unique_sequences)
    
    output_path = os.path.join(MODELS_DIR, f"{PROTOCOL_CONFIGS[protocol_name]['model_name']}_grammar.json")
    with open(output_path, 'w') as f: json.dump(rpnid.to_json(), f, indent=4)
    print(f"[*] DFA for {protocol_name} saved to {output_path}")