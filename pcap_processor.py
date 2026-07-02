import pyshark
import pandas as pd
from typing import List, Optional
import os

# --- Configuration ---
# Point this to the file inside your 'data' folder
PCAP_FILE_PATH = os.path.join('data', 'generated_dns_traffic.pcap') # <--- UPDATE IF YOUR FILENAME IS DIFFERENT
OUTPUT_CSV_PATH = os.path.join('data', 'processed_dns_traffic.csv')
PACKET_LIMIT = 5000 # Limit the number of packets to process for speed

def get_dns_qtype(qtype_val: str) -> str:
    """Converts DNS query type number to a token."""
    qtype_map = {'1': 'QTYPE_A', '2': 'QTYPE_NS', '5': 'QTYPE_CNAME', '15': 'QTYPE_MX', '28': 'QTYPE_AAAA'}
    return qtype_map.get(qtype_val, 'QTYPE_OTHER')

def tokenize_dns_packet(packet) -> Optional[List[str]]:
    """Converts a single DNS packet into a sequence of abstract tokens."""
    try:
        if not hasattr(packet, 'dns'): return None
        is_response = int(packet.dns.flags_qr)
        
        if is_response == 0: # It's a Query
            tokens = ['DNS_QUERY']
            if hasattr(packet.dns, 'qry_type'):
                tokens.append(get_dns_qtype(packet.dns.qry_type))
            return tokens
        else: # It's a Response
            tokens = ['DNS_RESPONSE']
            if hasattr(packet.dns, 'a'): tokens.append('ANSWER_A')
            elif hasattr(packet.dns, 'aaaa'): tokens.append('ANSWER_AAAA')
            elif hasattr(packet.dns, 'cname'): tokens.append('ANSWER_CNAME')
            elif hasattr(packet.dns, 'ns'): tokens.append('ANSWER_NS')
            elif hasattr(packet.dns, 'resp_code') and packet.dns.resp_code != '0': tokens.append('ANSWER_ERROR')
            if len(tokens) == 1: tokens.append('ANSWER_OTHER')
            return tokens
            
    except (AttributeError, TypeError): return ['MALFORMED']
    return None

def process_pcap(pcap_path: str, limit: int) -> pd.DataFrame:
    """Reads a PCAP file, processes DNS packets, and returns a DataFrame."""
    if not os.path.exists(pcap_path):
        raise FileNotFoundError(f"PCAP file not found at {pcap_path}. Please check the path and filename.")
        
    print(f"[*] Starting packet processing from '{pcap_path}'...")
    cap = pyshark.FileCapture(pcap_path, display_filter="dns")
    processed_data = []
    
    for i, packet in enumerate(cap):
        if i >= limit:
            print(f"[*] Reached packet limit of {limit}.")
            break
        
        tokens = tokenize_dns_packet(packet)
        if tokens:
            processed_data.append({
                "length": int(packet.length),
                "tokens": tokens,
                "token_string": ' '.join(tokens)
            })
    
    cap.close()
    print(f"[*] Finished processing. Found {len(processed_data)} valid DNS packets.")
    return pd.DataFrame(processed_data)

if __name__ == '__main__':
    try:
        df = process_pcap(PCAP_FILE_PATH, PACKET_LIMIT)
        if not df.empty:
            df.to_csv(OUTPUT_CSV_PATH, index=False)
            print(f"[*] Successfully saved processed data to '{OUTPUT_CSV_PATH}'")
            print("\n--- Sample of Processed Data ---")
            print(df.head())
    except FileNotFoundError as e:
        print(f"\n[!] ERROR: {e}")
    except Exception as e:
        print(f"\n[!] An unexpected error occurred. Ensure Wireshark (and tshark) is installed.")
        print(f"[!] Details: {e}")