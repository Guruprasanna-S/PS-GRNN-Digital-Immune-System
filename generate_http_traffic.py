# generate_http_traffic.py
import os
import sys
import time
import threading
import requests
from scapy.all import sniff, wrpcap, IP, TCP, UDP
from scapy.layers.http import HTTP
from config import DATA_DIR, PROTOCOL_CONFIGS

# --- Configuration ---
# Use the interface name from your config or hardcode it
# Make sure this matches the interface name in your app.py
INTERFACE_NAME = "Realtek RTL8822CE 802.11ac PCIe Adapter" 

# A list of diverse websites to visit to generate real traffic
SITES_TO_VISIT = [
    "https_proxy.proxy.cloudm.com:443",
    "http://www.google.com",
    "http://www.wikipedia.org",
    "http://www.amazon.com",
    "http://www.reddit.com",
    "http://www.nytimes.com",
    "http://www.espn.com",
    "http://www.github.com",
    "http://www.microsoft.com",
    "http://www.linkedin.com"
]

# This list will be shared between threads to store packets
packet_list = []

def traffic_sniffer(interface, stop_event, filter_str):
    """
    This function runs in a background thread and captures packets.
    """
    print(f"[*] Sniffer thread started on interface: {interface}")
    print(f"[*] Sniffer filter: {filter_str}")
    
    def on_packet(packet):
        """Callback for each packet sniffed"""
        packet_list.append(packet)
    
    try:
        sniff(
            iface=interface,
            filter=filter_str,
            prn=on_packet,
            stop_filter=lambda x: stop_event.is_set() # Sniff until stop_event is set
        )
    except OSError as e:
        print(f"\n[!] SNIFFER ERROR: {e}")
        print("[!] Please ensure you are running this script with administrator privileges.")
    except Exception as e:
        print(f"\n[!] SNIFFER ERROR: {e}")

def traffic_generator(sites):
    """
    This function runs in the main thread and generates web traffic.
    """
    print(f"\n[+] Starting traffic generation for {len(sites)} sites...")
    session = requests.Session()
    session.headers.update({'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.36'})

    for site in sites:
        try:
            print(f"    Visiting: {site}...")
            # Use a timeout, don't verify SSL certs (easier), allow redirects
            session.get(site, timeout=5, verify=False, allow_redirects=True)
        except requests.exceptions.RequestException as e:
            print(f"    - Could not connect to {site}. Error: {e}")
        time.sleep(0.5) # Pause briefly between requests
    
    print("[+] Traffic generation complete.")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python generate_http_traffic.py <output_filename.pcap>")
        print("Example: python generate_http_traffic.py my_real_http_traffic.pcap")
        sys.exit(1)
        
    output_filename = sys.argv[1]
    output_path = os.path.join(DATA_DIR, output_filename)
    
    # We want to capture HTTP and HTTPS traffic
    capture_filter = "tcp port 80 or tcp port 443"
    
    # 1. Create the stop event
    stop_sniffer_event = threading.Event()
    
    # 2. Create and start the sniffer thread
    sniffer = threading.Thread(
        target=traffic_sniffer,
        args=(INTERFACE_NAME, stop_sniffer_event, capture_filter),
        daemon=True # A daemon thread will exit when the main script exits
    )
    
    try:
        print("[*] Starting sniffer thread...")
        sniffer.start()
        
        # Give the sniffer 2 seconds to initialize
        print("[*] Waiting 2 seconds for sniffer to initialize...")
        time.sleep(2)
        
        # 3. Run the traffic generator in the main thread
        traffic_generator(SITES_TO_VISIT)
        
        # 4. Stop the sniffer
        print("\n[*] Stopping sniffer thread...")
        stop_sniffer_event.set()
        
        # Wait for the sniffer thread to finish
        sniffer.join(timeout=5)
        print("[*] Sniffer thread joined.")
        
        # 5. Save the captured packets
        if packet_list:
            print(f"[*] Saving {len(packet_list)} captured packets to {output_path}...")
            wrpcap(output_path, packet_list)
            print(f"\n[SUCCESS] Successfully created '{output_path}'")
        else:
            print("\n[!] No packets were captured. Did you run as administrator?")
            
    except Exception as e:
        print(f"[!] An error occurred in main: {e}")
    except KeyboardInterrupt:
        print("\n[*] Capture interrupted by user. Stopping...")
        stop_sniffer_event.set()
        if sniffer.is_alive():
            sniffer.join()