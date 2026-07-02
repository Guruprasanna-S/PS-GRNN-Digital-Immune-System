# find_interfaces.py
from scapy.all import show_interfaces

print("Listing all available network interfaces that Scapy can see:")
show_interfaces()