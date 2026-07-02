from scapy.all import DNS, TCP, UDP, IP
try:
    from scapy.layers.http import HTTP
except ImportError:
    HTTP = None

def is_dns(packet):
    return (
        packet.haslayer(DNS) and
        (
            (packet.haslayer(UDP) and (packet[UDP].sport == 53 or packet[UDP].dport == 53)) or
            (packet.haslayer(TCP) and (packet[TCP].sport == 53 or packet[TCP].dport == 53))
        )
    )

def is_http(packet):
    return (
        packet.haslayer(TCP) and
        (packet[TCP].sport == 80 or packet[TCP].dport == 80)
    )

def is_https(packet):
    return (
        packet.haslayer(TCP) and
        (packet[TCP].sport == 443 or packet[TCP].dport == 443)
    )

PROTOCOL_CONFIGS = {
    "DNS": {
        "identifier_func": is_dns,
        "feature_extractor": lambda pkt: [len(pkt)],
        "anomaly_score_threshold": 600.0,
        "model_name": "dns"
    },
    "HTTP": {
        "identifier_func": is_http,
        "feature_extractor": lambda pkt: [len(pkt)],
        "anomaly_score_threshold": 800.0,
        "model_name": "http"
    },
    "HTTPS": {
        "identifier_func": is_https,
        "feature_extractor": lambda pkt: [len(pkt)],
        "anomaly_score_threshold": 850.0,
        "model_name": "http"
    }
}# --- GLOBAL SETTINGS ---
MODELS_DIR = "models"
DATA_DIR = "data"
EVALUATION_DIR = "evaluation_results_publication"

