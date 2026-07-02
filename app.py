import streamlit as st
import pandas as pd
import torch
import json
import time
import os
import queue
import threading
from scapy.all import sniff, IP, DNS, DNSQR, TCP, ICMP, send
import ipaddress
import geocoder
import socket

# --- Project protocols to monitor ---
MONITORED_PROTOCOLS = ["DNS", "HTTP", "HTTPS"]  # Add more if desired

# --- Import from custom modules ---
try:
    from model import PSGRNNCell
    from config import PROTOCOL_CONFIGS, MODELS_DIR
    from utils import identify_protocol, extract_features, load_dfa_grammar, get_num_features
except ImportError as e:
    st.error(f"Error importing required modules: {e}. Check file paths.")
    st.stop()

MAX_DISPLAY_PACKETS = 100
# In sensor.py
INTERFACE_NAME = r"\Device\NPF_{F1AB3A32-7396-4B8F-9DE5-236FDE4A244C}"

@st.cache_data(ttl=3600)
def get_hostname(ip):
    if is_private_ip(ip): return "Local/Private"
    try:
        hostname = socket.getnameinfo((ip, 0), 0)[0]
        return hostname.split(' ')[0] if ' ' in hostname else hostname
    except: return ip

@st.cache_data(ttl=86400)
def get_ip_location(ip):
    if is_private_ip(ip): return None
    try:
        g = geocoder.ip(ip); return g if g.ok else None
    except: return None

@st.cache_data
def is_private_ip(ip_str):
    if not isinstance(ip_str, str): return True
    try:
        ip = ipaddress.ip_address(ip_str); return ip.is_private
    except ValueError: return True

@st.cache_resource
def load_all_agents_cached():
    loaded_agents = {}; status_messages = []; status_messages.append(("info", "Attempting to load AI agents..."))
    if not os.path.exists(MODELS_DIR):
        status_messages.append(("error", f"❌ Models directory '{MODELS_DIR}' not found.")); return {}, status_messages
    for proto_name, config in PROTOCOL_CONFIGS.items():
        try:
            model_name = config.get('model_name'); threshold = config.get('anomaly_score_threshold', 600.0)
            if not model_name:
                status_messages.append(("warning", f"⚠️ Missing 'model_name' for '{proto_name}'. Skipping.")); continue
            dfa_path = os.path.join(MODELS_DIR, f"{model_name}_grammar.json")
            model_path = os.path.join(MODELS_DIR, f"{model_name}_model.pth")
            if os.path.exists(dfa_path) and os.path.exists(model_path):
                dfa = load_dfa_grammar(proto_name); num_features = get_num_features(proto_name)
                agent_model = PSGRNNCell(num_features=num_features, dfa_states=dfa.get('states', []))
                agent_model.load_state_dict(torch.load(model_path, map_location=torch.device('cpu')))
                agent_model.eval()
                initial_belief = torch.zeros(1, len(dfa.get('states', [])))
                start_state = dfa.get('start_state')
                start_idx = agent_model.state_to_idx.get(start_state, 0) if start_state and start_state in agent_model.state_to_idx else 0
                if initial_belief.shape[1] > 0: initial_belief[0, start_idx] = 1.0
                loaded_agents[proto_name] = {'model': agent_model, 'dfa': dfa, 'current_belief': initial_belief, 'threshold': threshold}
                status_messages.append(("success", f"✅ Loaded '{proto_name}' agent."))
            else:
                missing = [f for f, p in [("grammar", dfa_path), ("model", model_path)] if not os.path.exists(p)]
                status_messages.append(("warning", f"⚠️ Missing {', '.join(missing)} file(s) for '{proto_name}'. Ignored."))
        except Exception as e:
            status_messages.append(("error", f"❌ Failed to load agent for {proto_name}: {e}"))
    return loaded_agents, status_messages

def sniffer_thread(packet_queue, stop_event, interface):
    try:
        sniff(
            iface=interface,
            filter="ip",
            prn=lambda pkt: packet_queue.put(pkt),
            store=0,
            stop_filter=lambda p: stop_event.is_set()
        )
        print("Sniffer thread terminated.")
    except PermissionError:
        print("Sniffer Error: Permission denied. Run as admin.")
        packet_queue.put("PERM_ERROR")
    except OSError as e:
        print(f"Sniffer OSError: {e}. Check interface.")
        packet_queue.put("OS_ERROR")
    except Exception as e:
        print(f"Sniffer thread exception: {e}")
        packet_queue.put("GENERIC_ERROR")

def process_packet(packet):
    if not packet.haslayer(IP): return

    protocol_name = identify_protocol(packet)
    if protocol_name not in MONITORED_PROTOCOLS:
        return

    timestamp = time.strftime("%H:%M:%S")
    src_ip, dst_ip = packet[IP].src, packet[IP].dst

    score = 400.0; status = "✅ Normal"; reason = "Non-Monitored Traffic"; queried_domain = ""

    if packet.haslayer(ICMP):
        protocol_name = "ICMP"
        status = "🚨 Anomalous"
        reason = "Simulated Anomaly (ICMP)"
        score = 9999.0
    elif protocol_name and protocol_name in st.session_state.get('agents', {}):
        agent = st.session_state.agents[protocol_name]
        features = extract_features(packet, protocol_name)
        if features is not None and len(features) == agent['model'].num_features:
            try:
                with torch.no_grad():
                    features_tensor = torch.FloatTensor(features).unsqueeze(0)
                    current_belief_tensor = agent['current_belief']
                    anomaly_score_tensor, new_belief = agent['model'](features_tensor, current_belief_tensor)
                    score = anomaly_score_tensor.item()
                    st.session_state.agents[protocol_name]['current_belief'] = new_belief
                reason = "AI Score"
                if score > agent['threshold']: status = "🚨 Anomalous"
            except Exception as e:
                status = "⚠️ Error"; reason = f"AI Error"; score = -1.0
                print(f"AI Error ({protocol_name}): {e}")
        else:
            status = "⚠️ Error"; reason = "Feature Error"; score = -1.0
            print(f"Feature error ({protocol_name})")
    elif protocol_name:
        reason = f"No Trained Agent ({protocol_name})"

    if packet.haslayer(DNSQR):
        try: queried_domain = packet[DNSQR].qname.decode('utf-8').strip('.')
        except: queried_domain = "Unknown Query"

    src_loc = get_ip_location(src_ip); dst_loc = get_ip_location(dst_ip)
    src_lat, src_lon = (src_loc.latlng if src_loc else (None, None))
    dst_lat, dst_lon = (dst_loc.latlng if dst_loc else (None, None))

    packet_data = {'Timestamp': timestamp, 'Status': status, 'Protocol': protocol_name or "Other", 'Queried Domain': queried_domain, 'Reason': reason, 'Source': src_ip, 'Destination': dst_ip, 'Summary': packet.summary(), 'Score': f"{score:.2f}", 'Src_Lat': src_lat, 'Src_Lon': src_lon, 'Dst_Lat': dst_lat, 'Dst_Lon': dst_lon}

    if 'packets' not in st.session_state: st.session_state.packets = []
    st.session_state.packets.insert(0, packet_data)
    while len(st.session_state.packets) > MAX_DISPLAY_PACKETS:
        st.session_state.packets.pop()
        print(f'Captured protocol: {protocol_name} src={src_ip}:{packet[TCP].sport if packet.haslayer(TCP) else ""} dst={dst_ip}:{packet[TCP].dport if packet.haslayer(TCP) else ""}')


def main():
    st.set_page_config(layout="wide", page_title="Digital Immune System - Pro")

    # --- Professional Custom CSS (unchanged) ---
    st.markdown("""
        <style>
            html, body, [class*="st-"] { background-color: #FFFFFF; color: #0E1117; }
            [data-testid="stSidebar"] { background-color: #F0F2F6; border-right: 1px solid #D3D8E0; padding-top: 2rem; }
            .stButton>button { border: 1px solid #007ACC; color: #007ACC; background-color: #FFFFFF; border-radius: 5px; padding: 0.5rem 1rem;}
            .stButton>button:hover { border-color: #005FA3; color: #005FA3; background-color: #E8F0FE;}
            .stButton>button:disabled { border-color: #CCCCCC; color: #CCCCCC; background-color: #F0F2F6;}
            [data-testid="stMetric"] { background-color: #F8F9FA; border: 1px solid #D3D8E0; border-radius: 8px; padding: 1rem; box-shadow: 0 1px 3px rgba(0,0,0,0.05); }
            [data-testid="stMetricLabel"] { font-weight: 500; color: #4A4A4A; font-size: 0.9em; }
            [data-testid="stMetricValue"] { font-size: 1.8em; font-weight: 600; }
            .stTabs [data-baseweb="tab-list"] { gap: 30px; border-bottom-color: #D3D8E0 !important; padding-left: 10px;}
            .stTabs [aria-selected="true"] { border-bottom: 3px solid #007ACC !important; color: #007ACC; font-weight: 600;}
            .stDataFrame { border: 1px solid #D3D8E0; border-radius: 8px; }
            .streamlit-expanderHeader { font-weight: 600; }
            h1 { padding-bottom: 0.5rem; }
            .block-container { padding-top: 2rem; padding-bottom: 2rem; padding-left: 3rem; padding-right: 3rem; }
        </style>
    """, unsafe_allow_html=True)

    st.session_state.setdefault('agents', {})
    st.session_state.setdefault('packets', [])
    st.session_state.setdefault('monitoring_active', False)
    st.session_state.setdefault('paused', False)
    st.session_state.setdefault('packet_queue', queue.Queue())
    st.session_state.setdefault('stop_sniffer_event', threading.Event())
    st.session_state.setdefault('sniffer_thread_obj', None)
    st.session_state.setdefault('sniffer_error', None)

    with st.sidebar:
        st.title("🛡️ Digital Immune System")
        st.markdown("---"); st.subheader("Control Panel")
        if st.button("Load/Reload AI Agents", use_container_width=True, key="load_agents_button"):
            st.cache_resource.clear(); st.session_state.packets = []
            loaded_agents, status_messages = load_all_agents_cached()
            st.session_state.agents = loaded_agents
            for msg_type, msg in status_messages: st.toast(msg, icon={"success":"✅", "warning":"⚠️", "error":"❌", "info":"ℹ️"}.get(msg_type))
            st.rerun()

        start_stop_placeholder = st.empty()
        st.session_state.paused = st.checkbox("⏸️ Pause Live Feed", value=st.session_state.paused, key="pause_checkbox")
        st.markdown("---"); st.subheader("Demonstration Tools")
        if st.button("Simulate Anomaly (ICMP)", use_container_width=True, key="simulate_anomaly", disabled=not st.session_state.monitoring_active):
             try: send(IP(dst="192.0.2.1")/ICMP(), verbose=0); st.toast("Anomaly packet (ICMP) sent!", icon="🚀")
             except Exception as e: st.error(f"Error sending packet: {e}")
        st.markdown("---"); st.subheader("Agent Status"); agent_status_placeholder = st.empty()
        st.info("Analyzes live traffic using specialist AIs.")

    st.title("Live Network Dashboard")

    if st.session_state.sniffer_error:
        st.error(st.session_state.sniffer_error)
        st.session_state.monitoring_active = False
        st.session_state.paused = True
        st.session_state.sniffer_error = None

    if st.session_state.agents: agent_status_placeholder.success(f"{len(st.session_state.agents)} Agent(s) Ready")
    else: agent_status_placeholder.warning("No agents loaded.")

    with start_stop_placeholder.container():
        if not st.session_state.monitoring_active:
            if st.button("▶️ Start Monitoring", use_container_width=True, key="start_monitor_btn"):
                if not st.session_state.agents: st.warning("Load agents first!")
                else:
                    st.session_state.stop_sniffer_event.clear()
                    t = threading.Thread(
                        target=sniffer_thread,
                        args=(
                            st.session_state.packet_queue,
                            st.session_state.stop_sniffer_event,
                            INTERFACE_NAME
                        ),
                        daemon=True
                    )
                    st.session_state.sniffer_thread_obj = t
                    t.start()
                    st.session_state.monitoring_active = True
                    st.session_state.paused = False
                    st.rerun()
        else:
            if st.button("⏹️ Stop Monitoring", use_container_width=True, key="stop_monitor_btn"):
                st.session_state.stop_sniffer_event.set()
                if st.session_state.sniffer_thread_obj:
                    st.session_state.sniffer_thread_obj.join(timeout=1.0)
                st.session_state.monitoring_active = False
                st.session_state.paused = True
                while not st.session_state.packet_queue.empty():
                    st.session_state.packet_queue.get()
                st.rerun()

    total_packets = len(st.session_state.packets)
    df_metrics = pd.DataFrame(st.session_state.packets) if st.session_state.packets else pd.DataFrame(columns=['Status'])
    num_anomalies = 0 if df_metrics.empty else len(df_metrics[df_metrics['Status'].str.contains("Anomalous|Error", na=False)])
    anomaly_rate = 0 if total_packets == 0 else (num_anomalies / total_packets) * 100
    m_col1, m_col2, m_col3 = st.columns(3)
    m_col1.metric("Packets in Log", f"{total_packets}")
    m_col2.metric("Anomalies/Errors", f"{num_anomalies}")
    m_col3.metric("Anomaly Rate", f"{anomaly_rate:.2f}%")
    st.markdown("<hr/>", unsafe_allow_html=True)

    tab1, tab2, tab3, tab4 = st.tabs(["📜 Live Packet Log", "📈 AI Analysis", "🗺️ Geolocation Map", "🔎 IP Investigator"])

    df_display = pd.DataFrame(st.session_state.packets)
    if not df_display.empty:
        if 'Source' in df_display.columns: df_display['Source Name'] = df_display['Source'].apply(get_hostname)
        else: df_display['Source Name'] = 'N/A'
        if 'Destination' in df_display.columns: df_display['Destination Name'] = df_display['Destination'].apply(get_hostname)
        else: df_display['Destination Name'] = 'N/A'

    if not df_display.empty:
        df_display = df_display[df_display['Protocol'].isin(MONITORED_PROTOCOLS)]

    with tab1:
        st.subheader("Real-time Packet Data")
        if df_display.empty: st.info("Waiting for network traffic...")
        else:
            display_cols = ['Timestamp', 'Status', 'Protocol', 'Queried Domain', 'Reason', 'Source Name', 'Destination Name', 'Summary', 'Score']
            cols_to_display = [col for col in display_cols if col in df_display.columns]
            st.dataframe(df_display[cols_to_display], width='stretch', hide_index=True)

    with tab2: 
        st.subheader("AI Internal State (Protocol Specialists)")
        if not st.session_state.get('agents'): st.warning("No AI agents loaded.")
        else:
            for proto_name, agent_data in st.session_state.agents.items():
                with st.expander(f"Details for '{proto_name}' Agent", expanded=(proto_name=="DNS")):
                    if agent_data and 'dfa' in agent_data and 'states' in agent_data['dfa'] and \
                       'current_belief' in agent_data and isinstance(agent_data['current_belief'], torch.Tensor) and \
                       agent_data['current_belief'].shape[1] == len(agent_data['dfa']['states']):
                        belief_df = pd.DataFrame(agent_data['current_belief'].numpy().T, index=agent_data['dfa']['states'], columns=['Confidence'])
                        st.bar_chart(belief_df)
                    else: st.error(f"Cannot display belief state for {proto_name}.")

    with tab3: 
        st.subheader("Traffic Geolocation Map")
        if df_display.empty: st.info("Waiting for network traffic...")
        else:
            required_map_cols = ['Src_Lat', 'Src_Lon', 'Dst_Lat', 'Dst_Lon']
            if all(col in df_display.columns for col in df_display.columns):
                for col in required_map_cols: df_display[col] = pd.to_numeric(df_display[col], errors='coerce')
                map_df = df_display.dropna(subset=required_map_cols)
                if not map_df.empty:
                     st.pydeck_chart({"initialViewState": {"latitude": 20, "longitude": 0, "zoom": 1, "pitch": 50},"layers": [{"type": "ArcLayer", "data": map_df.to_dict('records'),"getSourcePosition": "['Src_Lon', 'Src_Lat']", "getTargetPosition": "['Dst_Lon', 'Dst_Lat']", "getSourceColor": [0, 255, 0, 160], "getTargetColor": [255, 0, 0, 160], "strokeWidth": 2}]})
                else: st.info("Waiting for traffic with public IPs...", icon="🗺️")
            else: st.warning("Map data columns missing.", icon="⚠️")

    with tab4:
        st.subheader("IP Investigator")
        ip_to_check = st.text_input("Enter IP address:", placeholder="e.g., 8.8.8.8", key="ip_investigator_input")
        if st.button("Investigate IP", key="ip_investigator_button", use_container_width=True):
            if ip_to_check:
                with st.spinner(f"Analyzing history for {ip_to_check}..."):
                    if not df_display.empty and 'Source' in df_display.columns and 'Destination' in df_display.columns:
                        filtered_df = df_display[(df_display['Source'] == ip_to_check) | (df_display['Destination'] == ip_to_check)]
                        st.success(f"Results for {ip_to_check}")
                        colA, colB = st.columns(2)
                        with colA: st.metric("Associated Hostname", get_hostname(ip_to_check)); location_info = get_ip_location(ip_to_check); st.metric("Location", f"{location_info.city}, {location_info.country}" if location_info and location_info.city else "Local/Private/Unknown")
                        with colB: st.metric("Packets in Session", len(filtered_df)); st.metric("Anomalies/Errors for IP", 0 if filtered_df.empty else len(filtered_df[filtered_df['Status'].str.contains("Anomalous|Error", na=False)]))
                        if not filtered_df.empty:
                            with st.expander(f"📜 View {len(filtered_df)} packets"):
                                display_cols_filtered = ['Timestamp', 'Status', 'Protocol', 'Queried Domain', 'Reason', 'Source Name', 'Destination Name', 'Summary', 'Score']
                                st.dataframe(filtered_df[display_cols_filtered], width='stretch', hide_index=True)
                        else: st.info("No packets involving this IP in current session.")
                    else: st.warning("No packets captured yet.")
            else: st.warning("Please enter an IP address.")

    packets_processed_this_run = 0
    if st.session_state.monitoring_active and not st.session_state.paused:
        if st.session_state.sniffer_thread_obj and not st.session_state.sniffer_thread_obj.is_alive():
            st.session_state.sniffer_error = "Sniffer thread has unexpectedly stopped. Restart monitoring."
            st.rerun()
        while not st.session_state.packet_queue.empty() and packets_processed_this_run < 50:
            try:
                packet = st.session_state.packet_queue.get_nowait()
                if isinstance(packet, str):
                    if packet == "PERM_ERROR":
                        st.session_state.sniffer_error = f"Permission Error: Cannot capture on '{INTERFACE_NAME}'. Run as admin."
                    elif packet == "OS_ERROR":
                        st.session_state.sniffer_error = f"Sniffer OSError. Check interface '{INTERFACE_NAME}'."
                    else:
                        st.session_state.sniffer_error = "An unknown error occurred in the sniffer thread."
                    st.rerun()
                    break
                process_packet(packet)
                packets_processed_this_run += 1
            except queue.Empty:
                break
            except Exception as e:
                print(f"Error processing packet from queue: {e}")

    if packets_processed_this_run > 0:
        st.rerun()
    elif st.session_state.monitoring_active and not st.session_state.paused:
        time.sleep(0.5)
        st.rerun()
    else:
        time.sleep(1.0)
        st.rerun()

if __name__ == '__main__':
    main()
