# 🛡️ PS-GRNN: Syntax-Aware AI-Based Protocol Verification System

![PS-GRNN Digital Immune System Banner](assets/banner.png)

A cognitive, self-learning **Digital Immune System** that shifts network security away from brittle signature-based detection towards real-time syntax-aware verification using **Gated Recurrent Neural Network (GRNN)** agents.

---

[![Status](https://img.shields.io/badge/Status-Research--Accepted-success?style=for-the-badge)](https://github.com/Guruprasanna-S/PS-GRNN-Digital-Immune-System)
[![University](https://img.shields.io/badge/Affiliation-SRMIST-blue?style=for-the-badge)](https://www.srmtrichy.edu.in/)
[![Python](https://img.shields.io/badge/Python-3.9+-yellow?style=for-the-badge&logo=python)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/Streamlit-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://streamlit.io/)

---

## 📖 Introduction & Problem Statement

Modern intrusion detection systems (IDS) rely heavily on signatures or static rules to block threat vectors. However, signature matching fails against zero-day exploits, encrypted payloads, and mutating attack behaviors. 

**PS-GRNN** solves this by modeling network protocols as **probabilistic regular grammars (DFAs)**. The system monitors the sequence of packet characteristics, parsing the structural "grammar" of the network traffic. By feeding these structural syntax states into custom **Gated Recurrent Neural Network (GRNN)** cells, the system calculates anomaly scores in real-time, functioning as a localized **Digital Immune System** that detects anomalies based on syntax deviations rather than static blacklists.

---

## 🚀 Key System Capabilities

1. **Syntax-Aware Protocol Analysis**: Infers grammatical transitions in network packet sequences (DNS, HTTP, HTTPS) to detect anomalies in protocol state flow.
2. **Gated Recurrent Neural Networks (GRNN)**: Captures state-transition probabilities and monitors the likelihood of protocol flows, raising high-confidence alerts on anomalies.
3. **Digital Twin Interactive Dashboard**: Streamlit interface containing:
   - **Live Packet Stream**: Displays real-time packet information, protocol classifications, and anomaly status.
   - **AI Belief Probabilities**: Interactive visualizations showing confidence values for each state in the protocol grammar.
   - **Intrusion Alerts**: Color-coded cards showing real-time network anomaly metrics and overall network health scores.
   - **IP Geolocation**: A visual mapping system to locate source and destination nodes across the globe.
   - **IP Investigator**: Allows network administrators to drill down on specific IP addresses and view localized threat metrics.

---

## ⚙️ System Pipeline Architecture

The data flows from raw packet sniffing up to the AI validation layer and Streamlit visual interface:

```mermaid
flowchart TD
    A[Raw Packet Stream] -->|Sniffing via Scapy| B(Packet Ingestion Layer)
    B -->|Extract Properties| C(Feature Extraction)
    C -->|Identify Protocol| D{Protocol Switch}
    
    D -->|DNS| E[DNS GRNN Agent]
    D -->|HTTP| F[HTTP GRNN Agent]
    D -->|HTTPS| G[HTTPS GRNN Agent]
    
    E -->|Evaluate belief state & transition| H(Anomaly Verification Engine)
    F -->|Evaluate belief state & transition| H
    G -->|Evaluate belief state & transition| H
    
    H -->|Calculate Anomaly Score| I{Is Score > Threshold?}
    I -->|Yes| J[🚨 Anomalous Alert & Logs]
    I -->|No| K[✅ Normal Traffic]
    
    J --> L[Streamlit Digital Twin UI]
    K --> L
    
    subgraph Streamlit Dashboard Panels
        L --> Tab1[📜 Live Packet Log]
        L --> Tab2[📈 AI Analysis Chart]
        L --> Tab3[🗺️ Geolocation Map]
        L --> Tab4[🔎 IP Investigator]
    end
```

---

## 🛠️ Environment Setup & Installation

### Prerequisites
- **Python**: version 3.9 or higher.
- **Npcap** (For Windows Users): Packet capture driver must be installed in "WinPcap API-compatible mode" so that raw sockets can be bound. [Download Npcap](https://npcap.com/).

### Installation Steps

1. **Clone the Repository**:
   ```bash
   git clone https://github.com/Guruprasanna-S/PS-GRNN-Digital-Immune-System.git
   cd PS-GRNN-Digital-Immune-System
   ```

2. **Create and Activate Virtual Environment**:
   ```bash
   python -m venv venv
   # Activate on Windows:
   .\venv\Scripts\activate
   # Activate on macOS/Linux:
   source venv/bin/activate
   ```

3. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

---

## ⚙️ Hardware Interface Configuration

To sniffer traffic on your local interface card, you must update the global settings in `app.py`:

1. List your network adapter interface indexes using Python and `tshark`:
   ```powershell
   tshark -D
   ```
2. Locate the Device GUID for your active NIC (e.g., `Realtek RTL8822CE 802.11ac PCIe Adapter`).
3. Open `app.py` and modify the `INTERFACE_NAME` at line 28:
   ```python
   # Set this to your local NIC's GUID
   INTERFACE_NAME = r"\Device\NPF_{YOUR_ADAPTER_GUID_HERE}"
   ```

---

## ▶️ How to Run & Verify

### 1. Launch the Digital Twin Dashboard
Start the real-time Streamlit dashboard using:
```bash
streamlit run app.py
```

### 2. Load the AI Agents
In the sidebar panel of the Streamlit dashboard, click **Load/Reload AI Agents**. This initializes the pre-trained neural network weights (`.pth` files) and protocol grammar specifications (`.json` files).

### 3. Generate Evaluation Traffic
To test the detection pipeline and see real-time alerts, trigger the background traffic generation script in a separate terminal:
```bash
python generate_http_traffic.py
```
You can also trigger simulated anomalies directly from the Streamlit sidebar dashboard using the **Simulate Anomaly (ICMP)** trigger.

---

## 📁 Repository Structure

```
PS-GRNN-Digital-Immune-System/
│
├── assets/                     # Graphic resources and banner images
│   └── banner.png              # AI-generated system banner
│
├── data/                       # Dataset samples and PCAP resources
│   ├── my_real_http_traffic.pcap
│   ├── processed_dns_traffic.csv
│   ├── real_world_dns.pcap
│   ├── real_world_http_https.pcap
│   └── test_evaluation_traffic.pcap
│
├── models/                     # Deep learning weights and state grammars
│   ├── dns_grammar.json        # DFA transitions for DNS
│   ├── dns_model.pth           # Neural network weights for DNS
│   ├── http_grammar.json       # DFA transitions for HTTP/HTTPS
│   ├── http_model.pth          # Neural network weights for HTTP/HTTPS
│   └── mallicious .pth
│
├── app.py                      # Core Streamlit dashboard and sniffer orchestrator
├── config.py                   # Protocol configurations and feature definitions
├── model.py                    # PyTorch implementation of PS-GRNN Neural Network Cells
├── pcap_processor.py           # Network packet parsing and ingestion utility
├── train.py                    # Model training loop scripts
├── utils.py                    # Auxiliary sequence tokenization and metrics helpers
├── requirements.txt            # Python dependencies configuration
└── README.md                   # Repository documentation
```

---

## 📚 Publications & Citation

The methodology and design of this PS-GRNN architecture have been accepted at the **International Conference on Innovative Computing and Communication (ICICC 2025)**. 

```bibtex
@inproceedings{guruprasanna2025psgrnn,
  title={PS-GRNN: Syntax-Aware AI-Based Protocol Verification System for Intrusion Detection},
  author={Guruprasanna, S. and Adharsh, S.},
  booktitle={Proceedings of the International Conference on Innovative Computing and Communication (ICICC 2025)},
  year={2025}
}
```

---

## 👨‍🔬 Authorship & Affiliation

* **Guruprasanna**
  - **Degree**: B.Tech in Computer Science and Engineering (Specialization in AI & ML)
  - **Institution**: SRM Institute of Science and Technology, Tiruchirapalli
  - **Research Focus**: Cognitive Deep Learning, Network Infrastructure Security, Digital Immune Architectures

---

## 📄 License

This repository is distributed under the **MIT License**. For details, please consult the [LICENSE](LICENSE) file.
