import scapy.all as scapy
import json
import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset
import os
import warnings

# ---
# 1. DEFINE MODEL ARCHITECTURE
#    (This MUST match the model saved in dns_model.pth)
# ---

# This is a guess of your autoencoder structure.
# If your model is different, update this class.
class StateAutoencoder(nn.Module):
    def __init__(self, input_dim):
        super(StateAutoencoder, self).__init__()
        
        # Example: 50 -> 30 -> 10 -> 30 -> 50
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 30),
            nn.ReLU(),
            nn.Linear(30, 10),  # Bottleneck
            nn.ReLU()
        )
        self.decoder = nn.Sequential(
            nn.Linear(10, 30),
            nn.ReLU(),
            nn.Linear(30, input_dim),
            nn.Sigmoid()  # Use Sigmoid if you normalize features to [0, 1]
        )

    def forward(self, x):
        x = self.encoder(x)
        x = self.decoder(x)
        return x

# This class holds all the state-specific autoencoders
# It's based on your dns_model.pth file structure 
class SyntaxAwareModel(nn.Module):
    def __init__(self, states, input_dim):
        super(SyntaxAwareModel, self).__init__()
        
        # Create a list of autoencoders, one for each state
        # Your grammar has 'Start' + 'S0'...'S99' = 101 states
        self.state_specific_autoencoders = nn.ModuleList([
            StateAutoencoder(input_dim) for _ in states
        ])
        
    def get_autoencoder_for_state(self, state_index):
        return self.state_specific_autoencoders[state_index]

    def forward(self, x, state_index):
        # Forward pass through the specific AE for this state
        ae = self.get_autoencoder_for_state(state_index)
        return ae(x)

# ---
# 2. DEFINE FEATURE EXTRACTION
#    *** THIS IS THE MOST IMPORTANT PART YOU MUST VERIFY ***
# ---

# All packets MUST be converted to a numeric vector of the *same size*.
FIXED_FEATURE_SIZE = 50  # 🚨 IMPORTANT: This *must* match your model's input_dim

def extract_features(packet):
    """
    Converts a Scapy DNS packet into a fixed-size numpy array.
    
    🚨 IMPORTANT: This function MUST be the same one you use for
    live detection. The features you train on must be the
    features you test against.
    """
    
    # Example features (using 0-padding to get a fixed size)
    features = []
    
    try:
        # L3 features (IP)
        if packet.haslayer(scapy.IP):
            features.extend([int(b) for b in packet[scapy.IP].src.split('.')]) # 4 features
            features.extend([int(b) for b in packet[scapy.IP].dst.split('.')]) # 4 features
            features.append(packet[scapy.IP].proto) # 1 feature
            features.append(packet[scapy.IP].ttl) # 1 feature
        else:
            features.extend([0] * 10) # Pad if no IP
            
        # L4 features (UDP)
        if packet.haslayer(scapy.UDP):
            features.append(packet[scapy.UDP].sport) # 1 feature
            features.append(packet[scapy.UDP].dport) # 1 feature
            features.append(packet[scapy.UDP].len) # 1 feature
        else:
            features.extend([0] * 3) # Pad if no UDP

        # L7 features (DNS)
        if packet.haslayer(scapy.DNS):
            features.append(packet[scapy.DNS].qr)    # Query/Response flag
            features.append(packet[scapy.DNS].opcode)
            features.append(packet[scapy.DNS].rd)    # Recursion Desired
            features.append(packet[scapy.DNS].qdcount) # Question count
            features.append(packet[scapy.DNS].ancount) # Answer count
            
            # Query name features
            if packet[scapy.DNS].qd:
                qname = packet[scapy.DNS].qd.qname
                features.append(len(qname))
                features.append(qname.count(b'.'))
                # ASCII values of first 10 chars
                for i, b in enumerate(qname):
                    if i >= 10: break
                    features.append(b)
                if len(qname) < 10:
                    features.extend([0] * (10 - len(qname))) # Pad name
            else:
                features.extend([0] * 12) # Pad if no question
        else:
            features.extend([0] * 17) # Pad if no DNS

    except Exception as e:
        print(f"Feature extraction error: {e}. Returning zeros.")
        return np.zeros(FIXED_FEATURE_SIZE)

    # --- Padding ---
    # Ensure the final vector is *exactly* FIXED_FEATURE_SIZE
    final_features = np.array(features[:FIXED_FEATURE_SIZE])
    
    if len(final_features) < FIXED_FEATURE_SIZE:
        padding = np.zeros(FIXED_FEATURE_SIZE - len(final_features))
        final_features = np.concatenate((final_features, padding))
        
    # --- Normalization ---
    # Normalize features to [0, 1] range for the Sigmoid output
    # This is a simple min-max scaling example
    # (A more robust way is to fit a scaler on your training data)
    with np.errstate(divide='ignore', invalid='ignore'):
        min_val = np.min(final_features)
        max_val = np.max(final_features)
        if max_val - min_val > 0:
            final_features = (final_features - min_val) / (max_val - min_val)
        else:
            final_features = np.zeros(FIXED_FEATURE_SIZE) # Handle zero-division

    return final_features

# ---
# 3. MAIN TRAINING LOGIC
# ---
def main():
    # --- Config ---
    PCAP_FILE = 'data/real_world_dns.pcap'
    GRAMMAR_FILE = 'dns_grammar.json'
    MODEL_OUTPUT_FILE = 'new_dns_model.pth'
    
    INPUT_DIM = FIXED_FEATURE_SIZE  # Must match extract_features()
    NUM_EPOCHS = 10   # How many times to loop over the data
    BATCH_SIZE = 32
    LEARNING_RATE = 0.001
    
    print("--- Syntax-Aware Autoencoder Training ---")
    
    # --- 3.1 Load Grammar ---
    print(f"Loading grammar from {GRAMMAR_FILE}...")
    if not os.path.exists(GRAMMAR_FILE):
        print(f"Error: Grammar file not found at {GRAMMAR_FILE}")
        return
        
    with open(GRAMMAR_FILE) as f:
        grammar = json.load(f)
        
    states = grammar['states']
    start_state = grammar['start_state']
    transitions = grammar['transitions']
    
    # Create a simple mapping from state name (e.g., "S5") to index (e.g., 5)
    # This is crucial for accessing the correct autoencoder in the ModuleList
    state_to_index = {state_name: i for i, state_name in enumerate(states)}
    state_to_index[start_state] = states.index(start_state) # Ensure 'Start' is mapped
    
    print(f"Loaded {len(states)} states.")

    # --- 3.2 Load Packets & Sort into State Bins ---
    print(f"Loading packets from {PCAP_FILE}...")
    if not os.path.exists(PCAP_FILE):
        print(f"Error: PCAP file not found at {PCAP_FILE}")
        print(f"Please run your tshark command first to create it.")
        return
        
    # Create a dictionary to hold the feature vectors for each state
    state_data_bins = {state: [] for state in states}
    state_data_bins[start_state] = []

    try:
        packets = scapy.rdpcap(PCAP_FILE)
        print(f"Successfully loaded {len(packets)} packets.")
    except Exception as e:
        print(f"Error loading PCAP file: {e}")
        return

    print("Sorting packets into state bins based on grammar...")
    
    current_state = start_state
    packets_processed = 0
    
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", category=UserWarning) # Suppress Scapy warnings
        
        for pkt in packets:
            if not pkt.haslayer(scapy.DNS):
                continue

            # Determine packet type (Query or Response)
            packet_type = "DNS_QUERY" if pkt[scapy.DNS].qr == 0 else "DNS_RESPONSE"
            
            # Check if this transition is valid in our grammar
            if current_state in transitions and packet_type in transitions[current_state]:
                # Get the next state
                next_state = transitions[current_state][packet_type]
                
                # Extract features from the *current* packet
                features = extract_features(pkt)
                
                # Add the features to the bin for the *state it's transitioning TO*
                # This trains the 'next_state' autoencoder on this packet
                state_data_bins[next_state].append(features)
                
                # Update the state
                current_state = next_state
                packets_processed += 1
            else:
                # This packet breaks the state sequence.
                # Reset to the start state.
                current_state = start_state
                
    print(f"Finished sorting. Processed {packets_processed} valid DNS packets.")
    
    # --- 3.3 Instantiate Model ---
    print(f"Initializing SyntaxAwareModel with {len(states)} autoencoders...")
    model = SyntaxAwareModel(states, INPUT_DIM)
    
    # Check if we should load existing weights to resume training
    if os.path.exists('dns_model.pth'):
        print("Found existing 'dns_model.pth'. Loading weights to continue training...")
        try:
            model.load_state_dict(torch.load('dns_model.pth'))
        except Exception as e:
            print(f"Warning: Could not load weights. Training from scratch. Error: {e}")
    else:
        print("No existing model found. Training from scratch.")

    criterion = nn.MSELoss() # Mean Squared Error is best for reconstruction
    
    # --- 3.4 Run Training Loop ---
    print("--- Starting Training ---")
    
    for state_name, state_index in state_to_index.items():
        
        data_for_this_state = state_data_bins[state_name]
        num_samples = len(data_for_this_state)
        
        # Don't try to train if we have no data or not enough for a batch
        if num_samples < BATCH_SIZE:
            if num_samples > 0:
                print(f"Skipping state {state_name}: Not enough data (found {num_samples}, need {BATCH_SIZE})")
            continue
            
        print(f"Training autoencoder for state: {state_name} (index {state_index}) with {num_samples} samples...")

        # Convert data to PyTorch Tensors
        tensor_data = torch.tensor(np.array(data_for_this_state), dtype=torch.float32)
        
        # For autoencoders, input and target are the same
        dataset = TensorDataset(tensor_data, tensor_data)
        loader = DataLoader(dataset, batch_size=BATCH_SIZE, shuffle=True)
        
        # Get the specific autoencoder and its optimizer
        ae = model.get_autoencoder_for_state(state_index)
        optimizer = optim.Adam(ae.parameters(), lr=LEARNING_RATE)

        # Train this specific autoencoder
        ae.train() # Set the module to training mode
        for epoch in range(NUM_EPOCHS):
            total_loss = 0
            for (inputs, targets) in loader:
                # Forward pass
                outputs = ae(inputs)
                loss = criterion(outputs, targets)
                
                # Backward pass and optimize
                optimizer.zero_grad()
                loss.backward()
                optimizer.step()
                
                total_loss += loss.item()
            
            if (epoch + 1) % 5 == 0: # Print loss every 5 epochs
                 print(f"  State: {state_name} | Epoch [{epoch+1}/{NUM_EPOCHS}] | Loss: {total_loss / len(loader):.6f}")

    print("--- Training Complete ---")

    # --- 3.5 Save the New Model ---
    try:
        torch.save(model.state_dict(), MODEL_OUTPUT_FILE)
        print(f"Successfully saved newly trained model to '{MODEL_OUTPUT_FILE}'")
        print("You can now replace 'dns_model.pth' with this new file.")
    except Exception as e:
        print(f"Error saving model: {e}")

if __name__ == "__main__":
    main()