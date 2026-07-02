# train_model.py (Upgraded with Batch Processing for GPU)

import torch
import torch.nn as nn
import torch.optim as optim
# --- NEW: Import DataLoader for batching ---
from torch.utils.data import DataLoader, TensorDataset
# --- END NEW ---
from scapy.all import rdpcap
import json
import os
import sys
import numpy as np

# Import from custom modules
from model import PSGRNNCell
from config import PROTOCOL_CONFIGS, MODELS_DIR
from utils import extract_features, get_num_features, load_dfa_grammar

# --- Configuration ---
BATCH_SIZE = 64 # Process 64 packets at a time. You can increase this (e.g., 128, 256) on a GPU.
# --- END NEW ---

os.makedirs(MODELS_DIR, exist_ok=True)

def train_protocol_agent(protocol_name, input_pcap_path, num_epochs=100, learning_rate=0.001):
    print(f"[*] Starting training for {protocol_name} agent...")

    # --- NEW: Check if GPU is available ---
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"[*] Using device: {device}")
    # --- END NEW ---

    # Load DFA Grammar
    try:
        dfa_grammar = load_dfa_grammar(protocol_name)
    except Exception as e:
        print(f"[!] Error loading DFA grammar: {e}"); sys.exit(1)

    # Get number of features
    try:
        num_features = get_num_features(protocol_name)
    except Exception as e:
         print(f"[!] Error getting feature count: {e}"); sys.exit(1)

    print(f"[*] Number of features for {protocol_name}: {num_features}")

    # Initialize Model and move it to the GPU
    model = PSGRNNCell(num_features=num_features, dfa_states=dfa_grammar['states']).to(device) # <-- .to(device)
    optimizer = optim.Adam(model.parameters(), lr=learning_rate)
    reconstruction_loss_fn = nn.MSELoss()

    # Load packets
    try:
        packets = rdpcap(input_pcap_path)
    except FileNotFoundError:
         print(f"[!] Error: Training pcap file not found at '{input_pcap_path}'"); sys.exit(1)

    # Prepare training data: Extract features for relevant packets
    feature_vectors = []
    identifier_function = PROTOCOL_CONFIGS[protocol_name]["identifier_func"]
    for pkt in packets:
        if identifier_function(pkt):
            features = extract_features(pkt, protocol_name)
            if features is not None and len(features) == num_features:
                feature_vectors.append(features) # Add the list of features
            
    if not feature_vectors:
        print(f"[!] No valid {protocol_name} packets found for training in '{input_pcap_path}'."); sys.exit(1)

    # --- NEW: Create a batched DataLoader ---
    # Convert feature list to a single PyTorch tensor
    features_tensor = torch.FloatTensor(np.array(feature_vectors))
    # Create a TensorDataset and a DataLoader
    train_dataset = TensorDataset(features_tensor)
    train_loader = DataLoader(train_dataset, batch_size=BATCH_SIZE, shuffle=True)
    # --- END NEW ---

    print(f"[*] Training on {len(feature_vectors)} {protocol_name} packets for {num_epochs} epochs (Batch size: {BATCH_SIZE}).")

    # --- UPDATED Training Loop (Iterates over batches) ---
    model.train()
    for epoch in range(num_epochs):
        total_loss = 0
        
        # Initialize belief state for the *start of the epoch*
        # Note: A stateful RNN is complex to batch. For this model,
        # we will reset the belief state for each batch as a simplification.
        # This focuses on training the state-specific autoencoders.
        start_belief = torch.zeros(BATCH_SIZE, model.num_states).to(device)
        start_idx = model.state_to_idx.get(dfa_grammar.get('start_state'), 0)
        if start_belief.shape[1] > 0: start_belief[:, start_idx] = 1.0

        for [batch_features] in train_loader: # Unpack the batch
            # Move batch data to the GPU
            batch_features = batch_features.to(device)
            
            # Adjust belief state size if it's the last (smaller) batch
            current_batch_size = batch_features.shape[0]
            current_belief = start_belief[:current_batch_size] # Use the first 'current_batch_size' rows

            optimizer.zero_grad()

            # Forward pass
            anomaly_score, predicted_next_belief = model(batch_features, current_belief)

            # Calculate Loss (minimize anomaly score for normal traffic)
            loss = anomaly_score.mean()

            loss.backward()
            optimizer.step()
            total_loss += loss.item()

        avg_loss = total_loss / len(train_loader)
        if (epoch + 1) % 10 == 0 or epoch == 0 or (epoch + 1) == num_epochs:
            print(f"Epoch {epoch+1:03d}/{num_epochs}, Average Loss: {avg_loss:.6f}")
    # --- END UPDATED LOOP ---

    # Save the trained model
    model_output_path = os.path.join(MODELS_DIR, f"{PROTOCOL_CONFIGS[protocol_name]['model_name']}_model.pth")
    # Move model back to CPU before saving to ensure compatibility
    torch.save(model.cpu().state_dict(), model_output_path)
    print(f"\n[*] Training complete for {protocol_name}. Model saved to '{model_output_path}'")

# ... (if __name__ == "__main__": block remains the same) ...
if __name__ == '__main__':
    if len(sys.argv) < 3:
        print("Usage: python train_model.py <protocol_name> <input_pcap_path> [num_epochs] [learning_rate]")
        sys.exit(1)

    protocol_name = sys.argv[1].upper()
    input_pcap_path = sys.argv[2]
    num_epochs = int(sys.argv[3]) if len(sys.argv) > 3 else 100
    learning_rate = float(sys.argv[4]) if len(sys.argv) > 4 else 0.001

    if protocol_name not in PROTOCOL_CONFIGS:
        print(f"Error: Protocol '{protocol_name}' not defined in config.py."); sys.exit(1)
    if not os.path.exists(input_pcap_path):
        print(f"Error: Input pcap file '{input_pcap_path}' not found."); sys.exit(1)

    train_protocol_agent(protocol_name, input_pcap_path, num_epochs, learning_rate)