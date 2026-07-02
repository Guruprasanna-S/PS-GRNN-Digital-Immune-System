# model.py (Ensure this file contains your PSGRNNCell as before)

import torch
import torch.nn as nn
import json

class PSGRNNCell(nn.Module):
    def __init__(self, num_features, dfa_states):
        super(PSGRNNCell, self).__init__()
        self.num_features = num_features
        self.dfa_states = dfa_states
        self.num_states = len(dfa_states)
        
        # Map state names to indices for tensor operations
        self.state_to_idx = {state: i for i, state in enumerate(dfa_states)}
        self.idx_to_state = {i: state for i, state in enumerate(dfa_states)}

        # State-specific autoencoders (for feature reconstruction)
        self.state_specific_autoencoders = nn.ModuleList([
            nn.Sequential(
                nn.Linear(num_features, num_features * 2),
                nn.ReLU(),
                nn.Linear(num_features * 2, num_features)
            ) for _ in range(self.num_states)
        ])

        # Transition network (predicts next state based on current belief and input)
        # Input: current_belief (num_states) + input_features (num_features)
        # Output: probabilities over next states (num_states)
        self.transition_net = nn.Sequential(
            nn.Linear(self.num_states + num_features, self.num_states * 2),
            nn.ReLU(),
            nn.Linear(self.num_states * 2, self.num_states),
            nn.Softmax(dim=-1) # Output probabilities
        )

        # Output layers for anomaly scoring (can be part of autoencoders or separate)
        # For simplicity, anomaly score will be derived from reconstruction error.

    def forward(self, input_features, current_belief):
        """
        input_features: (batch_size, num_features)
        current_belief: (batch_size, num_states) - probability distribution over DFA states
        """
        batch_size = input_features.size(0)

        # 1. Reconstruction Error from State-Specific Autoencoders
        # We need to compute reconstruction error for each state based on its autoencoder
        # and then weight it by the current belief in that state.
        reconstruction_errors = torch.zeros(batch_size, device=input_features.device)
        
        # We process each item in the batch
        for b in range(batch_size):
            # Compute errors for all state-specific autoencoders
            all_state_errors = torch.zeros(self.num_states, device=input_features.device)
            for s_idx in range(self.num_states):
                reconstructed_features = self.state_specific_autoencoders[s_idx](input_features[b].unsqueeze(0))
                # Mean Squared Error for reconstruction loss
                all_state_errors[s_idx] = torch.mean((input_features[b] - reconstructed_features.squeeze(0))**2)
            
            # Weighted average of reconstruction errors based on current_belief
            reconstruction_errors[b] = torch.sum(all_state_errors * current_belief[b])

        # 2. Transition Prediction
        # Concatenate current belief and input features for the transition network
        transition_input = torch.cat((current_belief, input_features), dim=1)
        predicted_next_belief = self.transition_net(transition_input)

        # For training, predicted_next_belief is compared with true next state.
        # For inference, predicted_next_belief is the next 'current_belief'.
        
        # For anomaly score, we'll use reconstruction error.
        # A more complex anomaly score could also factor in transition probability.
        # For now, let's return a simple anomaly score based on reconstruction error,
        # perhaps scaled or weighted.
        
        # Scale reconstruction error for easier interpretation (e.g., multiply by 100)
        anomaly_score = reconstruction_errors * 100 

        return anomaly_score, predicted_next_belief

# A placeholder for training logic - this is now moved to train_model.py
if __name__ == '__main__':
    print("This file contains the PSGRNNCell class. Use train_model.py to train it.")