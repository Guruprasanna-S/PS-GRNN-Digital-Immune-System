# model.py (Reverted to match your trained models)

import torch
import torch.nn as nn
import json

class PSGRNNCell(nn.Module):
    def __init__(self, num_features, dfa_states):
        super(PSGRNNCell, self).__init__()
        self.num_features = num_features
        self.dfa_states = dfa_states
        self.num_states = len(dfa_states)
        self.state_to_idx = {state: i for i, state in enumerate(dfa_states)}

        # --- REVERTED VARIABLE NAME ---
        # This matches the keys in your saved http_model.pth file
        self.state_specific_autoencoders = nn.ModuleList([
        # --- END REVERSION ---
            nn.Sequential(
                nn.Linear(num_features, num_features * 2), # This architecture must match your trained model
                nn.ReLU(),
                nn.Linear(num_features * 2, num_features)
            ) for _ in range(self.num_states)
        ])

        # Transition network
        self.transition_net = nn.Sequential(
            nn.Linear(self.num_states + num_features, self.num_states * 2),
            nn.ReLU(),
            nn.Linear(self.num_states * 2, self.num_states),
            nn.Softmax(dim=-1)
        )

    def forward(self, input_features, current_belief):
        """
        input_features: (B, F) where B=batch_size, F=num_features
        current_belief: (B, S) where S=num_states
        """
        
        # Stack autoencoder outputs:
        # (B, S, F)
        all_reconstructions = torch.stack(
            # --- REVERTED VARIABLE NAME ---
            [ae(input_features) for ae in self.state_specific_autoencoders], 
            # --- END REVERSION ---
            dim=1 
        )
        
        # (B, F) -> (B, 1, F) -> (B, S, F)
        input_expanded = input_features.unsqueeze(1).expand(-1, self.num_states, -1)
        
        # (B, S, F) -> (B, S)
        errors = torch.mean((all_reconstructions - input_expanded)**2, dim=2)
        
        # (B, S) * (B, S) -> (B,)
        weighted_error = torch.sum(errors * current_belief, dim=1)
        
        anomaly_score = weighted_error
        
        transition_input = torch.cat((current_belief, input_features), dim=1)
        predicted_next_belief = self.transition_net(transition_input)

        return anomaly_score, predicted_next_belief

if __name__ == '__main__':
    print("This file contains the PSGRNNCell class. Use train_model.py to train it.")