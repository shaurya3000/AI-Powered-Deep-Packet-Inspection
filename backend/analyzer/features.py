"""Shared numeric schema. Direction is relative to the first observed packet."""
import numpy as np

FIELDS = ['Flow Duration','Total Fwd Packets','Total Backward Packets',
          'Total Length of Fwd Packets','Total Length of Bwd Packets',
          'Fwd Packet Length Max','Bwd Packet Length Max','Flow IAT Max']
FEATURES = ['duration_us','forward_packets','reverse_packets','forward_payload',
            'reverse_payload','forward_max','reverse_max','max_gap_us',
            'mean_payload','reverse_fraction','packets_per_second']

def transform(raw):
    a = np.asarray(raw,dtype=np.float64).reshape(-1,len(FIELDS))
    count = np.maximum(1,a[:,1]+a[:,2])
    return np.column_stack((a, (a[:,3]+a[:,4])/count, a[:,2]/count,
                            count*1e6/np.maximum(1000,a[:,0]))).astype(np.float32)

def from_flow(flow):
    return [round(flow['duration_seconds']*1e6), *flow['directional'], flow['max_gap_us']]
