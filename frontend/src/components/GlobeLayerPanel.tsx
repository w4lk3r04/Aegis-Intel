import { Box, Typography, FormGroup, FormControlLabel, Switch, Paper, Divider } from '@mui/material';

export interface LayerState {
  zeroday: boolean;
  scam: boolean;
  defacement: boolean;
  seizure: boolean;
  actor: boolean;
  c2: boolean;
  arcs: boolean;
}

interface Props {
  layers: LayerState;
  onChange: (layers: LayerState) => void;
}

const LAYER_INFO: { key: keyof LayerState; label: string; color: string; description: string }[] = [
  { key: 'zeroday', label: 'Zero-Day Hotspots', color: '#f44336', description: 'Unpatched CVEs with active exploitation' },
  { key: 'scam', label: 'Scam Networks', color: '#ff9800', description: 'Phishing domains, scam infrastructure clusters' },
  { key: 'defacement', label: 'Defacements', color: '#9c27b0', description: 'Hacked/defaced websites by region' },
  { key: 'seizure', label: 'Seizures', color: '#e91e63', description: 'Sites seized/closed for cybercrime activity' },
  { key: 'actor', label: 'Threat Actors', color: '#2196f3', description: 'Known APT/cybercriminal group origins' },
  { key: 'c2', label: 'C2 Servers', color: '#4caf50', description: 'Command & control infrastructure' },
  { key: 'arcs', label: 'Attack Arcs', color: '#ff9800', description: 'Connections between threat sources and targets' },
];

export default function GlobeLayerPanel({ layers, onChange }: Props) {
  const handleToggle = (key: keyof LayerState) => {
    onChange({ ...layers, [key]: !layers[key] });
  };

  return (
    <Paper sx={{ p: 1.5, bgcolor: 'rgba(0,0,0,0.75)', backdropFilter: 'blur(8px)', color: '#fff', minWidth: 200 }}>
      <Typography variant="caption" fontWeight="bold" sx={{ opacity: 0.7, letterSpacing: '0.05em' }}>OVERLAYS</Typography>
      <Divider sx={{ my: 1, borderColor: 'rgba(255,255,255,0.1)' }} />
      <FormGroup>
        {LAYER_INFO.map(({ key, label, color }) => (
          <FormControlLabel
            key={key}
            control={<Switch size="small" checked={layers[key]} onChange={() => handleToggle(key)}
              sx={{ '& .MuiSwitch-thumb': { bgcolor: layers[key] ? color : '#666' } }} />}
            label={
              <Box display="flex" alignItems="center" gap={0.5}>
                <Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: color }} />
                <Typography variant="caption">{label}</Typography>
              </Box>
            }
            sx={{ '& .MuiTypography-root': { fontSize: '0.75rem', color: '#fff' } }}
          />
        ))}
      </FormGroup>
    </Paper>
  );
}
