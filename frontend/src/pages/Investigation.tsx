import React, { useEffect, useState, useRef } from 'react';
import { Box, Typography, Paper, TextField, Button, Chip, CircularProgress, Alert as MuiAlert, Grid } from '@mui/material';
import { TravelExplore } from '@mui/icons-material';
import { getInvestigationGraph, correlateIOC } from '../services/api';

interface GraphNode {
  id: string;
  label: string;
  type: 'ioc' | 'alert' | 'ioa' | 'ttp' | 'actor' | 'campaign';
  color?: string;
}

interface GraphEdge {
  from: string;
  to: string;
  label?: string;
}

const NODE_COLORS: Record<string, string> = {
  ioc: '#2196f3',
  alert: '#f44336',
  ioa: '#ff9800',
  ttp: '#9c27b0',
  actor: '#4caf50',
  campaign: '#00bcd4',
};

export default function Investigation() {
  const [iocValue, setIocValue] = useState('');
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const networkRef = useRef<HTMLDivElement>(null);

  const handleCorrelate = async () => {
    if (!iocValue.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const result = await correlateIOC(iocValue);
      setNodes(result.nodes ?? []);
      setEdges(result.edges ?? []);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const loadGraph = async (iocId?: string) => {
    setLoading(true);
    try {
      const result = await getInvestigationGraph(iocId);
      setNodes(result.nodes ?? []);
      setEdges(result.edges ?? []);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <Box>
      <Box display="flex" alignItems="center" gap={1} mb={2}>
        <TravelExplore sx={{ color: '#0f766e' }} />
        <Typography variant="h5" fontWeight="bold">Investigation Workspace</Typography>
      </Box>

      <Paper sx={{ p: 2, mb: 2 }}>
        <Typography variant="body2" color="text.secondary" gutterBottom>
          Enter an IOC (IP, domain, hash, CVE) to trace the evidence chain from indicator → attack pattern → TTP → threat actor.
        </Typography>
        <Box display="flex" gap={1}>
          <TextField size="small" placeholder="IP, domain, hash, or CVE..." value={iocValue} onChange={e => setIocValue(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && handleCorrelate()}
            sx={{ flex: 1, '& .MuiInputBase-input': { fontFamily: 'monospace', fontSize: '0.85rem' } }} />
          <Button variant="contained" onClick={handleCorrelate} disabled={loading || !iocValue.trim()}
            startIcon={loading ? <CircularProgress size={14} /> : <TravelExplore />}
            sx={{ bgcolor: '#0f766e', '&:hover': { bgcolor: '#0d5e57' } }}>
            Trace
          </Button>
        </Box>
      </Paper>

      {error && <MuiAlert severity="error" sx={{ mb: 2 }}>{error}</MuiAlert>}

      <Grid container spacing={2}>
        <Grid item xs={12} md={selectedNode ? 8 : 12}>
          <Paper sx={{ p: 2, minHeight: 400 }}>
            {nodes.length === 0 ? (
              <Box display="flex" alignItems="center" justifyContent="center" minHeight={360}>
                <Typography color="text.secondary">Enter an IOC above to begin investigation</Typography>
              </Box>
            ) : (
              <Box>
                <Typography variant="subtitle2" gutterBottom>
                  Evidence Chain: {nodes.length} nodes · {edges.length} connections
                </Typography>
                <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1, mt: 1 }}>
                  {nodes.map(node => (
                    <Paper key={node.id} variant="outlined" sx={{ p: 1, cursor: 'pointer', borderLeft: `3px solid ${NODE_COLORS[node.type] || '#666'}`, '&:hover': { bgcolor: 'action.hover' } }}
                      onClick={() => setSelectedNode(node)}>
                      <Chip size="small" label={node.type.toUpperCase()} sx={{ bgcolor: NODE_COLORS[node.type] || '#666', color: '#fff', fontSize: '0.55rem', height: 16, mb: 0.3 }} />
                      <Typography variant="caption" display="block" sx={{ fontWeight: 'medium', fontSize: '0.7rem' }}>{node.label}</Typography>
                    </Paper>
                  ))}
                </Box>
                <Box sx={{ mt: 2 }}>
                  <Typography variant="subtitle2" gutterBottom>Connections</Typography>
                  {edges.map((edge, i) => {
                    const fromNode = nodes.find(n => n.id === edge.from);
                    const toNode = nodes.find(n => n.id === edge.to);
                    return (
                      <Typography key={i} variant="caption" display="block" sx={{ opacity: 0.7 }}>
                        {fromNode?.label || edge.from} → {toNode?.label || edge.to} {edge.label && `(${edge.label})`}
                      </Typography>
                    );
                  })}
                </Box>
              </Box>
            )}
          </Paper>
        </Grid>

        {selectedNode && (
          <Grid item xs={12} md={4}>
            <Paper sx={{ p: 2 }}>
              <Box display="flex" justifyContent="space-between" alignItems="center">
                <Chip size="small" label={selectedNode.type.toUpperCase()} sx={{ bgcolor: NODE_COLORS[selectedNode.type] || '#666', color: '#fff' }} />
                <Button size="small" onClick={() => setSelectedNode(null)} sx={{ minWidth: 'auto', fontSize: '0.7rem' }}>✕</Button>
              </Box>
              <Typography variant="body2" fontWeight="bold" sx={{ mt: 1 }}>{selectedNode.label}</Typography>
              <Typography variant="caption" color="text.secondary" display="block">ID: {selectedNode.id}</Typography>

              {/* Connections from this node */}
              <Box mt={2}>
                <Typography variant="caption" fontWeight="bold">Connected To:</Typography>
                {edges.filter(e => e.from === selectedNode.id || e.to === selectedNode.id).map((edge, i) => {
                  const otherId = edge.from === selectedNode.id ? edge.to : edge.from;
                  const otherNode = nodes.find(n => n.id === otherId);
                  return (
                    <Box key={i} display="flex" alignItems="center" gap={0.5} sx={{ mt: 0.5, cursor: 'pointer' }}
                      onClick={() => otherNode && setSelectedNode(otherNode)}>
                      <Box sx={{ width: 6, height: 6, borderRadius: '50%', bgcolor: NODE_COLORS[otherNode?.type || ''] || '#666' }} />
                      <Typography variant="caption">{otherNode?.label || otherId}</Typography>
                      {edge.label && <Typography variant="caption" color="text.secondary">({edge.label})</Typography>}
                    </Box>
                  );
                })}
              </Box>
            </Paper>
          </Grid>
        )}
      </Grid>
    </Box>
  );
}
