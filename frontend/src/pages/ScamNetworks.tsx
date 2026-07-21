import React, { useEffect, useState } from 'react';
import { Box, Typography, Paper, Chip, CircularProgress, Alert as MuiAlert, Grid } from '@mui/material';
import { BugReport } from '@mui/icons-material';
import { getScamNetworks } from '../services/api';

export default function ScamNetworks() {
  const [networks, setNetworks] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getScamNetworks()
      .then(data => setNetworks(data.networks ?? []))
      .catch(e => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <Box display="flex" justifyContent="center" py={8}><CircularProgress /></Box>;
  if (error) return <MuiAlert severity="error">{error}</MuiAlert>;

  return (
    <Box>
      <Box display="flex" alignItems="center" gap={1} mb={2}>
        <BugReport sx={{ color: '#ff9800' }} />
        <Typography variant="h5" fontWeight="bold">Scam Network Analysis</Typography>
        <Chip label={`${networks.length} clusters`} size="small" sx={{ bgcolor: '#ff9800', color: '#fff' }} />
      </Box>

      {networks.length === 0 ? (
        <Paper sx={{ p: 4, textAlign: 'center' }}>
          <Typography color="text.secondary">No scam clusters identified yet. Data will populate from phishing feeds.</Typography>
        </Paper>
      ) : (
        <Grid container spacing={2}>
          {networks.map((net: any) => (
            <Grid item xs={12} md={6} lg={4} key={net.id}>
              <Paper sx={{ p: 2, borderLeft: `4px solid ${net.severity === 'critical' ? '#f44336' : '#ff9800'}` }}>
                <Box display="flex" justifyContent="space-between" alignItems="center" mb={1}>
                  <Typography variant="subtitle2" fontWeight="bold">{net.label || `Cluster #${net.id?.slice(0, 8)}`}</Typography>
                  <Chip size="small" label={`${net.domain_count || 0} domains`} sx={{ fontSize: '0.6rem' }} />
                </Box>
                {net.hosting_provider && (
                  <Typography variant="caption" display="block" color="text.secondary">Hosting: {net.hosting_provider}</Typography>
                )}
                {net.registrar && (
                  <Typography variant="caption" display="block" color="text.secondary">Registrar: {net.registrar}</Typography>
                )}
                {net.first_seen && (
                  <Typography variant="caption" display="block" color="text.secondary">First seen: {new Date(net.first_seen).toLocaleDateString()}</Typography>
                )}
                {net.attributed_actor && (
                  <Box mt={1}>
                    <Chip size="small" label={`Actor: ${net.attributed_actor}`} sx={{ bgcolor: '#2196f3', color: '#fff', fontSize: '0.6rem' }} />
                  </Box>
                )}
              </Paper>
            </Grid>
          ))}
        </Grid>
      )}
    </Box>
  );
}
