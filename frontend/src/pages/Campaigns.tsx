import React, { useEffect, useState } from 'react';
import {
  Box,
  Typography,
  Paper,
  Grid,
  Chip,
  CircularProgress,
  Alert as MuiAlert,
  TablePagination,
} from '@mui/material';
import { getCampaigns } from '../services/api';

type CampaignItem = {
  id: string;
  name: string;
  description: string | null;
  threat_actors: string[];
  source: string;
  first_seen: string | null;
  last_seen: string | null;
};

export default function Campaigns() {
  const [items, setItems] = useState<CampaignItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const [total, setTotal] = useState(0);
  const rowsPerPage = 9;

  useEffect(() => {
    setLoading(true);
    setError(null);
    getCampaigns({ limit: rowsPerPage, offset: page * rowsPerPage })
      .then((data) => {
        setItems(data.campaigns ?? []);
        setTotal(data.total ?? 0);
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false));
  }, [page]);

  return (
    <Box>
      <Typography variant="h4" fontWeight={700} gutterBottom>
        Threat Campaigns
      </Typography>

      {error && <MuiAlert severity="error" sx={{ mb: 2 }}>{error}</MuiAlert>}

      {loading ? (
        <Box display="flex" justifyContent="center" py={6}><CircularProgress /></Box>
      ) : items.length === 0 ? (
        <Paper sx={{ p: 3 }}>
          <Typography color="text.secondary">No campaigns inferred from current feed data yet.</Typography>
        </Paper>
      ) : (
        <Grid container spacing={2}>
          {items.map((campaign) => (
            <Grid item xs={12} md={6} lg={4} key={campaign.id}>
              <Paper sx={{ p: 2, height: '100%', borderTop: '3px solid #f97316' }}>
                <Box display="flex" alignItems="center" justifyContent="space-between" mb={1}>
                  <Typography variant="h6" sx={{ fontSize: '1rem' }}>{campaign.name}</Typography>
                  <Chip size="small" label={campaign.source} variant="outlined" />
                </Box>
                <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
                  {campaign.description || 'Campaign generated from correlated feed events.'}
                </Typography>
                <Box display="flex" gap={0.75} flexWrap="wrap" mb={1}>
                  {campaign.threat_actors.slice(0, 4).map((actor) => (
                    <Chip key={actor} size="small" label={actor} color="warning" variant="outlined" />
                  ))}
                </Box>
                <Typography variant="caption" color="text.secondary" display="block">
                  First seen: {campaign.first_seen ? new Date(campaign.first_seen).toLocaleString() : '-'}
                </Typography>
                <Typography variant="caption" color="text.secondary" display="block">
                  Last seen: {campaign.last_seen ? new Date(campaign.last_seen).toLocaleString() : '-'}
                </Typography>
              </Paper>
            </Grid>
          ))}
        </Grid>
      )}

      <TablePagination
        component="div"
        count={total}
        page={page}
        onPageChange={(_, newPage) => setPage(newPage)}
        rowsPerPage={rowsPerPage}
        rowsPerPageOptions={[9]}
      />
    </Box>
  );
}
