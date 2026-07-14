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
import { getThreatActors } from '../services/api';

type ThreatActorItem = {
  id: string;
  name: string;
  description: string | null;
  aliases: string[];
  source: string;
  first_seen: string | null;
  last_seen: string | null;
};

export default function ThreatActors() {
  const [items, setItems] = useState<ThreatActorItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const [total, setTotal] = useState(0);
  const rowsPerPage = 12;

  useEffect(() => {
    setLoading(true);
    setError(null);
    getThreatActors({ limit: rowsPerPage, offset: page * rowsPerPage })
      .then((data) => {
        setItems(data.threat_actors ?? []);
        setTotal(data.total ?? 0);
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false));
  }, [page]);

  return (
    <Box>
      <Typography variant="h4" fontWeight={700} gutterBottom>
        Threat Actors
      </Typography>

      {error && <MuiAlert severity="error" sx={{ mb: 2 }}>{error}</MuiAlert>}

      {loading ? (
        <Box display="flex" justifyContent="center" py={6}><CircularProgress /></Box>
      ) : items.length === 0 ? (
        <Paper sx={{ p: 3 }}>
          <Typography color="text.secondary">No threat actors detected from current feeds yet.</Typography>
        </Paper>
      ) : (
        <Grid container spacing={2}>
          {items.map((actor) => (
            <Grid item xs={12} sm={6} md={4} key={actor.id}>
              <Paper sx={{ p: 2, height: '100%', borderTop: '3px solid #2563eb' }}>
                <Box display="flex" justifyContent="space-between" alignItems="center" mb={1}>
                  <Typography variant="h6" sx={{ fontSize: '1rem' }}>{actor.name}</Typography>
                  <Chip size="small" label={actor.source} variant="outlined" />
                </Box>
                <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
                  {actor.description || 'Derived actor profile from observed threat feed activity.'}
                </Typography>
                <Box display="flex" gap={0.75} flexWrap="wrap" mb={1}>
                  {actor.aliases.slice(0, 4).map((alias) => (
                    <Chip key={alias} size="small" label={alias} />
                  ))}
                </Box>
                <Typography variant="caption" color="text.secondary" display="block">
                  First seen: {actor.first_seen ? new Date(actor.first_seen).toLocaleString() : '-'}
                </Typography>
                <Typography variant="caption" color="text.secondary" display="block">
                  Last seen: {actor.last_seen ? new Date(actor.last_seen).toLocaleString() : '-'}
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
        rowsPerPageOptions={[12]}
      />
    </Box>
  );
}
