import React, { useEffect, useState } from 'react';
import { Box, Typography, Paper, Chip, CircularProgress, Alert as MuiAlert, Table, TableBody, TableCell, TableContainer, TableHead, TableRow } from '@mui/material';
import { GppBad, Security } from '@mui/icons-material';
import { getDefacements } from '../services/api';

export default function Defacements() {
  const [defacements, setDefacements] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getDefacements()
      .then(data => setDefacements(data.defacements ?? []))
      .catch(e => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <Box display="flex" justifyContent="center" py={8}><CircularProgress /></Box>;
  if (error) return <MuiAlert severity="error">{error}</MuiAlert>;

  const seizures = defacements.filter(d => d.is_seizure);
  const defaceOnly = defacements.filter(d => !d.is_seizure);

  return (
    <Box>
      <Box display="flex" alignItems="center" gap={1} mb={2} flexWrap="wrap">
        <GppBad sx={{ color: '#9c27b0' }} />
        <Typography variant="h5" fontWeight="bold">Defacement & Seizure Tracker</Typography>
        <Chip size="small" label={`${defaceOnly.length} defacements`} sx={{ bgcolor: '#9c27b0', color: '#fff' }} />
        <Chip size="small" label={`${seizures.length} seizures`} sx={{ bgcolor: '#e91e63', color: '#fff' }} />
      </Box>

      {defacements.length === 0 ? (
        <Paper sx={{ p: 4, textAlign: 'center' }}>
          <Security sx={{ fontSize: 48, color: '#666', mb: 1 }} />
          <Typography color="text.secondary">No defacement or seizure data yet. Feeds will populate from Zone-H, FBI, DOJ, and INTERPOL sources.</Typography>
        </Paper>
      ) : (
        <TableContainer component={Paper}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell><strong>Type</strong></TableCell>
                <TableCell><strong>Target URL / Site</strong></TableCell>
                <TableCell><strong>Attacker / Operation</strong></TableCell>
                <TableCell><strong>Country</strong></TableCell>
                <TableCell><strong>Date</strong></TableCell>
                <TableCell><strong>Status</strong></TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {defacements.map((d: any) => (
                <TableRow key={d.id} hover>
                  <TableCell>
                    <Chip size="small" label={d.is_seizure ? 'SEIZURE' : 'DEFACEMENT'}
                      sx={{ bgcolor: d.is_seizure ? '#e91e63' : '#9c27b0', color: '#fff', fontSize: '0.6rem' }} />
                  </TableCell>
                  <TableCell sx={{ fontFamily: 'monospace', fontSize: '0.75rem' }}>{d.url || d.target}</TableCell>
                  <TableCell>{d.attacker_handle || d.operation_name || '—'}</TableCell>
                  <TableCell>{d.country_code || '—'}</TableCell>
                  <TableCell>{d.timestamp ? new Date(d.timestamp).toLocaleDateString() : '—'}</TableCell>
                  <TableCell>
                    {d.attributed_actor ? (
                      <Chip size="small" label={`Actor: ${d.attributed_actor}`} sx={{ bgcolor: '#2196f3', color: '#fff', fontSize: '0.6rem' }} />
                    ) : (
                      <Typography variant="caption" color="text.secondary">Unattributed</Typography>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}
    </Box>
  );
}
