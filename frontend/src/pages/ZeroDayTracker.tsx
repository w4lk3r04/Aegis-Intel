import React, { useEffect, useState } from 'react';
import { Box, Typography, Paper, Chip, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, CircularProgress, Alert as MuiAlert } from '@mui/material';
import { NewReleases, Shield, Warning } from '@mui/icons-material';
import { getZeroDays } from '../services/api';

const SEV_COLORS: Record<string, string> = { CRITICAL: '#f44336', HIGH: '#ff9800', MEDIUM: '#ffeb3b', LOW: '#4caf50' };

export default function ZeroDayTracker() {
  const [zerodays, setZerodays] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getZeroDays()
      .then(data => setZerodays(data.zerodays ?? []))
      .catch(e => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <Box display="flex" justifyContent="center" py={8}><CircularProgress /></Box>;
  if (error) return <MuiAlert severity="error">{error}</MuiAlert>;

  return (
    <Box>
      <Box display="flex" alignItems="center" gap={1} mb={2}>
        <NewReleases sx={{ color: '#f44336' }} />
        <Typography variant="h5" fontWeight="bold">Zero-Day Tracker</Typography>
        <Chip label={`${zerodays.length} tracked`} size="small" color="error" />
      </Box>

      {zerodays.length === 0 ? (
        <Paper sx={{ p: 4, textAlign: 'center' }}>
          <Shield sx={{ fontSize: 48, color: '#4caf50', mb: 1 }} />
          <Typography color="text.secondary">No active zero-day threats tracked yet. Feeds will populate automatically.</Typography>
        </Paper>
      ) : (
        <TableContainer component={Paper}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell><strong>CVE / ID</strong></TableCell>
                <TableCell><strong>Title</strong></TableCell>
                <TableCell><strong>Severity</strong></TableCell>
                <TableCell><strong>Exploitation</strong></TableCell>
                <TableCell><strong>Patched</strong></TableCell>
                <TableCell><strong>EPSS</strong></TableCell>
                <TableCell><strong>Disclosed</strong></TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {zerodays.map((zd: any) => (
                <TableRow key={zd.id} hover>
                  <TableCell><Chip size="small" label={zd.cve_id || zd.id} sx={{ fontFamily: 'monospace', fontSize: '0.7rem' }} /></TableCell>
                  <TableCell>{zd.title || zd.description?.slice(0, 60)}</TableCell>
                  <TableCell>
                    <Chip size="small" label={zd.severity || 'N/A'}
                      sx={{ bgcolor: SEV_COLORS[zd.severity?.toUpperCase()] || '#666', color: '#fff', fontWeight: 'bold', fontSize: '0.6rem' }} />
                  </TableCell>
                  <TableCell>
                    <Chip size="small" label={zd.exploitation_status || 'unknown'}
                      color={zd.exploitation_status === 'in_wild' ? 'error' : zd.exploitation_status === 'confirmed' ? 'warning' : 'default'}
                      variant="outlined" sx={{ fontSize: '0.6rem' }} />
                  </TableCell>
                  <TableCell>
                    {zd.is_patched !== undefined ? (
                      <Chip size="small" label={zd.is_patched ? 'Yes' : 'No'}
                        color={zd.is_patched ? 'success' : 'error'} variant="outlined" sx={{ fontSize: '0.6rem' }} />
                    ) : <Typography variant="caption">—</Typography>}
                  </TableCell>
                  <TableCell><Typography variant="caption">{zd.epss_score ? `${(zd.epss_score * 100).toFixed(1)}%` : '—'}</Typography></TableCell>
                  <TableCell><Typography variant="caption">{zd.created_at ? new Date(zd.created_at).toLocaleDateString() : '—'}</Typography></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}
    </Box>
  );
}
