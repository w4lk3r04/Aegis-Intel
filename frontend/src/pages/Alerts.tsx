import React, { useEffect, useState } from 'react';
import {
  Box, Typography, Paper, Table, TableBody, TableCell, TableContainer,
  TableHead, TableRow, Chip, CircularProgress, Alert as MuiAlert,
  MenuItem, Select, FormControl, InputLabel, TablePagination, IconButton,
  Tooltip, Dialog, DialogTitle, DialogContent, DialogActions, Button,
  Divider, List, ListItem, ListItemText,
} from '@mui/material';
import { Visibility } from '@mui/icons-material';
import { getAlerts, updateAlertStatus } from '../services/api';

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#f44336', high: '#ff9800', medium: '#ffeb3b', low: '#4caf50', info: '#2196f3',
};
const STATUS_COLORS: Record<string, 'default' | 'primary' | 'warning' | 'success' | 'error'> = {
  new: 'error', acknowledged: 'warning', in_progress: 'primary', resolved: 'success', false_positive: 'default',
};

export default function Alerts() {
  const [alerts, setAlerts] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(0);
  const [rowsPerPage] = useState(25);
  const [selected, setSelected] = useState<any>(null);

  const load = () => {
    setLoading(true);
    getAlerts({
      severity: severity || undefined,
      status: status || undefined,
      limit: rowsPerPage,
      offset: page * rowsPerPage,
    })
      .then(data => { setAlerts(data.alerts); setTotal(data.total); })
      .catch(err => setError(err.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => { load(); }, [severity, status, page]);

  const handleStatusChange = async (id: string, newStatus: string) => {
    await updateAlertStatus(id, newStatus);
    load();
  };

  return (
    <Box>
      <Typography variant="h4" fontWeight="bold" gutterBottom>Alerts</Typography>

      {/* Filters */}
      <Box display="flex" gap={2} mb={2}>
        <FormControl size="small" sx={{ minWidth: 150 }}>
          <InputLabel>Severity</InputLabel>
          <Select value={severity} label="Severity" onChange={e => { setSeverity(e.target.value); setPage(0); }}>
            <MenuItem value="">All</MenuItem>
            {['critical', 'high', 'medium', 'low', 'info'].map(s => (
              <MenuItem key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</MenuItem>
            ))}
          </Select>
        </FormControl>
        <FormControl size="small" sx={{ minWidth: 150 }}>
          <InputLabel>Status</InputLabel>
          <Select value={status} label="Status" onChange={e => { setStatus(e.target.value); setPage(0); }}>
            <MenuItem value="">All</MenuItem>
            {['new', 'acknowledged', 'in_progress', 'resolved', 'false_positive'].map(s => (
              <MenuItem key={s} value={s}>{s.replace('_', ' ')}</MenuItem>
            ))}
          </Select>
        </FormControl>
      </Box>

      {error && <MuiAlert severity="error" sx={{ mb: 2 }}>{error}</MuiAlert>}

      <TableContainer component={Paper}>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Severity</TableCell>
              <TableCell>Title</TableCell>
              <TableCell>Status</TableCell>
              <TableCell>Score</TableCell>
              <TableCell>Source</TableCell>
              <TableCell>Created</TableCell>
              <TableCell>Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {loading ? (
              <TableRow><TableCell colSpan={7} align="center"><CircularProgress size={24} /></TableCell></TableRow>
            ) : alerts.length === 0 ? (
              <TableRow><TableCell colSpan={7} align="center">No alerts found</TableCell></TableRow>
            ) : alerts.map(alert => (
              <TableRow key={alert.id} hover>
                <TableCell>
                  <Chip label={alert.severity.toUpperCase()} size="small"
                    sx={{ bgcolor: SEVERITY_COLORS[alert.severity], color: '#fff', fontWeight: 'bold', fontSize: '0.65rem' }} />
                </TableCell>
                <TableCell sx={{ maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {alert.title}
                </TableCell>
                <TableCell>
                  <Chip label={alert.status.replace('_', ' ')} size="small"
                    color={STATUS_COLORS[alert.status] ?? 'default'} variant="outlined"
                    sx={{ textTransform: 'capitalize' }} />
                </TableCell>
                <TableCell>{alert.relevance_score}</TableCell>
                <TableCell>{alert.source_type ?? '—'}</TableCell>
                <TableCell>{new Date(alert.created_at).toLocaleDateString()}</TableCell>
                <TableCell>
                  <Tooltip title="View details">
                    <IconButton size="small" onClick={() => setSelected(alert)}><Visibility fontSize="small" /></IconButton>
                  </Tooltip>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        <TablePagination
          component="div"
          count={total}
          page={page}
          onPageChange={(_, p) => setPage(p)}
          rowsPerPage={rowsPerPage}
          rowsPerPageOptions={[25]}
        />
      </TableContainer>

      {/* Detail Dialog */}
      <Dialog open={!!selected} onClose={() => setSelected(null)} maxWidth="md" fullWidth>
        {selected && (
          <>
            <DialogTitle>
              <Box display="flex" alignItems="center" gap={1}>
                <Chip label={selected.severity.toUpperCase()} size="small"
                  sx={{ bgcolor: SEVERITY_COLORS[selected.severity], color: '#fff', fontWeight: 'bold' }} />
                {selected.title}
              </Box>
            </DialogTitle>
            <DialogContent dividers>
              <Typography variant="body2" gutterBottom>{selected.description}</Typography>
              <Divider sx={{ my: 2 }} />
              {selected.affected_assets?.length > 0 && (
                <Box mb={2}>
                  <Typography variant="subtitle2" gutterBottom>Affected Assets</Typography>
                  <Box display="flex" gap={1} flexWrap="wrap">
                    {selected.affected_assets.map((a: string) => <Chip key={a} label={a} size="small" />)}
                  </Box>
                </Box>
              )}
              {selected.mitre_techniques?.length > 0 && (
                <Box mb={2}>
                  <Typography variant="subtitle2" gutterBottom>MITRE ATT&CK Techniques</Typography>
                  <Box display="flex" gap={1} flexWrap="wrap">
                    {selected.mitre_techniques.map((t: string) => <Chip key={t} label={t} size="small" color="primary" variant="outlined" />)}
                  </Box>
                </Box>
              )}
              {selected.recommended_actions?.length > 0 && (
                <Box>
                  <Typography variant="subtitle2" gutterBottom>Recommended Actions</Typography>
                  <List dense disablePadding>
                    {selected.recommended_actions.map((a: string, i: number) => (
                      <ListItem key={i} sx={{ px: 0 }}><ListItemText primary={a} /></ListItem>
                    ))}
                  </List>
                </Box>
              )}
            </DialogContent>
            <DialogActions>
              <Select size="small" value={selected.status}
                onChange={e => { handleStatusChange(selected.id, e.target.value); setSelected(null); }}>
                {['new', 'acknowledged', 'in_progress', 'resolved', 'false_positive'].map(s => (
                  <MenuItem key={s} value={s}>{s.replace('_', ' ')}</MenuItem>
                ))}
              </Select>
              <Button onClick={() => setSelected(null)}>Close</Button>
            </DialogActions>
          </>
        )}
      </Dialog>
    </Box>
  );
}
