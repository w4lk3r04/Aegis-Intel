import React, { useEffect, useState } from 'react';
import {
  Box,
  Typography,
  Paper,
  Chip,
  CircularProgress,
  Alert as MuiAlert,
  Table,
  TableHead,
  TableRow,
  TableCell,
  TableBody,
  TableContainer,
  TablePagination,
  FormControl,
  InputLabel,
  Select,
  MenuItem,
} from '@mui/material';
import { getIndicators, getIndicatorStats } from '../services/api';

type IndicatorItem = {
  id: string;
  type: string;
  value: string;
  description: string;
  severity: string | null;
  confidence: number;
  sources: string[];
  first_seen: string;
  last_seen: string;
};

type IndicatorStats = {
  total: number;
  by_type: Record<string, number>;
};

export default function Indicators() {
  const [items, setItems] = useState<IndicatorItem[]>([]);
  const [stats, setStats] = useState<IndicatorStats | null>(null);
  const [type, setType] = useState('');
  const [severity, setSeverity] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const [total, setTotal] = useState(0);
  const rowsPerPage = 25;

  useEffect(() => {
    setLoading(true);
    setError(null);

    Promise.all([
      getIndicators({
        type: type || undefined,
        severity: severity || undefined,
        limit: rowsPerPage,
        offset: page * rowsPerPage,
      }),
      getIndicatorStats(),
    ])
      .then(([indicatorData, statsData]) => {
        setItems(indicatorData.indicators ?? []);
        setTotal(indicatorData.total ?? 0);
        setStats(statsData);
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false));
  }, [type, severity, page]);

  return (
    <Box>
      <Typography variant="h4" fontWeight={700} gutterBottom>
        Indicators of Compromise
      </Typography>

      {stats && (
        <Paper sx={{ p: 2, mb: 2 }}>
          <Typography variant="caption" color="text.secondary">Collected IOCs</Typography>
          <Typography variant="h5" fontWeight={700} sx={{ mb: 1 }}>{stats.total}</Typography>
          <Box display="flex" gap={1} flexWrap="wrap">
            {Object.entries(stats.by_type).map(([indicatorType, count]) => (
              <Chip key={indicatorType} size="small" label={`${indicatorType}: ${count}`} variant="outlined" />
            ))}
          </Box>
        </Paper>
      )}

      <Box display="flex" gap={2} mb={2} flexWrap="wrap">
        <FormControl size="small" sx={{ minWidth: 180 }}>
          <InputLabel>Type</InputLabel>
          <Select
            value={type}
            label="Type"
            onChange={(e) => {
              setType(e.target.value);
              setPage(0);
            }}
          >
            <MenuItem value="">All</MenuItem>
            <MenuItem value="ipv4">IPv4</MenuItem>
            <MenuItem value="ipv6">IPv6</MenuItem>
            <MenuItem value="domain">Domain</MenuItem>
            <MenuItem value="url">URL</MenuItem>
            <MenuItem value="email">Email</MenuItem>
            <MenuItem value="file_hash_md5">MD5</MenuItem>
            <MenuItem value="file_hash_sha1">SHA1</MenuItem>
            <MenuItem value="file_hash_sha256">SHA256</MenuItem>
          </Select>
        </FormControl>

        <FormControl size="small" sx={{ minWidth: 160 }}>
          <InputLabel>Severity</InputLabel>
          <Select
            value={severity}
            label="Severity"
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(0);
            }}
          >
            <MenuItem value="">All</MenuItem>
            <MenuItem value="critical">Critical</MenuItem>
            <MenuItem value="high">High</MenuItem>
            <MenuItem value="medium">Medium</MenuItem>
            <MenuItem value="low">Low</MenuItem>
            <MenuItem value="info">Info</MenuItem>
          </Select>
        </FormControl>
      </Box>

      {error && <MuiAlert severity="error" sx={{ mb: 2 }}>{error}</MuiAlert>}

      <TableContainer component={Paper}>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Type</TableCell>
              <TableCell>Value</TableCell>
              <TableCell>Severity</TableCell>
              <TableCell>Confidence</TableCell>
              <TableCell>Sources</TableCell>
              <TableCell>Last Seen</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {loading ? (
              <TableRow>
                <TableCell colSpan={6} align="center"><CircularProgress size={24} /></TableCell>
              </TableRow>
            ) : items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} align="center">No indicators found</TableCell>
              </TableRow>
            ) : (
              items.map((item) => (
                <TableRow key={item.id} hover>
                  <TableCell><Chip size="small" label={item.type} variant="outlined" /></TableCell>
                  <TableCell sx={{ maxWidth: 400, wordBreak: 'break-all' }}>{item.value}</TableCell>
                  <TableCell>{item.severity ?? '-'}</TableCell>
                  <TableCell>{item.confidence}</TableCell>
                  <TableCell>{item.sources.join(', ') || '-'}</TableCell>
                  <TableCell>{new Date(item.last_seen).toLocaleString()}</TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <TablePagination
          component="div"
          count={total}
          page={page}
          onPageChange={(_, newPage) => setPage(newPage)}
          rowsPerPage={rowsPerPage}
          rowsPerPageOptions={[25]}
        />
      </TableContainer>
    </Box>
  );
}
