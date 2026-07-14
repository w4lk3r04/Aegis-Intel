import React, { useEffect, useState } from 'react';
import {
  Box,
  Typography,
  Paper,
  Grid,
  Chip,
  MenuItem,
  Select,
  FormControl,
  InputLabel,
  CircularProgress,
  Alert as MuiAlert,
  Table,
  TableHead,
  TableRow,
  TableCell,
  TableBody,
  TableContainer,
  TablePagination,
} from '@mui/material';
import { getVulnerabilities, getVulnerabilityStats } from '../services/api';

type VulnerabilityItem = {
  id: string;
  cve_id: string;
  title: string;
  severity: string | null;
  cvss_score: number | null;
  is_kev: boolean;
  kev_date_added: string | null;
  published_date: string | null;
  relevance_score: number;
};

type VulnerabilityStats = {
  total: number;
  kev_count: number;
  by_severity: Record<string, number>;
};

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#b91c1c',
  HIGH: '#ea580c',
  MEDIUM: '#ca8a04',
  LOW: '#15803d',
  INFO: '#2563eb',
};

export default function Vulnerabilities() {
  const [items, setItems] = useState<VulnerabilityItem[]>([]);
  const [stats, setStats] = useState<VulnerabilityStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [severity, setSeverity] = useState('');
  const [isKev, setIsKev] = useState('');
  const [page, setPage] = useState(0);
  const [total, setTotal] = useState(0);
  const rowsPerPage = 25;

  useEffect(() => {
    setLoading(true);
    setError(null);

    Promise.all([
      getVulnerabilities({
        severity: severity || undefined,
        is_kev: isKev === '' ? undefined : isKev === 'true',
        limit: rowsPerPage,
        offset: page * rowsPerPage,
      }),
      getVulnerabilityStats(),
    ])
      .then(([vulnData, statData]) => {
        setItems(vulnData.vulnerabilities ?? []);
        setTotal(vulnData.total ?? 0);
        setStats(statData);
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false));
  }, [severity, isKev, page]);

  return (
    <Box>
      <Typography variant="h4" fontWeight={700} gutterBottom>
        Vulnerabilities
      </Typography>

      {stats && (
        <Grid container spacing={2} sx={{ mb: 2 }}>
          <Grid item xs={12} sm={6} md={3}>
            <Paper sx={{ p: 2 }}>
              <Typography variant="caption" color="text.secondary">Total</Typography>
              <Typography variant="h5" fontWeight={700}>{stats.total}</Typography>
            </Paper>
          </Grid>
          <Grid item xs={12} sm={6} md={3}>
            <Paper sx={{ p: 2 }}>
              <Typography variant="caption" color="text.secondary">CISA KEV</Typography>
              <Typography variant="h5" fontWeight={700}>{stats.kev_count}</Typography>
            </Paper>
          </Grid>
          <Grid item xs={12} md={6}>
            <Paper sx={{ p: 2, display: 'flex', gap: 1, flexWrap: 'wrap' }}>
              {Object.entries(stats.by_severity).map(([level, count]) => (
                <Chip
                  key={level}
                  label={`${level}: ${count}`}
                  sx={{
                    bgcolor: SEVERITY_COLORS[level] ?? '#334155',
                    color: '#fff',
                    fontWeight: 600,
                  }}
                />
              ))}
            </Paper>
          </Grid>
        </Grid>
      )}

      <Box display="flex" gap={2} mb={2} flexWrap="wrap">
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
            <MenuItem value="CRITICAL">Critical</MenuItem>
            <MenuItem value="HIGH">High</MenuItem>
            <MenuItem value="MEDIUM">Medium</MenuItem>
            <MenuItem value="LOW">Low</MenuItem>
          </Select>
        </FormControl>

        <FormControl size="small" sx={{ minWidth: 140 }}>
          <InputLabel>KEV</InputLabel>
          <Select
            value={isKev}
            label="KEV"
            onChange={(e) => {
              setIsKev(e.target.value);
              setPage(0);
            }}
          >
            <MenuItem value="">All</MenuItem>
            <MenuItem value="true">KEV Only</MenuItem>
            <MenuItem value="false">Non-KEV</MenuItem>
          </Select>
        </FormControl>
      </Box>

      {error && <MuiAlert severity="error" sx={{ mb: 2 }}>{error}</MuiAlert>}

      <TableContainer component={Paper}>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>CVE</TableCell>
              <TableCell>Title</TableCell>
              <TableCell>Severity</TableCell>
              <TableCell>CVSS</TableCell>
              <TableCell>KEV</TableCell>
              <TableCell>Relevance</TableCell>
              <TableCell>Published</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {loading ? (
              <TableRow>
                <TableCell colSpan={7} align="center"><CircularProgress size={24} /></TableCell>
              </TableRow>
            ) : items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} align="center">No vulnerabilities found</TableCell>
              </TableRow>
            ) : (
              items.map((item) => (
                <TableRow key={item.id} hover>
                  <TableCell>{item.cve_id}</TableCell>
                  <TableCell sx={{ maxWidth: 420 }}>{item.title}</TableCell>
                  <TableCell>
                    <Chip
                      size="small"
                      label={(item.severity ?? 'unknown').toUpperCase()}
                      sx={{
                        bgcolor: SEVERITY_COLORS[item.severity ?? ''] ?? '#334155',
                        color: '#fff',
                        fontWeight: 600,
                      }}
                    />
                  </TableCell>
                  <TableCell>{item.cvss_score ?? '-'}</TableCell>
                  <TableCell>
                    {item.is_kev ? <Chip size="small" color="error" label="Yes" /> : 'No'}
                  </TableCell>
                  <TableCell>{item.relevance_score}</TableCell>
                  <TableCell>
                    {item.published_date ? new Date(item.published_date).toLocaleDateString() : '-'}
                  </TableCell>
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
