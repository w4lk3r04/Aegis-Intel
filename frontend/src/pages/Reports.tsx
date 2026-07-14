import React, { useEffect, useState } from 'react';
import {
  Box,
  Typography,
  Paper,
  Chip,
  Button,
  CircularProgress,
  Alert as MuiAlert,
  Grid,
  Divider,
} from '@mui/material';
import { AutoAwesome } from '@mui/icons-material';
import { getReports, generateReport } from '../services/api';

type ReportItem = {
  id: string;
  title: string;
  report_type: string;
  executive_summary: string | null;
  key_findings: string[];
  recommendations: string[];
  created_at: string;
  source: string;
};

export default function Reports() {
  const [items, setItems] = useState<ReportItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [generating, setGenerating] = useState(false);

  const loadReports = () => {
    setLoading(true);
    setError(null);
    getReports({ limit: 20, offset: 0 })
      .then((data) => setItems(data.reports ?? []))
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadReports();
  }, []);

  const handleGenerate = async (reportType: string) => {
    setGenerating(true);
    setError(null);
    try {
      await generateReport({ report_type: reportType });
      loadReports();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to generate report';
      setError(message);
      setGenerating(false);
    }
  };

  return (
    <Box>
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={2} flexWrap="wrap" gap={1}>
        <Typography variant="h4" fontWeight={700}>Threat Intelligence Reports</Typography>
        <Box display="flex" gap={1} flexWrap="wrap">
          <Button
            size="small"
            variant="outlined"
            startIcon={<AutoAwesome />}
            disabled={generating}
            onClick={() => handleGenerate('daily')}
          >
            Generate Daily
          </Button>
          <Button
            size="small"
            variant="outlined"
            startIcon={<AutoAwesome />}
            disabled={generating}
            onClick={() => handleGenerate('weekly')}
          >
            Generate Weekly
          </Button>
        </Box>
      </Box>

      {error && <MuiAlert severity="error" sx={{ mb: 2 }}>{error}</MuiAlert>}

      {loading ? (
        <Box display="flex" justifyContent="center" py={6}><CircularProgress /></Box>
      ) : items.length === 0 ? (
        <Paper sx={{ p: 3 }}><Typography color="text.secondary">No reports available yet.</Typography></Paper>
      ) : (
        <Grid container spacing={2}>
          {items.map((report) => (
            <Grid key={report.id} item xs={12} md={6}>
              <Paper sx={{ p: 2, height: '100%' }}>
                <Box display="flex" justifyContent="space-between" alignItems="center" mb={1}>
                  <Typography variant="h6" sx={{ fontSize: '1rem' }}>{report.title}</Typography>
                  <Chip size="small" label={report.report_type} color="primary" variant="outlined" />
                </Box>

                <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
                  {report.executive_summary || 'Automated report built from collected feed telemetry.'}
                </Typography>

                <Divider sx={{ my: 1.25 }} />
                <Typography variant="subtitle2" gutterBottom>Key Findings</Typography>
                <Box component="ul" sx={{ m: 0, pl: 2, color: 'text.secondary' }}>
                  {report.key_findings.slice(0, 3).map((finding, idx) => (
                    <li key={idx}><Typography variant="body2">{finding}</Typography></li>
                  ))}
                </Box>

                <Typography variant="caption" color="text.secondary" display="block" sx={{ mt: 1.5 }}>
                  Created: {new Date(report.created_at).toLocaleString()} · {report.source}
                </Typography>
              </Paper>
            </Grid>
          ))}
        </Grid>
      )}
    </Box>
  );
}
