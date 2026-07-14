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
} from '@mui/material';
import { getFeeds } from '../services/api';

type FeedItem = {
  id: string;
  name: string;
  status: string;
  last_collection: string | null;
  next_collection: string | null;
  vulnerability_count: number;
  alert_count: number;
  kev_count: number;
};

const STATUS_COLOR: Record<string, 'success' | 'warning' | 'default'> = {
  healthy: 'success',
  stale: 'warning',
  inactive: 'default',
};

export default function Feeds() {
  const [items, setItems] = useState<FeedItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setLoading(true);
    setError(null);
    getFeeds({ limit: 100, offset: 0 })
      .then((data) => setItems(data.feeds ?? []))
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  return (
    <Box>
      <Typography variant="h4" fontWeight={700} gutterBottom>
        Threat Intelligence Feeds
      </Typography>

      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Feed collection runs automatically every 24 hours via Celery Beat.
      </Typography>

      {error && <MuiAlert severity="error" sx={{ mb: 2 }}>{error}</MuiAlert>}

      <TableContainer component={Paper}>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Feed</TableCell>
              <TableCell>Status</TableCell>
              <TableCell>Vulnerabilities</TableCell>
              <TableCell>Alerts</TableCell>
              <TableCell>KEV</TableCell>
              <TableCell>Last Collection</TableCell>
              <TableCell>Next Collection</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {loading ? (
              <TableRow>
                <TableCell colSpan={7} align="center"><CircularProgress size={24} /></TableCell>
              </TableRow>
            ) : items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} align="center">No feed activity detected</TableCell>
              </TableRow>
            ) : (
              items.map((feed) => (
                <TableRow key={feed.id} hover>
                  <TableCell>{feed.name}</TableCell>
                  <TableCell>
                    <Chip
                      size="small"
                      label={feed.status}
                      color={STATUS_COLOR[feed.status] ?? 'default'}
                      variant="outlined"
                    />
                  </TableCell>
                  <TableCell>{feed.vulnerability_count}</TableCell>
                  <TableCell>{feed.alert_count}</TableCell>
                  <TableCell>{feed.kev_count}</TableCell>
                  <TableCell>
                    {feed.last_collection ? new Date(feed.last_collection).toLocaleString() : '-'}
                  </TableCell>
                  <TableCell>
                    {feed.next_collection ? new Date(feed.next_collection).toLocaleString() : '-'}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </TableContainer>
    </Box>
  );
}
