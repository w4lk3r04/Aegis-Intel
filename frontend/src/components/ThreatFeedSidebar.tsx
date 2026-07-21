import React, { useState } from 'react';
import { Box, Typography, Paper, Chip, Divider, List, ListItem, ListItemText, Collapse } from '@mui/material';
import { ExpandMore, ExpandLess, Warning, NewReleases, Security, BugReport, GppBad } from '@mui/icons-material';

interface FeedItem {
  id: string;
  type: 'zeroday' | 'defacement' | 'scam' | 'seizure' | 'alert';
  title: string;
  timestamp: string;
  severity?: string;
  region?: string;
  details?: string;
}

interface Props {
  items?: FeedItem[];
  maxItems?: number;
}

const TYPE_CONFIG = {
  zeroday: { icon: <NewReleases sx={{ fontSize: 14, color: '#f44336' }} />, label: 'Zero-Day', color: '#f44336' },
  defacement: { icon: <GppBad sx={{ fontSize: 14, color: '#9c27b0' }} />, label: 'Defacement', color: '#9c27b0' },
  scam: { icon: <BugReport sx={{ fontSize: 14, color: '#ff9800' }} />, label: 'Scam', color: '#ff9800' },
  seizure: { icon: <Security sx={{ fontSize: 14, color: '#e91e63' }} />, label: 'Seizure', color: '#e91e63' },
  alert: { icon: <Warning sx={{ fontSize: 14, color: '#f44336' }} />, label: 'Alert', color: '#f44336' },
};

export default function ThreatFeedSidebar({ items = [], maxItems = 50 }: Props) {
  const [expanded, setExpanded] = useState<string | null>(null);
  const display = items.slice(0, maxItems);

  return (
    <Paper sx={{ bgcolor: 'rgba(0,0,0,0.75)', backdropFilter: 'blur(8px)', color: '#fff', height: '100%', display: 'flex', flexDirection: 'column' }}>
      <Box sx={{ p: 1.5, pb: 0 }}>
        <Typography variant="caption" fontWeight="bold" sx={{ opacity: 0.7, letterSpacing: '0.05em' }}>
          LIVE THREAT FEED
        </Typography>
        <Chip size="small" label={`${display.length} events`} sx={{ ml: 1, fontSize: '0.6rem', bgcolor: 'rgba(255,255,255,0.1)', color: '#fff' }} />
      </Box>
      <Divider sx={{ my: 1, borderColor: 'rgba(255,255,255,0.1)' }} />
      <Box sx={{ flex: 1, overflowY: 'auto' }}>
        <List dense disablePadding>
          {display.map(item => {
            const cfg = TYPE_CONFIG[item.type];
            const isExpanded = expanded === item.id;
            return (
              <React.Fragment key={item.id}>
                <ListItem sx={{ px: 1.5, py: 0.5, cursor: 'pointer', '&:hover': { bgcolor: 'rgba(255,255,255,0.05)' } }}
                  onClick={() => setExpanded(isExpanded ? null : item.id)}>
                  {cfg?.icon}
                  <ListItemText
                    primary={
                      <Box display="flex" alignItems="center" gap={0.5} flexWrap="wrap">
                        <Chip size="small" label={cfg?.label} sx={{ fontSize: '0.55rem', bgcolor: cfg?.color, color: '#fff', height: 18 }} />
                        <Typography variant="caption" fontWeight="medium" noWrap sx={{ maxWidth: 140 }}>{item.title}</Typography>
                      </Box>
                    }
                    secondary={
                      <Box display="flex" alignItems="center" gap={0.5}>
                        <Typography variant="caption" sx={{ opacity: 0.5, fontSize: '0.6rem' }}>{item.timestamp}</Typography>
                        {item.region && <Typography variant="caption" sx={{ opacity: 0.4, fontSize: '0.6rem' }}>• {item.region}</Typography>}
                      </Box>
                    }
                    sx={{ my: 0, ml: 0.5 }}
                  />
                  {isExpanded ? <ExpandLess sx={{ fontSize: 14, opacity: 0.5 }} /> : <ExpandMore sx={{ fontSize: 14, opacity: 0.5 }} />}
                </ListItem>
                <Collapse in={isExpanded}>
                  <Box sx={{ px: 3, pb: 1 }}>
                    <Typography variant="caption" sx={{ opacity: 0.7 }}>{item.details || 'No additional details'}</Typography>
                  </Box>
                </Collapse>
                <Divider sx={{ borderColor: 'rgba(255,255,255,0.05)' }} />
              </React.Fragment>
            );
          })}
        </List>
      </Box>
    </Paper>
  );
}
