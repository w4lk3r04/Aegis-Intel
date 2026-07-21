import { useEffect, useState, useCallback, useRef } from 'react';
import {
  Box, Typography, Chip, CircularProgress, Paper, IconButton, Tooltip, Grid, Alert as MuiAlert,
} from '@mui/material';
import { Refresh, Schedule, Warning, Security, BugReport, Dns, AutoAwesome } from '@mui/icons-material';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip as RechartTooltip, ResponsiveContainer,
} from 'recharts';

import ThreatGlobe from '../components/ThreatGlobe';
import GlobeLayerPanel, { LayerState } from '../components/GlobeLayerPanel';
import GeoSearchPanel from '../components/GeoSearchPanel';
import ThreatFeedSidebar from '../components/ThreatFeedSidebar';
import { getDashboardOverview, getThreatTimeline, getSeverityDistribution, getRecommendations, getGeoThreats, searchGeoThreats } from '../services/api';

const AUTO_REFRESH_MS = 300000;
const SEVERITY_COLORS: Record<string, string> = { critical: '#f44336', high: '#ff9800', medium: '#ffeb3b', low: '#4caf50', info: '#2196f3' };

export default function Dashboard() {
  const [overview, setOverview] = useState<any>(null);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [distribution, setDistribution] = useState<any[]>([]);
  const [recommendations, setRecs] = useState<any>(null);
  const [geoThreats, setGeoThreats] = useState<any[]>([]);
  const [arcs, setArcs] = useState<any[]>([]);
  const [feedItems, setFeedItems] = useState<any[]>([]);
  const [layers, setLayers] = useState<LayerState>({ zeroday: true, scam: true, defacement: true, seizure: true, actor: true, c2: true, arcs: true });
  const [searching, setSearching] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastRefreshed, setLastRefreshed] = useState<Date | null>(null);
  const [nextRefreshIn, setNextRefreshIn] = useState(AUTO_REFRESH_MS / 1000);
  const [viewMode, setViewMode] = useState<'globe' | 'classic'>('globe');
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const fetchAll = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    setError(null);
    try {
      const [ov, tl, dist, recs, geo] = await Promise.all([
        getDashboardOverview().catch(() => null),
        getThreatTimeline(30).catch(() => ({ timeline: [] })),
        getSeverityDistribution().catch(() => ({ distribution: [] })),
        getRecommendations().catch(() => null),
        getGeoThreats().catch(() => ({ threats: [], arcs: [], feed: [] })),
      ]);
      if (ov) setOverview(ov);
      setTimeline(tl.timeline ?? []);
      setDistribution((dist.distribution ?? []).map((d: any) => ({ name: d.severity, value: d.count, color: SEVERITY_COLORS[d.severity] ?? '#666' })));
      if (recs) setRecs(recs);
      if (geo) {
        setGeoThreats(geo.threats ?? []);
        setArcs(geo.arcs ?? []);
        setFeedItems(geo.feed ?? []);
      }
      setLastRefreshed(new Date());
      setNextRefreshIn(AUTO_REFRESH_MS / 1000);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAll(false);
    timerRef.current = setInterval(() => fetchAll(true), AUTO_REFRESH_MS);
    const countdown = setInterval(() => setNextRefreshIn(p => p <= 1 ? AUTO_REFRESH_MS / 1000 : p - 1), 1000);
    return () => { if (timerRef.current) clearInterval(timerRef.current); clearInterval(countdown); };
  }, [fetchAll]);

  const handleGeoSearch = async (query: string) => {
    setSearching(true);
    try {
      const res = await searchGeoThreats(query);
      return res.results ?? [];
    } finally { setSearching(false); }
  };

  const handleGeoLocate = (lat: number, lng: number) => {};

  const handlePointClick = (point: any) => {};

  const filteredThreats = geoThreats.filter(t => layers[t.type as keyof LayerState]);
  const filteredArcs = layers.arcs ? arcs : [];

  return (
    <Box sx={{ height: 'calc(100vh - 88px)', display: 'flex', flexDirection: 'column' }}>
      {/* Header */}
      <Box display="flex" alignItems="center" justifyContent="space-between" flexWrap="wrap" gap={1} sx={{ mb: 1 }}>
        <Box display="flex" alignItems="center" gap={1}>
          <Typography variant="h5" fontWeight="bold">Threat Intelligence Dashboard</Typography>
          <Chip size="small" label={viewMode === 'globe' ? '3D Globe' : 'Classic'} onClick={() => setViewMode(v => v === 'globe' ? 'classic' : 'globe')}
            sx={{ cursor: 'pointer', bgcolor: 'rgba(15,118,110,0.15)', color: '#0f766e', fontWeight: 'bold', fontSize: '0.65rem' }} />
          <Box display="flex" alignItems="center" gap={0.5}>
            <Schedule sx={{ fontSize: 12, color: 'text.secondary' }} />
            <Typography variant="caption" color="text.secondary">
              {lastRefreshed ? `Updated ${lastRefreshed.toLocaleTimeString()}` : 'Loading...'} · Auto-refresh {Math.floor(nextRefreshIn / 60)}:{(nextRefreshIn % 60).toString().padStart(2, '0')}
            </Typography>
          </Box>
        </Box>
        <Tooltip title="Refresh">
          <IconButton size="small" onClick={() => fetchAll(true)}><Refresh fontSize="small" /></IconButton>
        </Tooltip>
      </Box>

      {error && <MuiAlert severity="warning" sx={{ mb: 1, fontSize: '0.8rem' }}>{error}</MuiAlert>}

      {/* Main content */}
      <Box sx={{ flex: 1, display: 'flex', gap: 1, minHeight: 0 }}>
        {/* Left — Globe or Classic Charts */}
        <Box sx={{ flex: 1, position: 'relative', borderRadius: 2, overflow: 'hidden' }}>
          {loading && (
            <Box sx={{ position: 'absolute', inset: 0, display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 10, bgcolor: 'rgba(0,0,0,0.3)', borderRadius: 2 }}>
              <CircularProgress sx={{ color: '#0f766e' }} />
            </Box>
          )}

          {viewMode === 'globe' ? (
            <Box sx={{ height: '100%', borderRadius: 2, overflow: 'hidden', position: 'relative' }}>
              <ThreatGlobe threats={filteredThreats} arcs={filteredArcs} onPointClick={handlePointClick} />

              {/* Layer panel overlay — top-left */}
              <Box sx={{ position: 'absolute', top: 8, left: '50%', transform: 'translateX(-50%)', zIndex: 5, display: 'flex', gap: 1 }}>
                <GlobeLayerPanel layers={layers} onChange={setLayers} />
              </Box>

              {/* Geo search overlay — top-right */}
              <Box sx={{ position: 'absolute', top: 8, right: 60, zIndex: 5 }}>
                <GeoSearchPanel onSearch={handleGeoSearch} onLocate={handleGeoLocate} searching={searching} />
              </Box>

              {/* Stat cards overlay — bottom */}
              {overview && (
                <Box sx={{ position: 'absolute', bottom: 8, left: '50%', transform: 'translateX(-50%)', zIndex: 5, display: 'flex', gap: 1, flexWrap: 'wrap', justifyContent: 'center' }}>
                  {[
                    { label: 'Critical Alerts', value: overview.critical_alerts, icon: <Warning />, color: '#f44336' },
                    { label: 'Vulnerabilities', value: overview.total_vulnerabilities, icon: <Security />, color: '#ff9800' },
                    { label: 'IOCs', value: overview.total_indicators, icon: <BugReport />, color: '#2196f3' },
                    { label: 'KEV', value: overview.kev_count, icon: <Dns />, color: '#4caf50' },
                  ].map(stat => (
                    <Paper key={stat.label} sx={{ px: 1.5, py: 0.5, display: 'flex', alignItems: 'center', gap: 1, bgcolor: 'rgba(0,0,0,0.7)', backdropFilter: 'blur(4px)', color: '#fff' }}>
                      <Box sx={{ color: stat.color, fontSize: 20, display: 'flex' }}>{stat.icon}</Box>
                      <Box>
                        <Typography variant="caption" sx={{ opacity: 0.7, fontSize: '0.6rem' }}>{stat.label}</Typography>
                        <Typography variant="body2" fontWeight="bold">{stat.value?.toLocaleString() ?? '—'}</Typography>
                      </Box>
                    </Paper>
                  ))}
                </Box>
              )}
            </Box>
          ) : (
            /* Classic Chart View */
            <Box sx={{ height: '100%', overflow: 'auto', p: 1 }}>
              <Grid container spacing={2}>
                {overview && (
                  <Grid item xs={12}>
                    <Paper sx={{ p: 2 }}>
                      <Typography variant="h6" fontWeight="bold" gutterBottom>Alert Activity (30 Days)</Typography>
                      {timeline.length === 0 ? (
                        <Typography color="text.secondary" sx={{ py: 2, textAlign: 'center' }}>No data yet</Typography>
                      ) : (
                        <ResponsiveContainer width="100%" height={200}>
                          <BarChart data={timeline}>
                            <XAxis dataKey="date" tick={{ fontSize: 10 }} />
                            <YAxis allowDecimals={false} tick={{ fontSize: 10 }} />
                            <RechartTooltip />
                            <Bar dataKey="count" fill="#2196f3" radius={[4, 4, 0, 0]} />
                          </BarChart>
                        </ResponsiveContainer>
                      )}
                    </Paper>
                  </Grid>
                )}
                {/* Strategy recommendations when in classic mode */}
                {recommendations?.recommendations?.length > 0 && (
                  <Grid item xs={12}>
                    <Paper sx={{ p: 2 }}>
                      <Box display="flex" alignItems="center" gap={1} mb={1}>
                        <AutoAwesome sx={{ color: '#9c27b0' }} />
                        <Typography variant="h6" fontWeight="bold">Recommendations</Typography>
                      </Box>
                      {recommendations.recommendations.slice(0, 3).map((rec: any, i: number) => (
                        <Typography key={i} variant="body2" sx={{ mb: 0.5 }}>• <strong>{rec.title}</strong> — {rec.action}</Typography>
                      ))}
                    </Paper>
                  </Grid>
                )}
              </Grid>
            </Box>
          )}
        </Box>

        {/* Right — Feed Sidebar */}
        <Box sx={{ width: 280, flexShrink: 0, display: { xs: 'none', md: 'block' } }}>
          <ThreatFeedSidebar items={feedItems} />
        </Box>
      </Box>
    </Box>
  );
}
