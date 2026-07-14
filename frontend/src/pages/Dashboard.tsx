import React, { useEffect, useState, useCallback, useRef } from 'react';
import {
  Grid, Paper, Typography, Box, Chip, CircularProgress,
  List, ListItem, ListItemText, Divider, Alert as MuiAlert,
  IconButton, Tooltip, Button, Collapse, TextField, MenuItem,
} from '@mui/material';
import {
  Warning, Security, BugReport, Dns, Refresh, ExpandMore,
  ExpandLess, AutoAwesome, Schedule, Download,
} from '@mui/icons-material';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip as RechartTooltip,
  ResponsiveContainer, PieChart, Pie, Cell,
} from 'recharts';
import {
  getDashboardOverview, getThreatTimeline, getSeverityDistribution,
  getRecommendations, triggerRecommendations, generateThreatStrategy,
  downloadStrategyReport,
} from '../services/api';

// ── Constants ────────────────────────────────────────────────────────────────
const AUTO_REFRESH_MS = 5 * 60 * 1000; // 5 minutes

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#f44336',
  high:     '#ff9800',
  medium:   '#ffeb3b',
  low:      '#4caf50',
  info:     '#2196f3',
};

const CATEGORY_COLORS: Record<string, string> = {
  Patching:          '#f44336',
  Detection:         '#2196f3',
  Hardening:         '#ff9800',
  Awareness:         '#9c27b0',
  'Incident Response': '#00bcd4',
};

const FOCUS_OPTIONS = [
  { value: 'threat intelligence strategy', label: 'Threat intelligence strategy' },
  { value: 'incident response workflow', label: 'Incident response workflow' },
  { value: 'detection and hunting plan', label: 'Detection and hunting plan' },
  { value: 'patch prioritization workflow', label: 'Patch prioritization workflow' },
];

// ── Sub-components ────────────────────────────────────────────────────────────
const StatCard = ({
  title, value, icon, color, subtitle,
}: { title: string; value: number | string; icon: React.ReactNode; color: string; subtitle?: string }) => (
  <Paper sx={{ p: 3, display: 'flex', alignItems: 'center', height: '100%' }}>
    <Box sx={{ flexGrow: 1 }}>
      <Typography color="textSecondary" variant="subtitle2" gutterBottom>
        {title}
      </Typography>
      <Typography variant="h4" fontWeight="bold">
        {typeof value === 'number' ? value.toLocaleString() : value}
      </Typography>
      {subtitle && (
        <Typography variant="caption" color="textSecondary">{subtitle}</Typography>
      )}
    </Box>
    <Box sx={{ color, fontSize: 48, opacity: 0.8 }}>{icon}</Box>
  </Paper>
);

const SeverityChip = ({ severity }: { severity: string }) => (
  <Chip
    label={severity.toUpperCase()}
    size="small"
    sx={{
      bgcolor: SEVERITY_COLORS[severity] ?? '#666',
      color: severity === 'medium' ? '#000' : '#fff',
      fontWeight: 'bold',
      fontSize: '0.65rem',
    }}
  />
);

const RecommendationCard = ({ rec }: { rec: any }) => {
  const [open, setOpen] = useState(false);
  const catColor = CATEGORY_COLORS[rec.category] ?? '#666';
  return (
    <Paper variant="outlined" sx={{ mb: 1, borderLeft: `4px solid ${catColor}` }}>
      <ListItem
        sx={{ cursor: 'pointer', py: 1 }}
        onClick={() => setOpen(o => !o)}
        secondaryAction={
          <IconButton size="small">{open ? <ExpandLess /> : <ExpandMore />}</IconButton>
        }
      >
        <ListItemText
          primary={
            <Box display="flex" alignItems="center" gap={1}>
              <Chip label={`P${rec.priority}`} size="small"
                sx={{ bgcolor: catColor, color: '#fff', fontWeight: 'bold', minWidth: 30 }} />
              <Chip label={rec.category} size="small" variant="outlined"
                sx={{ borderColor: catColor, color: catColor, fontSize: '0.65rem' }} />
              <Typography variant="body2" fontWeight="medium">{rec.title}</Typography>
            </Box>
          }
        />
      </ListItem>
      <Collapse in={open}>
        <Box px={2} pb={2}>
          <Typography variant="body2" gutterBottom>{rec.action}</Typography>
          <Typography variant="caption" color="textSecondary">
            <strong>Why: </strong>{rec.rationale}
          </Typography>
        </Box>
      </Collapse>
    </Paper>
  );
};

// ── Main Dashboard ────────────────────────────────────────────────────────────
export default function Dashboard() {
  const [overview, setOverview]         = useState<any>(null);
  const [timeline, setTimeline]         = useState<any[]>([]);
  const [distribution, setDistribution] = useState<any[]>([]);
  const [recommendations, setRecs]      = useState<any>(null);
  const [strategyMaterial, setStrategyMaterial] = useState('Paste a feed, brief, IOC list, or incident note here. Example: CVE-2026-XXXX affecting internet-facing VPN appliances with signs of exploitation in the wild.');
  const [strategyFocus, setStrategyFocus] = useState('threat intelligence strategy');
  const [strategyLimit, setStrategyLimit] = useState(5);
  const [strategyResult, setStrategyResult] = useState<any>(null);
  const [strategyLoading, setStrategyLoading] = useState(false);
  const [strategyError, setStrategyError] = useState<string | null>(null);
  const [strategyLatencyMs, setStrategyLatencyMs] = useState<number | null>(null);
  const [loading, setLoading]           = useState(true);
  const [refreshing, setRefreshing]     = useState(false);
  const [triggeringRecs, setTriggeringRecs] = useState(false);
  const [error, setError]               = useState<string | null>(null);
  const [lastRefreshed, setLastRefreshed] = useState<Date | null>(null);
  const [nextRefreshIn, setNextRefreshIn] = useState(AUTO_REFRESH_MS / 1000);
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const countdownRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const fetchAll = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    else setRefreshing(true);
    setError(null);
    try {
      const [ov, tl, dist, recs] = await Promise.all([
        getDashboardOverview(),
        getThreatTimeline(30),
        getSeverityDistribution(),
        getRecommendations(),
      ]);
      setOverview(ov);
      setTimeline(tl.timeline ?? []);
      setDistribution(
        (dist.distribution ?? []).map((d: any) => ({
          name: d.severity,
          value: d.count,
          color: SEVERITY_COLORS[d.severity] ?? '#666',
        }))
      );
      setRecs(recs);
      setLastRefreshed(new Date());
      setNextRefreshIn(AUTO_REFRESH_MS / 1000);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  // Initial load + auto-refresh timer
  useEffect(() => {
    fetchAll(false);

    timerRef.current = setInterval(() => fetchAll(true), AUTO_REFRESH_MS);

    countdownRef.current = setInterval(() => {
      setNextRefreshIn(prev => (prev <= 1 ? AUTO_REFRESH_MS / 1000 : prev - 1));
    }, 1000);

    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
      if (countdownRef.current) clearInterval(countdownRef.current);
    };
  }, [fetchAll]);

  const handleManualRefresh = () => {
    if (timerRef.current) clearInterval(timerRef.current);
    if (countdownRef.current) clearInterval(countdownRef.current);
    fetchAll(true);
    timerRef.current = setInterval(() => fetchAll(true), AUTO_REFRESH_MS);
    countdownRef.current = setInterval(() => {
      setNextRefreshIn(prev => (prev <= 1 ? AUTO_REFRESH_MS / 1000 : prev - 1));
    }, 1000);
  };

  const handleTriggerRecs = async () => {
    setTriggeringRecs(true);
    try {
      await triggerRecommendations();
      // Poll for updated recs after a short delay
      setTimeout(async () => {
        const recs = await getRecommendations();
        setRecs(recs);
        setTriggeringRecs(false);
      }, 3000);
    } catch {
      setTriggeringRecs(false);
    }
  };

  const handleGenerateStrategy = async () => {
    setStrategyLoading(true);
    setStrategyError(null);
    setStrategyResult(null);
    const startedAt = performance.now();
    try {
      const result = await generateThreatStrategy({
        material: strategyMaterial,
        focus: strategyFocus,
        limit: strategyLimit,
      });
      setStrategyResult(result);
      setStrategyLatencyMs(Math.round(performance.now() - startedAt));
    } catch (err: any) {
      setStrategyError(err?.response?.data?.detail ?? err.message ?? 'Strategy generation failed');
      setStrategyLatencyMs(Math.round(performance.now() - startedAt));
    } finally {
      setStrategyLoading(false);
    }
  };

  const formatCountdown = (secs: number) => {
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${m}:${String(s).padStart(2, '0')}`;
  };

  if (loading) {
    return (
      <Box display="flex" justifyContent="center" alignItems="center" minHeight="60vh">
        <CircularProgress />
      </Box>
    );
  }

  return (
    <Box>
      {/* Header */}
      <Box display="flex" alignItems="center" justifyContent="space-between" mb={1} flexWrap="wrap" gap={1}>
        <Box>
          <Typography variant="h4" fontWeight="bold">Threat Intelligence Dashboard</Typography>
          <Box display="flex" alignItems="center" gap={1} mt={0.5}>
            <Schedule fontSize="small" sx={{ color: 'text.secondary', fontSize: 14 }} />
            <Typography variant="caption" color="textSecondary">
              {lastRefreshed
                ? `Last updated: ${lastRefreshed.toLocaleTimeString()}`
                : 'Loading...'}
            </Typography>
            <Typography variant="caption" color="textSecondary">
              · Auto-refresh in {formatCountdown(nextRefreshIn)}
            </Typography>
          </Box>
        </Box>
        <Tooltip title="Refresh now">
          <IconButton onClick={handleManualRefresh} disabled={refreshing}>
            <Refresh sx={{ animation: refreshing ? 'spin 1s linear infinite' : 'none',
              '@keyframes spin': { from: { transform: 'rotate(0deg)' }, to: { transform: 'rotate(360deg)' } } }} />
          </IconButton>
        </Tooltip>
      </Box>

      {error && <MuiAlert severity="warning" sx={{ mb: 2 }}>Could not refresh: {error}</MuiAlert>}

      {/* Stat Cards */}
      <Grid container spacing={3}>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard title="Critical Alerts" value={overview?.critical_alerts ?? 0}
            icon={<Warning />} color={SEVERITY_COLORS.critical}
            subtitle={`${overview?.total_alerts ?? 0} total alerts`} />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard title="Vulnerabilities" value={overview?.total_vulnerabilities ?? 0}
            icon={<Security />} color={SEVERITY_COLORS.high}
            subtitle={`${overview?.kev_count ?? 0} in CISA KEV`} />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard title="Indicators (IOCs)" value={overview?.total_indicators ?? 0}
            icon={<BugReport />} color="#2196f3" />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <StatCard title="High Alerts" value={overview?.high_alerts ?? 0}
            icon={<Dns />} color={SEVERITY_COLORS.medium} subtitle="Needs attention" />
        </Grid>
      </Grid>

      {/* Charts */}
      <Grid container spacing={3} sx={{ mt: 1 }}>
        <Grid item xs={12} md={8}>
          <Paper sx={{ p: 3 }}>
            <Typography variant="h6" fontWeight="bold" gutterBottom>
              Alert Activity (Last 30 Days)
            </Typography>
            {timeline.length === 0 ? (
              <Typography color="textSecondary" sx={{ py: 4, textAlign: 'center' }}>
                No alert activity recorded yet
              </Typography>
            ) : (
              <ResponsiveContainer width="100%" height={220}>
                <BarChart data={timeline}>
                  <XAxis dataKey="date" tick={{ fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                  <RechartTooltip />
                  <Bar dataKey="count" fill="#2196f3" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </Paper>
        </Grid>

        <Grid item xs={12} md={4}>
          <Paper sx={{ p: 3, height: '100%' }}>
            <Typography variant="h6" fontWeight="bold" gutterBottom>
              Alert Distribution
            </Typography>
            {distribution.length === 0 ? (
              <Typography color="textSecondary" sx={{ py: 4, textAlign: 'center' }}>
                No alerts yet
              </Typography>
            ) : (
              <ResponsiveContainer width="100%" height={220}>
                <PieChart>
                  <Pie data={distribution} dataKey="value" nameKey="name"
                    cx="50%" cy="50%" outerRadius={80}
                    label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}>
                    {distribution.map((entry, i) => <Cell key={i} fill={entry.color} />)}
                  </Pie>
                  <RechartTooltip />
                </PieChart>
              </ResponsiveContainer>
            )}
          </Paper>
        </Grid>
      </Grid>

      {/* Strategy Recommendations */}
      <Grid container spacing={3} sx={{ mt: 1 }}>
        <Grid item xs={12} md={7}>
          <Paper sx={{ p: 3 }}>
            <Box display="flex" alignItems="center" justifyContent="space-between" mb={1}>
              <Box display="flex" alignItems="center" gap={1}>
                <AutoAwesome sx={{ color: '#9c27b0' }} />
                <Typography variant="h6" fontWeight="bold">AI Strategy Recommendations</Typography>
              </Box>
              <Box display="flex" alignItems="center" gap={1}>
                {recommendations?.generated_at && (
                  <Typography variant="caption" color="textSecondary">
                    Generated: {new Date(recommendations.generated_at).toLocaleString()}
                  </Typography>
                )}
                <Tooltip title="Re-run analysis">
                  <Button size="small" variant="outlined" onClick={handleTriggerRecs}
                    disabled={triggeringRecs} startIcon={triggeringRecs ? <CircularProgress size={14} /> : <AutoAwesome />}>
                    {triggeringRecs ? 'Analysing...' : 'Refresh'}
                  </Button>
                </Tooltip>
              </Box>
            </Box>

            {!recommendations?.recommendations?.length ? (
              <Box textAlign="center" py={3}>
                <Typography color="textSecondary" gutterBottom>
                  No recommendations yet. Run a feed collection or click Refresh to generate.
                </Typography>
                <Button variant="outlined" onClick={handleTriggerRecs} disabled={triggeringRecs}
                  startIcon={<AutoAwesome />}>
                  Generate Recommendations
                </Button>
              </Box>
            ) : (
              <List disablePadding>
                {recommendations.recommendations.map((rec: any, i: number) => (
                  <RecommendationCard key={i} rec={rec} />
                ))}
              </List>
            )}
          </Paper>
        </Grid>

        {/* Recent Threats */}
        <Grid item xs={12} md={5}>
          <Paper sx={{ p: 3, height: '100%' }}>
            <Typography variant="h6" fontWeight="bold" gutterBottom>
              Recent Critical & High Threats
            </Typography>
            {!overview?.recent_threats?.length ? (
              <Typography color="textSecondary">No recent threats detected</Typography>
            ) : (
              <List disablePadding>
                {overview.recent_threats.map((threat: any, i: number) => (
                  <React.Fragment key={threat.id}>
                    {i > 0 && <Divider />}
                    <ListItem sx={{ px: 0 }}>
                      <ListItemText
                        primary={
                          <Box display="flex" alignItems="center" gap={1} flexWrap="wrap">
                            <SeverityChip severity={threat.severity} />
                            <Typography variant="body2" fontWeight="medium">
                              {threat.title}
                            </Typography>
                          </Box>
                        }
                        secondary={new Date(threat.created_at).toLocaleString()}
                      />
                      <Chip label={threat.status.replace('_', ' ')} size="small"
                        variant="outlined" sx={{ textTransform: 'capitalize', ml: 1 }} />
                    </ListItem>
                  </React.Fragment>
                ))}
              </List>
            )}
          </Paper>
        </Grid>
      </Grid>

      {/* Strategy Builder */}
      <Grid container spacing={3} sx={{ mt: 1 }}>
        <Grid item xs={12} md={5}>
          <Paper sx={{ p: 3, height: '100%' }}>
            <Box display="flex" alignItems="center" gap={1} mb={1}>
              <AutoAwesome sx={{ color: '#0f766e' }} />
              <Typography variant="h6" fontWeight="bold">
                Threat Strategy Builder
              </Typography>
            </Box>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
              Paste a feed, incident brief, IOC set, or threat note. The system will retrieve supporting
              intelligence and generate an operational workflow immediately.
            </Typography>

            <TextField
              select
              fullWidth
              size="small"
              label="Focus"
              value={strategyFocus}
              onChange={(e) => setStrategyFocus(e.target.value)}
              sx={{ mb: 2 }}
            >
              {FOCUS_OPTIONS.map((option) => (
                <MenuItem key={option.value} value={option.value}>
                  {option.label}
                </MenuItem>
              ))}
            </TextField>

            <TextField
              fullWidth
              multiline
              minRows={10}
              label="Material"
              value={strategyMaterial}
              onChange={(e) => setStrategyMaterial(e.target.value)}
              placeholder="Paste raw feed content, threat brief, indicators, or notes here"
              sx={{ mb: 2 }}
            />

            <Box display="flex" gap={2} alignItems="center" flexWrap="wrap">
              <TextField
                select
                size="small"
                label="Evidence limit"
                value={strategyLimit}
                onChange={(e) => setStrategyLimit(Number(e.target.value))}
                sx={{ width: 150 }}
              >
                {[3, 5, 7, 10].map((value) => (
                  <MenuItem key={value} value={value}>
                    {value}
                  </MenuItem>
                ))}
              </TextField>

              <Button
                variant="contained"
                onClick={handleGenerateStrategy}
                disabled={strategyLoading || !strategyMaterial.trim()}
                startIcon={strategyLoading ? <CircularProgress size={16} /> : <AutoAwesome />}
              >
                {strategyLoading ? 'Generating...' : 'Generate workflow'}
              </Button>
            </Box>

            <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 2 }}>
              Efficiency test signal: latency, evidence count, and analyst acceptance of the returned steps.
            </Typography>

            {strategyError && (
              <MuiAlert severity="error" sx={{ mt: 2 }}>
                {strategyError}
              </MuiAlert>
            )}
          </Paper>
        </Grid>

        <Grid item xs={12} md={7}>
          <Paper sx={{ p: 3, height: '100%' }}>
            <Box display="flex" alignItems="center" justifyContent="space-between" flexWrap="wrap" gap={1} mb={1}>
              <Box>
                <Typography variant="h6" fontWeight="bold">
                  Generated Threat Report
                </Typography>
                <Typography variant="body2" color="text.secondary">
                  {strategyLatencyMs !== null
                    ? `Response time: ${strategyLatencyMs} ms`
                    : 'No generation run yet'}
                </Typography>
              </Box>
              <Box display="flex" gap={1} alignItems="center">
                {strategyResult?.strategy?.confidence !== undefined && (
                  <Chip
                    label={`Confidence ${strategyResult.strategy.confidence}%`}
                    size="small"
                    color={strategyResult.strategy.confidence >= 70 ? 'success' : 'warning'}
                    variant="outlined"
                  />
                )}
                {strategyResult?.markdown_report && (
                  <Tooltip title="Download as Markdown">
                    <Button
                      size="small"
                      variant="outlined"
                      startIcon={<Download />}
                      onClick={() => downloadStrategyReport({
                        material: strategyMaterial,
                        focus: strategyFocus,
                        limit: strategyLimit,
                      })}
                    >
                      Download .md
                    </Button>
                  </Tooltip>
                )}
              </Box>
            </Box>

            {!strategyResult ? (
              <Typography color="text.secondary" sx={{ py: 4, textAlign: 'center' }}>
                Submit material to generate a workflow, mitigation plan, and detection ideas.
              </Typography>
            ) : strategyResult.markdown_report ? (
              /* Render the Markdown report as pre-formatted text */
              <Box
                component="pre"
                sx={{
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-word',
                  fontFamily: 'monospace',
                  fontSize: '0.78rem',
                  lineHeight: 1.6,
                  bgcolor: 'background.default',
                  p: 2,
                  borderRadius: 1,
                  maxHeight: 600,
                  overflowY: 'auto',
                  border: '1px solid',
                  borderColor: 'divider',
                }}
              >
                {strategyResult.markdown_report}
              </Box>
            ) : (
              /* Fallback: structured display when no markdown */
              <Box>
                <Typography variant="subtitle1" fontWeight="bold" gutterBottom>
                  {strategyResult.strategy?.strategy_title ?? 'Threat Intelligence Strategy'}
                </Typography>
                <Typography variant="body2" sx={{ mb: 2 }}>
                  {strategyResult.strategy?.executive_summary ?? 'No summary returned.'}
                </Typography>
                <Typography variant="subtitle2" fontWeight="bold" gutterBottom>Priority Actions</Typography>
                <List dense sx={{ mb: 2 }}>
                  {(strategyResult.strategy?.priority_actions ?? []).map((item: string, index: number) => (
                    <ListItem key={index} sx={{ py: 0.25 }}>
                      <ListItemText primary={`${index + 1}. ${item}`} />
                    </ListItem>
                  ))}
                </List>
              </Box>
            )}
          </Paper>
        </Grid>
      </Grid>
    </Box>
  );
}
