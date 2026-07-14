import axios from 'axios';

const api = axios.create({
  baseURL: '/api/v1',
  headers: { 'Content-Type': 'application/json' },
});

// ── Dashboard ──────────────────────────────────────────────
export const getDashboardOverview = () =>
  api.get('/dashboard/overview').then(r => r.data);

export const getThreatTimeline = (days = 30) =>
  api.get('/dashboard/threat-timeline', { params: { days } }).then(r => r.data);

export const getSeverityDistribution = () =>
  api.get('/dashboard/severity-distribution').then(r => r.data);

export const getRecommendations = () =>
  api.get('/dashboard/recommendations').then(r => r.data);

export const triggerRecommendations = () =>
  api.post('/dashboard/recommendations/trigger').then(r => r.data);

export const generateThreatStrategy = (payload: {
  material?: string;
  focus?: string;
  limit?: number;
}) => api.post('/dashboard/strategy/generate', payload).then(r => r.data);

export const downloadStrategyReport = (payload: {
  material?: string;
  focus?: string;
  limit?: number;
}) => api.post('/dashboard/strategy/generate/download', payload, {
  responseType: 'blob',
}).then(r => {
  const url = window.URL.createObjectURL(new Blob([r.data], { type: 'text/markdown' }));
  const link = document.createElement('a');
  link.href = url;
  const date = new Date().toISOString().slice(0, 16).replace('T', '_').replace(':', '');
  link.setAttribute('download', `threat_report_${date}.md`);
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
});

// ── Alerts ─────────────────────────────────────────────────
export const getAlerts = (params?: {
  severity?: string;
  status?: string;
  limit?: number;
  offset?: number;
}) => api.get('/alerts/', { params }).then(r => r.data);

export const getAlertStats = () =>
  api.get('/alerts/stats/summary').then(r => r.data);

export const updateAlertStatus = (id: string, status: string) =>
  api.patch(`/alerts/${id}/status`, null, { params: { status } }).then(r => r.data);

// ── Vulnerabilities ────────────────────────────────────────
export const getVulnerabilities = (params?: {
  severity?: string;
  is_kev?: boolean;
  limit?: number;
  offset?: number;
}) => api.get('/vulnerabilities/', { params }).then(r => r.data);

export const getVulnerabilityStats = () =>
  api.get('/vulnerabilities/stats/summary').then(r => r.data);

export const getVulnerability = (cveId: string) =>
  api.get(`/vulnerabilities/${cveId}`).then(r => r.data);

// ── Indicators ─────────────────────────────────────────────
export const getIndicators = (params?: {
  type?: string;
  severity?: string;
  limit?: number;
  offset?: number;
}) => api.get('/indicators/', { params }).then(r => r.data);

export const getIndicatorStats = () =>
  api.get('/indicators/stats/summary').then(r => r.data);

// ── Threat Actors ──────────────────────────────────────────
export const getThreatActors = (params?: {
  limit?: number;
  offset?: number;
}) => api.get('/threat-actors/', { params }).then(r => r.data);

// ── Campaigns ──────────────────────────────────────────────
export const getCampaigns = (params?: {
  limit?: number;
  offset?: number;
}) => api.get('/campaigns/', { params }).then(r => r.data);

// ── Feeds ──────────────────────────────────────────────────
export const getFeeds = (params?: {
  limit?: number;
  offset?: number;
}) => api.get('/feeds/', { params }).then(r => r.data);

// ── Reports ────────────────────────────────────────────────
export const getReports = (params?: {
  report_type?: string;
  limit?: number;
  offset?: number;
}) => api.get('/reports/', { params }).then(r => r.data);

export const generateReport = (payload: {
  report_type: string;
  start_date?: string;
  end_date?: string;
}) => api.post('/reports/generate', null, { params: payload }).then(r => r.data);

export default api;
