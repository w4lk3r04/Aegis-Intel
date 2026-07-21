import axios from 'axios';

/// <reference types="vite/client" />

const api = axios.create({
  baseURL: '/api/v1',
  timeout: 30000,
  headers: { 'Content-Type': 'application/json' },
});

api.interceptors.request.use(config => {
  const token = localStorage.getItem('tip_token');
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

api.interceptors.response.use(
  response => response,
  error => {
    if (error.response?.status === 401) {
      localStorage.removeItem('tip_token');
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);

// ── Dashboard ──────────────────────────────────────────────────────
export const getDashboardOverview = () => api.get('/dashboard/overview').then(r => r.data);
export const getThreatTimeline = (days = 30) => api.get(`/dashboard/threat-timeline?days=${days}`).then(r => r.data);
export const getSeverityDistribution = () => api.get('/dashboard/severity-distribution').then(r => r.data);
export const getRecommendations = () => api.get('/dashboard/recommendations').then(r => r.data);
export const triggerRecommendations = () => api.post('/dashboard/recommendations/trigger').then(r => r.data);
export const generateThreatStrategy = (data: any) => api.post('/dashboard/strategy/generate', data).then(r => r.data);
export const downloadStrategyReport = (data: any) => api.post('/dashboard/strategy/generate/download', data, { responseType: 'blob' }).then(r => {
  const url = window.URL.createObjectURL(new Blob([r.data]));
  const a = document.createElement('a'); a.href = url; a.download = 'threat_report.md'; a.click();
  window.URL.revokeObjectURL(url);
});

// ── Auth ────────────────────────────────────────────────────────────
export const login = (email: string, password: string) => api.post('/auth/login', { email, password }).then(r => r.data);
export const register = (data: any) => api.post('/auth/register', data).then(r => r.data);

// ── Alerts ──────────────────────────────────────────────────────────
export const getAlerts = (params?: any) => api.get('/alerts', { params }).then(r => r.data);
export const updateAlertStatus = (id: string, status: string) => api.patch(`/alerts/${id}/status`, { status }).then(r => r.data);

// ── Vulnerabilities ─────────────────────────────────────────────────
export const getVulnerabilities = (params?: any) => api.get('/vulnerabilities', { params }).then(r => r.data);
export const getVulnerabilityStats = () => api.get('/vulnerabilities/stats').then(r => r.data);

// ── Indicators ──────────────────────────────────────────────────────
export const getIndicators = (params?: any) => api.get('/indicators', { params }).then(r => r.data);
export const searchIndicators = (query: string) => api.post('/indicators/search', { query }).then(r => r.data);
export const getIndicatorStats = () => api.get('/indicators/stats').then(r => r.data);

// ── Threat Actors ───────────────────────────────────────────────────
export const getThreatActors = (params?: any) => api.get('/threat-actors', { params }).then(r => r.data);

// ── Campaigns ───────────────────────────────────────────────────────
export const getCampaigns = (params?: any) => api.get('/campaigns', { params }).then(r => r.data);

// ── Feeds ────────────────────────────────────────────────────────────
export const getFeeds = (params?: any) => api.get('/feeds', { params }).then(r => r.data);
export const triggerFeedCollection = () => api.post('/feeds/trigger').then(r => r.data);

// ── Reports ─────────────────────────────────────────────────────────
export const getReports = (params?: any) => api.get('/reports', { params }).then(r => r.data);
export const generateReport = (data: any) => api.post('/reports/generate', data).then(r => r.data);

// ── Geo / Globe ────────────────────────────────────────────────────
export const getGeoThreats = () => api.get('/geo/threats').then(r => r.data);
export const searchGeoThreats = (query: string) => api.get(`/geo/search?q=${encodeURIComponent(query)}`).then(r => r.data);

// ── Zero-Day ──────────────────────────────────────────────────────
export const getZeroDays = (params?: any) => api.get('/zerodays', { params }).then(r => r.data);

// ── Scam Networks ─────────────────────────────────────────────────
export const getScamNetworks = () => api.get('/scam-networks').then(r => r.data);
export const getScamNetworkGraph = (id: string) => api.get(`/scam-networks/${id}/graph`).then(r => r.data);

// ── Defacements ───────────────────────────────────────────────────
export const getDefacements = (params?: any) => api.get('/defacements', { params }).then(r => r.data);
export const getDefacementsByCountry = () => api.get('/defacements/by-country').then(r => r.data);

// ── Investigation / IoA ───────────────────────────────────────────
export const getInvestigationGraph = (iocId?: string) => api.get(`/investigation/graph${iocId ? `?ioc_id=${iocId}` : ''}`).then(r => r.data);
export const correlateIOC = (iocValue: string) => api.post('/investigation/correlate', { value: iocValue }).then(r => r.data);

export default api;
