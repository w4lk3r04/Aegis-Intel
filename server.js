const http = require('http');
const fs = require('fs');
const path = require('path');

const FRONTEND_DIST = path.join(__dirname, 'frontend', 'dist');
const PORT = process.env.PORT || 3000;

const MIME_TYPES = {
  '.html': 'text/html',
  '.js': 'application/javascript',
  '.css': 'text/css',
  '.json': 'application/json',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

// ── Sample Geo Data ──────────────────────────────────────────────────
const COUNTRY_COORDS = {
  US: [37.09, -95.71], CN: [35.86, 104.19], RU: [61.52, 105.32],
  KP: [40.34, 127.51], IR: [32.43, 53.69], NG: [9.08, 8.68],
  KE: [-0.02, 37.91], RW: [-1.94, 29.87], ZA: [-30.56, 22.94],
  UA: [48.38, 31.17], DE: [51.17, 10.45], GB: [55.38, -3.44],
  IN: [20.59, 78.96], BR: [-14.24, -51.93], IL: [31.05, 34.85],
  FR: [46.6, 1.89], VN: [14.05, 108.28], RO: [45.94, 24.97],
  NL: [52.13, 5.29], HK: [22.32, 114.17], AU: [-25.27, 133.78],
};

function rng(min, max) { return Math.random() * (max - min) + min; }

function pointNear(code, spread = 5) {
  const base = COUNTRY_COORDS[code] || [0, 0];
  return [Number((base[0] + rng(-spread, spread)).toFixed(4)), Number((base[1] + rng(-spread, spread)).toFixed(4))];
}

const ACTORS = [
  { name: 'APT41 (Winnti)', cc: 'CN', motivation: 'Cyber espionage, financial theft' },
  { name: 'APT29 (Cozy Bear)', cc: 'RU', motivation: 'Cyber espionage' },
  { name: 'Lazarus Group', cc: 'KP', motivation: 'Financial sabotage' },
  { name: 'Cobalt Dickens', cc: 'IR', motivation: 'Ransomware, sabotage' },
  { name: 'Silent Librarian', cc: 'IR', motivation: 'Cyber espionage' },
  { name: 'Scattered Spider', cc: 'US', motivation: 'Social engineering' },
  { name: 'GOLD SOUTHFIELD', cc: 'NG', motivation: 'BEC, romance scams' },
  { name: 'Muddled Libra', cc: 'NG', motivation: 'Business email compromise' },
];

const CVES = ['CVE-2026-1234', 'CVE-2026-5678', 'CVE-2026-9012', 'CVE-2025-4567', 'CVE-2025-7890', 'CVE-2026-2468'];
const SEIZURE_OPS = [
  { name: 'Operation Endgame', cc: 'DE' },
  { name: 'Operation Disabled', cc: 'US' },
  { name: 'Operation Trojan Shield', cc: 'AU' },
];

const SCAM_CLUSTERS = [
  { name: 'SilentCards Network', cc: 'NG', count: 47 },
  { name: 'PhishEurope Ring', cc: 'NL', count: 23 },
  { name: 'AsiaPhish Collective', cc: 'VN', count: 31 },
  { name: 'Muddled Libra Phishing', cc: 'NG', count: 18 },
];

function generateGeoData() {
  const threats = [];
  const arcs = [];
  const feed = [];

  ACTORS.forEach((a) => {
    const [lat, lng] = pointNear(a.cc, 3);
    threats.push({ id: `actor-${a.cc}`, lat, lng, type: 'actor', label: a.name, severity: 'high', size: 0.6 + rng(0, 0.4), color: '#2196f3', tooltip: `${a.name} — ${a.motivation}` });
    feed.push({ id: `feed-actor-${a.cc}`, type: 'alert', title: `Activity: ${a.name}`, timestamp: `${Math.floor(rng(1, 72))}h ago`, severity: 'high', region: a.cc, details: a.motivation });
  });

  const zdCountries = ['US', 'CN', 'RU', 'DE', 'IN'];
  CVES.forEach((cve, i) => {
    const cc = zdCountries[i];
    const [lat, lng] = pointNear(cc, 4);
    threats.push({ id: `zd-${i}`, lat, lng, type: 'zeroday', label: cve, severity: 'critical', size: 0.5 + rng(0, 0.3), color: '#f44336', tooltip: `${cve} — Active exploitation, no patch available` });
    feed.push({ id: `feed-zd-${i}`, type: 'zeroday', title: `Zero-day: ${cve} exploited in wild`, timestamp: `${Math.floor(rng(1, 48))}h ago`, severity: 'critical', region: cc, details: `No patch. EPSS > 0.9.` });
    if (i > 0) {
      const prev = threats[threats.length - 2];
      arcs.push({ startLat: prev.lat, startLng: prev.lng, endLat: lat, endLng: lng, color: '#f44336' });
    }
  });

  SCAM_CLUSTERS.forEach((s) => {
    const [lat, lng] = pointNear(s.cc, 3);
    threats.push({ id: `scam-${s.cc}`, lat, lng, type: 'scam', label: s.name, severity: 'medium', size: 0.4 + s.count * 0.02, color: '#ff9800', tooltip: `${s.count} domains` });
    feed.push({ id: `feed-scam-${s.cc}`, type: 'scam', title: `Scam cluster: ${s.name}`, timestamp: `${Math.floor(rng(2, 24))}h ago`, severity: 'medium', region: s.cc, details: `${s.count} scam domains clustered` });
  });

  SEIZURE_OPS.forEach((op) => {
    const [lat, lng] = pointNear(op.cc, 8);
    threats.push({ id: `seizure-${op.cc}`, lat, lng, type: 'seizure', label: op.name, severity: 'high', size: 0.7, color: '#e91e63', tooltip: `Law enforcement seizure: ${op.name}` });
    feed.push({ id: `feed-seizure-${op.cc}`, type: 'seizure', title: `Seizure: ${op.name}`, timestamp: `${Math.floor(rng(4, 72))}h ago`, severity: 'high', region: op.cc, details: `Infrastructure taken down.` });
  });

  return { threats, arcs, feed };
}

function generateInvestigation(query) {
  const q = query.toLowerCase();
  if (q.includes('185.') || q.includes('apt41') || q.includes('winnti')) {
    return {
      nodes: [
        { id: 'ioc-1', label: '185.234.72.18', type: 'ioc', color: '#2196f3' },
        { id: 'alert-1', label: 'C2 Beacon: 185.234.72.18', type: 'alert', color: '#f44336' },
        { id: 'ioa-1', label: 'Living-off-the-land: PowerShell', type: 'ioa', color: '#ff9800' },
        { id: 'ttp-1', label: 'T1059.001 — PowerShell', type: 'ttp', color: '#9c27b0' },
        { id: 'ttp-2', label: 'T1071.001 — Web Protocols', type: 'ttp', color: '#9c27b0' },
        { id: 'actor-1', label: 'APT41 (Winnti)', type: 'actor', color: '#4caf50' },
        { id: 'campaign-1', label: 'Operation RogueBearer', type: 'campaign', color: '#00bcd4' },
      ],
      edges: [
        { from: 'ioc-1', to: 'alert-1', label: 'triggered' },
        { from: 'alert-1', to: 'ioa-1', label: 'pattern_match' },
        { from: 'ioa-1', to: 'ttp-1', label: 'maps_to' },
        { from: 'ioa-1', to: 'ttp-2', label: 'maps_to' },
        { from: 'ttp-1', to: 'actor-1', label: 'used_by' },
        { from: 'ttp-2', to: 'actor-1', label: 'used_by' },
        { from: 'actor-1', to: 'campaign-1', label: 'attributed_to' },
      ],
    };
  }
  return {
    nodes: [
      { id: 'ioc-in', label: query, type: 'ioc', color: '#2196f3' },
      { id: 'alert-gen', label: `Alert: ${query.slice(0, 30)}...`, type: 'alert', color: '#f44336' },
      { id: 'ioa-gen', label: 'Suspicious pattern', type: 'ioa', color: '#ff9800' },
      { id: 'ttp-gen', label: 'T1071 — App Layer Protocol', type: 'ttp', color: '#9c27b0' },
      { id: 'actor-gen', label: 'Unattributed', type: 'actor', color: '#4caf50' },
    ],
    edges: [
      { from: 'ioc-in', to: 'alert-gen', label: 'triggered' },
      { from: 'alert-gen', to: 'ioa-gen', label: 'pattern_match' },
      { from: 'ioa-gen', to: 'ttp-gen', label: 'maps_to' },
      { from: 'ttp-gen', to: 'actor-gen', label: 'used_by (low confidence)' },
    ],
  };
}

const SCAM_NETWORKS = [
  { id: 'scam-001', label: 'SilentCards Network', domain_count: 47, hosting_provider: 'DigitalOcean', registrar: 'Namecheap', ssl_issuer: 'Let\'s Encrypt', first_seen: '2026-06-06', last_seen: '2026-07-21', severity: 'critical', attributed_actor: 'SilentCards', countries: ['NG', 'US', 'GB'] },
  { id: 'scam-002', label: 'PhishEurope Ring', domain_count: 23, hosting_provider: 'Hetzner', registrar: 'GoDaddy', ssl_issuer: 'Cloudflare', first_seen: '2026-06-21', last_seen: '2026-07-19', severity: 'high', attributed_actor: null, countries: ['NL', 'DE', 'FR'] },
  { id: 'scam-003', label: 'AsiaPhish Collective', domain_count: 31, hosting_provider: 'Contabo', registrar: 'Porkbun', ssl_issuer: 'ZeroSSL', first_seen: '2026-05-22', last_seen: '2026-07-20', severity: 'high', attributed_actor: null, countries: ['VN', 'HK', 'SG'] },
  { id: 'scam-004', label: 'Muddled Libra Phishing', domain_count: 18, hosting_provider: 'OVH', registrar: 'NameSilo', ssl_issuer: 'Let\'s Encrypt', first_seen: '2026-07-06', last_seen: '2026-07-21', severity: 'high', attributed_actor: 'Muddled Libra', countries: ['NG', 'GB'] },
];

const DEFACEMENTS = [
  { id: 'def-001', url: 'https://example-gov.go.ke', attacker_handle: 'H4x0r1337', country_code: 'KE', timestamp: new Date(Date.now() - 3 * 3600000).toISOString(), is_seizure: false, target_industry: 'Government', attributed_actor: 'Muddled Libra' },
  { id: 'def-002', url: 'https://university-edu.ng', attacker_handle: 'CyberGhost', country_code: 'NG', timestamp: new Date(Date.now() - 8 * 3600000).toISOString(), is_seizure: false, target_industry: 'Education', attributed_actor: null },
  { id: 'def-003', url: 'https://seized-by-fbi.gov/endgame', attacker_handle: null, country_code: 'DE', timestamp: new Date(Date.now() - 2 * 86400000).toISOString(), is_seizure: true, operation_name: 'Operation Endgame', target_industry: 'Cybercrime', attributed_actor: null },
  { id: 'def-004', url: 'https://hosting-provider.ng', attacker_handle: 'SilentRoot', country_code: 'NG', timestamp: new Date(Date.now() - 12 * 3600000).toISOString(), is_seizure: false, target_industry: 'Hosting', attributed_actor: 'SilentCards' },
  { id: 'def-005', url: 'https://cryptomarketplace.ru', attacker_handle: null, country_code: 'RU', timestamp: new Date(Date.now() - 5 * 86400000).toISOString(), is_seizure: true, operation_name: 'Operation Disabled', target_industry: 'Dark Web Market', attributed_actor: null },
];

// ── HTTP Server ──────────────────────────────────────────────────────
const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const pathname = url.pathname;

  // ── CORS Headers ────────────────────────────────────────────────────
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') {
    res.writeHead(200);
    return res.end();
  }

  // ── Mock API Routes ──────────────────────────────────────────────────
  if (pathname.startsWith('/api/v1/')) {
    res.setHeader('Content-Type', 'application/json');
    const apiPath = pathname.replace('/api/v1', '');

    // Geo
    if (apiPath === '/geo/threats') {
      const data = generateGeoData();
      return res.end(JSON.stringify(data));
    }
    if (apiPath === '/geo/search') {
      const q = url.searchParams.get('q') || '';
      const data = generateGeoData();
      const results = data.threats.filter(t => t.label.toLowerCase().includes(q.toLowerCase()) || (t.tooltip || '').toLowerCase().includes(q.toLowerCase()));
      return res.end(JSON.stringify({ query: q, results: results.map(r => ({ type: r.type, label: r.label, lat: r.lat, lng: r.lng, severity: r.severity, details: r.tooltip })) }));
    }

    // Dashboard
    if (apiPath === '/dashboard/overview') {
      return res.end(JSON.stringify({ total_alerts: 47, critical_alerts: 12, high_alerts: 18, total_vulnerabilities: 284, kev_count: 43, total_indicators: 1562, active_campaigns: 3, recent_threats: [] }));
    }
    if (apiPath === '/dashboard/threat-timeline') {
      const days = parseInt(url.searchParams.get('days') || '30');
      const timeline = Array.from({ length: days }, (_, i) => ({ date: new Date(Date.now() - (days - 1 - i) * 86400000).toISOString().slice(0, 10), count: Math.floor(Math.random() * 20 + 1) }));
      return res.end(JSON.stringify({ days, timeline }));
    }
    if (apiPath === '/dashboard/severity-distribution') {
      return res.end(JSON.stringify({ distribution: [{ severity: 'critical', count: 12 }, { severity: 'high', count: 18 }, { severity: 'medium', count: 10 }, { severity: 'low', count: 7 }] }));
    }
    if (apiPath === '/dashboard/recommendations') {
      return res.end(JSON.stringify({ generated_at: new Date().toISOString(), recommendations: [{ title: 'Patch CVE-2026-1234', category: 'Patching', priority: 1, action: 'Apply vendor patch immediately', rationale: 'Active exploitation in the wild' }, { title: 'Block SilentCards domains', category: 'Detection', priority: 2, action: 'Add 47 scam domains to blocklist', rationale: 'Credential harvesting campaign targeting Africa' }] }));
    }
    if (apiPath === '/dashboard/recommendations/trigger') {
      return res.end(JSON.stringify({ status: 'queued', task_id: 'mock-task-123' }));
    }
    if (apiPath === '/dashboard/strategy/generate' && req.method === 'POST') {
      let body = '';
      req.on('data', c => body += c);
      req.on('end', () => res.end(JSON.stringify({ focus: 'threat intelligence strategy', strategy: { strategy_title: 'Mock Strategy Report', threat_level: 'HIGH', executive_summary: 'This is a sample strategy report generated for demonstration.', confidence: 75, priority_actions: ['Patch all critical CVEs — Sysadmin — 24H', 'Block known IOCs — SOC — IMMEDIATE', 'Scan for compromise — SOC — 24H'] }, markdown_report: '# Mock Strategy Report\n\nExecutive summary...\n' })));
      return;
    }
    if (apiPath === '/dashboard/strategy/generate/download' && req.method === 'POST') {
      let body = '';
      req.on('data', c => body += c);
      req.on('end', () => {
        res.setHeader('Content-Type', 'text/markdown');
        res.setHeader('Content-Disposition', 'attachment; filename="report.md"');
        res.end('# Mock Strategy Report\n\nDownloaded report.');
      });
      return;
    }

    // Zero-Days
    if (apiPath === '/zerodays') {
      return res.end(JSON.stringify({ total: 6, zerodays: CVES.map((cve, i) => ({ id: `zd-${i}`, cve_id: cve, title: `Zero-day vulnerability in ${['Exchange', 'Chrome', 'VPN', 'Linux kernel', 'WordPress', 'Firewall'][i]}`, severity: ['critical', 'critical', 'high', 'critical', 'high', 'critical'][i], cvss_score: [9.8, 9.1, 8.7, 9.8, 8.2, 9.4][i], epss_score: [0.97, 0.92, 0.78, 0.99, 0.65, 0.95][i], exploitation_status: ['in_wild', 'in_wild', 'confirmed', 'in_wild', 'suspected', 'in_wild'][i], is_patched: [false, false, true, false, false, false][i], is_kev: [true, true, false, true, false, true][i], created_at: new Date(Date.now() - i * 86400000).toISOString() })) }));
    }

    // Scam Networks
    if (apiPath === '/scam-networks') {
      return res.end(JSON.stringify({ networks: SCAM_NETWORKS, total: SCAM_NETWORKS.length }));
    }

    // Defacements
    if (apiPath === '/defacements') {
      return res.end(JSON.stringify({ total: DEFACEMENTS.length, defacements: DEFACEMENTS }));
    }
    if (apiPath === '/defacements/by-country') {
      const counts = {};
      DEFACEMENTS.forEach(d => { counts[d.country_code] = (counts[d.country_code] || 0) + 1; });
      return res.end(JSON.stringify({ countries: Object.entries(counts).map(([k, v]) => ({ code: k, count: v })).sort((a, b) => b.count - a.count) }));
    }

    // Investigation
    if (apiPath === '/investigation/graph') {
      const iocId = url.searchParams.get('ioc_id') || '';
      return res.end(JSON.stringify(generateInvestigation(iocId)));
    }
    if (apiPath === '/investigation/correlate' && req.method === 'POST') {
      let body = '';
      req.on('data', c => body += c);
      req.on('end', () => {
        try {
          const { value } = JSON.parse(body);
          res.end(JSON.stringify(generateInvestigation(value || '')));
        } catch { res.end(JSON.stringify(generateInvestigation(''))); }
      });
      return;
    }

    // Alerts
    if (apiPath === '/alerts' && req.method === 'GET') {
      const alerts = [];
      const severities = ['critical', 'high', 'medium', 'low'];
      const statuses = ['new', 'acknowledged', 'in_progress', 'resolved'];
      for (let i = 1; i <= 27; i++) {
        alerts.push({
          id: `alert-${i}`,
          severity: severities[i % 4],
          title: ['C2 beacon detected', 'Malware hash match', 'Phishing domain registered', 'Brute force attempt', 'Data exfil detected', 'DGA domain resolved', 'Ransomware deployment detected', 'Credential dump observed', 'Port scan campaign', 'DNS tunneling detected', 'Suspicious PowerShell invocation', 'Suspicious scheduled task creation', 'Suspicious WMI persistence', 'Suspicious service installation', 'Suspicious registry modification', 'Suspicious process injection', 'Suspicious network connection', 'Suspicious file creation', 'Suspicious DLL load', 'Suspicious driver load', 'Suspicious ADS creation', 'Suspicious account creation', 'Suspicious group policy modification', 'Suspicious firewall rule change', 'Suspicious certificate creation', 'Suspicious token manipulation', 'Suspicious LSAAS injection'][i - 1],
          status: statuses[i % 4],
          relevance_score: Math.round(Math.random() * 100),
          source_type: ['SIEM', 'EDR', 'Threat Feed', 'OSINT'][i % 4],
          created_at: new Date(Date.now() - i * 7200000).toISOString(),
          description: `Automated detection triggered by ${severities[i % 4]} severity rule match.`,
          affected_assets: ['web-01.prod', 'db-02.prod', 'mail.internal'].slice(0, (i % 3) + 1),
          mitre_techniques: ['T1059.001', 'T1071.001', 'T1566.001', 'T1486'].slice(0, (i % 4) + 1),
          recommended_actions: ['Isolate affected host', 'Collect memory dump', 'Review authentication logs'],
        });
      }
      const severity = url.searchParams.get('severity');
      const status = url.searchParams.get('status');
      let filtered = alerts;
      if (severity) filtered = filtered.filter(a => a.severity === severity);
      if (status) filtered = filtered.filter(a => a.status === status);
      const offset = parseInt(url.searchParams.get('offset') || '0');
      const limit = parseInt(url.searchParams.get('limit') || '25');
      return res.end(JSON.stringify({ alerts: filtered.slice(offset, offset + limit), total: filtered.length }));
    }
    if (apiPath.match(/^\/alerts\/[^/]+\/status$/) && req.method === 'PATCH') {
      let body = '';
      req.on('data', c => body += c);
      req.on('end', () => res.end(JSON.stringify({ success: true })));
      return;
    }

    // Vulnerabilities
    if (apiPath === '/vulnerabilities' && req.method === 'GET') {
      const vulns = [];
      for (let i = 1; i <= 30; i++) {
        vulns.push({
          id: `vuln-${i}`,
          cve_id: `CVE-2026-${3000 + i}`,
          title: `Vulnerability in ${['Windows', 'Linux', 'Chrome', 'Exchange', 'Firewall', 'VPN', 'WordPress', 'Kubernetes', 'Docker', 'OpenSSL'][i % 10]}`,
          severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'][i % 4],
          cvss_score: [9.8, 9.1, 8.7, 7.5, 6.5, 5.4, 4.3, 3.1][(i * 3) % 8],
          is_kev: i % 7 === 0,
          kev_date_added: i % 7 === 0 ? new Date(Date.now() - i * 86400000).toISOString() : null,
          published_date: new Date(Date.now() - i * 86400000 * 2).toISOString(),
          relevance_score: Math.round(100 - i * 3),
        });
      }
      const severity = url.searchParams.get('severity');
      const isKev = url.searchParams.get('is_kev');
      let filtered = vulns;
      if (severity) filtered = filtered.filter(v => v.severity === severity);
      if (isKev === 'true') filtered = filtered.filter(v => v.is_kev);
      else if (isKev === 'false') filtered = filtered.filter(v => !v.is_kev);
      const offset = parseInt(url.searchParams.get('offset') || '0');
      const limit = parseInt(url.searchParams.get('limit') || '25');
      return res.end(JSON.stringify({ vulnerabilities: filtered.slice(offset, offset + limit), total: filtered.length }));
    }
    if (apiPath === '/vulnerabilities/stats') {
      const bySev = {};
      ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].forEach(s => bySev[s] = Math.floor(Math.random() * 12 + 3));
      return res.end(JSON.stringify({ total: 284, kev_count: 43, by_severity: bySev }));
    }

    // Indicators
    if (apiPath === '/indicators' && req.method === 'GET') {
      const iocs = [];
      const types = ['ipv4', 'ipv6', 'domain', 'url', 'email', 'file_hash_md5', 'file_hash_sha256'];
      for (let i = 1; i <= 25; i++) {
        iocs.push({
          id: `ioc-${i}`,
          type: types[i % 7],
          value: i % 5 === 0 ? `185.234.72.${i}` : i % 5 === 1 ? `evil${i}.xyz` : i % 5 === 2 ? `https://phish${i}.com/login` : i % 5 === 3 ? `phish${i}@scam.net` : `a1b2c3d4e5f6${i}7890abcdef1234567890abcdef1234567890abcdef`,
          description: `Observed malicious indicator from threat feed #${i}`,
          severity: ['critical', 'high', 'medium', 'low', 'info'][i % 5],
          confidence: Math.round(Math.random() * 40 + 60),
          sources: ['AlienVault OTX', 'AbuseIPDB', 'ThreatFox'].slice(0, (i % 3) + 1),
          first_seen: new Date(Date.now() - i * 86400000 * 3).toISOString(),
          last_seen: new Date(Date.now() - i * 3600000).toISOString(),
        });
      }
      const type = url.searchParams.get('type');
      const severity = url.searchParams.get('severity');
      let filtered = iocs;
      if (type) filtered = filtered.filter(t => t.type === type);
      if (severity) filtered = filtered.filter(t => t.severity === severity);
      const offset = parseInt(url.searchParams.get('offset') || '0');
      const limit = parseInt(url.searchParams.get('limit') || '25');
      return res.end(JSON.stringify({ indicators: filtered.slice(offset, offset + limit), total: filtered.length }));
    }
    if (apiPath === '/indicators/stats') {
      const byType = {};
      ['ipv4', 'ipv6', 'domain', 'url', 'email', 'file_hash_md5', 'file_hash_sha256'].forEach(t => byType[t] = Math.floor(Math.random() * 80 + 10));
      return res.end(JSON.stringify({ total: 1562, by_type: byType }));
    }

    // Threat Actors
    if (apiPath === '/threat-actors') {
      const actors = [
        { id: 'ta-1', name: 'APT41 (Winnti)', description: 'Chinese state-sponsored cyber espionage group', aliases: ['Winnti', 'Barium', 'APT41'], source: 'Mandiant', first_seen: '2024-03-15T00:00:00Z', last_seen: '2026-07-20T00:00:00Z' },
        { id: 'ta-2', name: 'APT29 (Cozy Bear)', description: 'Russian state-sponsored cyber espionage group', aliases: ['Cozy Bear', 'APT29', 'The Dukes'], source: 'CrowdStrike', first_seen: '2024-01-10T00:00:00Z', last_seen: '2026-07-18T00:00:00Z' },
        { id: 'ta-3', name: 'Lazarus Group', description: 'North Korean state-sponsored cybercrime group', aliases: ['Lazarus', 'APT38', 'Guardians of Peace'], source: 'KISA', first_seen: '2024-02-20T00:00:00Z', last_seen: '2026-07-19T00:00:00Z' },
        { id: 'ta-4', name: 'Scattered Spider', description: 'Financially motivated cybercrime group', aliases: ['Scattered Spider', 'UNC3944'], source: 'CrowdStrike', first_seen: '2025-06-01T00:00:00Z', last_seen: '2026-07-21T00:00:00Z' },
        { id: 'ta-5', name: 'Muddled Libra', description: 'Financially motivated BEC group targeting Africa', aliases: ['Muddled Libra', 'GOLD SOUTHFIELD'], source: 'Mandiant', first_seen: '2025-08-10T00:00:00Z', last_seen: '2026-07-21T00:00:00Z' },
        { id: 'ta-6', name: 'SilentCards', description: 'Credential harvesting network operating across West Africa', aliases: ['SilentCards', 'SilentRoot'], source: 'Interpol', first_seen: '2026-01-15T00:00:00Z', last_seen: '2026-07-20T00:00:00Z' },
      ];
      const offset = parseInt(url.searchParams.get('offset') || '0');
      const limit = parseInt(url.searchParams.get('limit') || '12');
      return res.end(JSON.stringify({ threat_actors: actors.slice(offset, offset + limit), total: actors.length }));
    }

    // Campaigns
    if (apiPath === '/campaigns') {
      const campaigns = [
        { id: 'camp-1', name: 'Operation RogueBearer', description: 'APT41-aligned supply chain compromise targeting European logistics providers', threat_actors: ['APT41', 'UNC2975'], source: 'Mandiant', first_seen: '2026-05-01T00:00:00Z', last_seen: '2026-07-20T00:00:00Z' },
        { id: 'camp-2', name: 'Scattered Spider MFA Bombing', description: 'Large-scale MFA fatigue campaign targeting Okta tenants', threat_actors: ['Scattered Spider'], source: 'CrowdStrike', first_seen: '2026-06-10T00:00:00Z', last_seen: '2026-07-21T00:00:00Z' },
        { id: 'camp-3', name: 'SilentCards Cred Harvest', description: 'Phishing-as-a-Service operation targeting African financial institutions', threat_actors: ['SilentCards', 'Muddled Libra'], source: 'Interpol', first_seen: '2026-04-20T00:00:00Z', last_seen: '2026-07-19T00:00:00Z' },
        { id: 'camp-4', name: 'Operation Disabled', description: 'International law enforcement takedown of dark web market infrastructure', threat_actors: ['Various'], source: 'DOJ', first_seen: '2026-07-15T00:00:00Z', last_seen: '2026-07-16T00:00:00Z' },
        { id: 'camp-5', name: 'Lazarus Crypto Heists', description: 'Targeted cryptocurrency exchange attacks via social engineering', threat_actors: ['Lazarus Group'], source: 'FBI', first_seen: '2026-03-01T00:00:00Z', last_seen: '2026-07-18T00:00:00Z' },
        { id: 'camp-6', name: 'Cozy Bear Diplomatic Targeting', description: 'Phishing campaigns targeting NATO diplomatic missions across Europe', threat_actors: ['APT29'], source: 'NCSC', first_seen: '2026-02-15T00:00:00Z', last_seen: '2026-07-15T00:00:00Z' },
      ];
      const offset = parseInt(url.searchParams.get('offset') || '0');
      const limit = parseInt(url.searchParams.get('limit') || '9');
      return res.end(JSON.stringify({ campaigns: campaigns.slice(offset, offset + limit), total: campaigns.length }));
    }

    // Feeds
    if (apiPath === '/feeds' && req.method === 'GET') {
      const feeds = [
        { id: 'feed-1', name: 'CISA KEV Catalog', status: 'healthy', last_collection: new Date(Date.now() - 3600000).toISOString(), next_collection: new Date(Date.now() + 82800000).toISOString(), vulnerability_count: 43, alert_count: 2, kev_count: 43 },
        { id: 'feed-2', name: 'AlienVault OTX', status: 'healthy', last_collection: new Date(Date.now() - 1800000).toISOString(), next_collection: new Date(Date.now() + 84600000).toISOString(), vulnerability_count: 0, alert_count: 284, kev_count: 0 },
        { id: 'feed-3', name: 'AbuseIPDB', status: 'healthy', last_collection: new Date(Date.now() - 7200000).toISOString(), next_collection: new Date(Date.now() + 79200000).toISOString(), vulnerability_count: 0, alert_count: 1247, kev_count: 0 },
        { id: 'feed-4', name: 'Exploit-DB', status: 'healthy', last_collection: new Date(Date.now() - 5400000).toISOString(), next_collection: new Date(Date.now() + 81000000).toISOString(), vulnerability_count: 156, alert_count: 12, kev_count: 3 },
        { id: 'feed-5', name: 'Zone-H Defacement Mirror', status: 'stale', last_collection: new Date(Date.now() - 172800000).toISOString(), next_collection: new Date(Date.now() - 86400000).toISOString(), vulnerability_count: 0, alert_count: 48, kev_count: 0 },
        { id: 'feed-6', name: 'Interpol Cybercrime', status: 'healthy', last_collection: new Date(Date.now() - 43200000).toISOString(), next_collection: new Date(Date.now() + 43200000).toISOString(), vulnerability_count: 0, alert_count: 14, kev_count: 0 },
        { id: 'feed-7', name: 'NVD NIST', status: 'healthy', last_collection: new Date(Date.now() - 21600000).toISOString(), next_collection: new Date(Date.now() + 64800000).toISOString(), vulnerability_count: 241, alert_count: 0, kev_count: 0 },
        { id: 'feed-8', name: 'Twitter/X OSINT', status: 'stale', last_collection: new Date(Date.now() - 259200000).toISOString(), next_collection: new Date(Date.now() - 172800000).toISOString(), vulnerability_count: 0, alert_count: 67, kev_count: 0 },
        { id: 'feed-9', name: 'Telegram Monitoring', status: 'inactive', last_collection: new Date(Date.now() - 604800000).toISOString(), next_collection: null, vulnerability_count: 0, alert_count: 0, kev_count: 0 },
      ];
      return res.end(JSON.stringify({ feeds }));
    }
    if (apiPath === '/feeds/trigger' && req.method === 'POST') {
      return res.end(JSON.stringify({ status: 'queued', task_id: 'feed-collect-' + Date.now() }));
    }

    // Reports
    if (apiPath === '/reports' && req.method === 'GET') {
      const reports = [
        { id: 'rpt-1', title: 'Daily Threat Brief — 21 July 2026', report_type: 'daily', executive_summary: 'Critical CVE-2026-1234 actively exploited. SilentCards phishing campaign expands to 3 new targets.', key_findings: ['CVE-2026-1234 exploitation detected across 12 orgs', 'SilentCards registered 23 new phishing domains', 'Operation Disabled takedown impacts 2 major dark web markets'], recommendations: ['Patch CVE-2026-1234 immediately', 'Block identified SilentCards domains', 'Review SIEM rules for new TTPs'], created_at: new Date().toISOString(), source: 'Auto-generated' },
        { id: 'rpt-2', title: 'Weekly CTI Summary — W28 2026', report_type: 'weekly', executive_summary: 'Continued APT41 activity in Europe. Geopolitical tensions driving increased hacktivist operations.', key_findings: ['APT41 supply chain compromise evolves', 'Pro-Russian hacktivists targeting critical infra', 'Ransomware volumes up 18% week-over-week'], recommendations: ['Harden supply chain security controls', 'Increase monitoring of critical infrastructure', 'Review ransomware playbook for alignment'], created_at: new Date(Date.now() - 86400000 * 3).toISOString(), source: 'Auto-generated' },
        { id: 'rpt-3', title: 'Daily Threat Brief — 20 July 2026', report_type: 'daily', executive_summary: 'Lazarus Group observed targeting crypto exchanges via new social engineering lures.', key_findings: ['Lazarus impersonates crypto audit firms', 'Scattered Spider MFA bombing campaign continues', 'Defacement wave targets .gov domains in Africa'], recommendations: ['Alert crypto teams about Lazarus TTPs', 'Enable MFA with hardware tokens', 'Monitor for unauthorized .gov changes'], created_at: new Date(Date.now() - 86400000).toISOString(), source: 'Auto-generated' },
        { id: 'rpt-4', title: 'Weekly CTI Summary — W27 2026', report_type: 'weekly', executive_summary: 'Interpol-led takedown of phishing infrastructure. Cameroon and Senegal emerge as new scam hubs.', key_findings: ['Interpol seizes 47 scam domains across West Africa', 'New Muddled Libra phishing kit detected in the wild', 'Cybercrime-as-a-Service expanding across the continent'], recommendations: ['Monitor for Muddled Libra kit deployment', 'Share IOCS with regional CERTs', 'Update threat actor profiles for new groups'], created_at: new Date(Date.now() - 86400000 * 10).toISOString(), source: 'Auto-generated' },
        { id: 'rpt-5', title: 'Daily Threat Brief — 15 July 2026', report_type: 'daily', executive_summary: 'Cozy Bear diplomatic targeting campaign detected. New zero-day in Chrome exploited in the wild.', key_findings: ['Cozy Bear targets NATO mission staff via spear-phishing', 'CVE-2026-5678 Chrome zero-day exploited by APT29', 'Operation Endgame affects botnet infrastructure globally'], recommendations: ['Update Chrome to latest version', 'Conduct phishing awareness training', 'Monitor for Emotet resurgence'], created_at: new Date(Date.now() - 86400000 * 6).toISOString(), source: 'Auto-generated' },
      ];
      return res.end(JSON.stringify({ reports }));
    }
    if (apiPath === '/reports/generate' && req.method === 'POST') {
      let body = '';
      req.on('data', c => body += c);
      req.on('end', () => res.end(JSON.stringify({ id: 'rpt-new', title: 'Generated Report', report_type: 'daily', executive_summary: 'Report generated successfully.', key_findings: ['Data collected from active feeds'], recommendations: ['Review findings'], created_at: new Date().toISOString(), source: 'Auto-generated' })));
      return;
    }

    // Auth
    if (apiPath === '/auth/login' && req.method === 'POST') {
      let body = '';
      req.on('data', c => body += c);
      req.on('end', () => res.end(JSON.stringify({ access_token: 'mock-token', token_type: 'bearer' })));
      return;
    }
    if (apiPath === '/auth/register' && req.method === 'POST') {
      let body = '';
      req.on('data', c => body += c);
      req.on('end', () => res.end(JSON.stringify({ id: 'user-new', email: 'user@example.com' })));
      return;
    }

    // Fallback: return empty data for any unknown API route
    return res.end(JSON.stringify({}));
  }

  // ── Static Frontend ─────────────────────────────────────────────────
  let filePath = path.join(FRONTEND_DIST, pathname === '/' ? 'index.html' : pathname);

  if (!fs.existsSync(filePath)) {
    filePath = path.join(FRONTEND_DIST, 'index.html');
  }

  const ext = path.extname(filePath);
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';

  try {
    const content = fs.readFileSync(filePath);
    res.writeHead(200, { 'Content-Type': contentType });
    res.end(content);
  } catch {
    res.writeHead(404);
    res.end('Not found');
  }
});

server.listen(PORT, () => {
  console.log(`\n  🛡️  Aegis-Intel v2 — Geospatial CTI Platform`);
  console.log(`  ─────────────────────────────────────────`);
  console.log(`  🌐  http://localhost:${PORT}`);
  console.log(`  📡  Mock API active at http://localhost:${PORT}/api/v1\n`);
});
