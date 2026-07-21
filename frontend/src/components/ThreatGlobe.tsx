import { useEffect, useRef, useState } from 'react';
import Globe from 'globe.gl';
import { Box, CircularProgress, Typography, Chip, Paper, IconButton } from '@mui/material';
import { ZoomIn, ZoomOut, RestartAlt } from '@mui/icons-material';

interface ThreatPoint {
  lat: number;
  lng: number;
  type: 'zeroday' | 'scam' | 'defacement' | 'actor' | 'c2' | 'seizure';
  label: string;
  severity?: string;
  size?: number;
  color?: string;
  tooltip?: string;
  id?: string;
}

interface ThreatArc {
  startLat: number;
  startLng: number;
  endLat: number;
  endLng: number;
  color?: string;
  label?: string;
}

const TYPE_COLORS: Record<string, string> = {
  zeroday: '#f44336',
  scam: '#ff9800',
  defacement: '#9c27b0',
  seizure: '#e91e63',
  actor: '#2196f3',
  c2: '#4caf50',
};

const TYPE_LABELS: Record<string, string> = {
  zeroday: 'Zero-Day',
  scam: 'Scam Network',
  defacement: 'Defacement',
  seizure: 'Seizure',
  actor: 'Threat Actor',
  c2: 'C2 Server',
};

function webglSupported(): boolean {
  try {
    const c = document.createElement('canvas');
    return !!(c.getContext('webgl') || c.getContext('webgl2'));
  } catch { return false; }
}

function drawFallbackMap(ctx: CanvasRenderingContext2D, w: number, h: number, points: ThreatPoint[]) {
  ctx.clearRect(0, 0, w, h);
  ctx.fillStyle = '#0a1628';
  ctx.fillRect(0, 0, w, h);
  ctx.strokeStyle = 'rgba(15,118,110,0.2)';
  ctx.lineWidth = 0.5;
  for (let lat = -90; lat <= 90; lat += 30) {
    for (let lng = -180; lng <= 180; lng += 30) {
      const x = (lng + 180) / 360 * w;
      const y = (90 - lat) / 180 * h;
      ctx.beginPath();
      ctx.arc(x, y, 1.5, 0, Math.PI * 2);
      ctx.fillStyle = 'rgba(15,118,110,0.25)';
      ctx.fill();
    }
  }
  ctx.font = '10px monospace';
  ctx.textAlign = 'center';
  points.forEach(p => {
    const x = (p.lng + 180) / 360 * w;
    const y = (90 - p.lat) / 180 * h;
    const color = p.color || TYPE_COLORS[p.type] || '#f44336';
    const r = (p.size || 0.25) * 10 + 4;
    ctx.beginPath();
    ctx.arc(x, y, r, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.shadowColor = color;
    ctx.shadowBlur = 12;
    ctx.fill();
    ctx.shadowBlur = 0;
    ctx.fillStyle = '#ffffff';
    ctx.fillText(p.label, x, y - r - 4);
    ctx.fillStyle = 'rgba(255,255,255,0.5)';
    ctx.font = '9px monospace';
    ctx.fillText(`${p.lat.toFixed(1)}°, ${p.lng.toFixed(1)}°`, x, y + r + 12);
  });
}

function FallbackMap({ threats }: { threats: ThreatPoint[] }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const c = canvasRef.current;
    if (!c) return;
    const rect = c.parentElement?.getBoundingClientRect();
    const w = rect?.width || 800;
    const h = rect?.height || 500;
    c.width = w * 2;
    c.height = h * 2;
    c.style.width = w + 'px';
    c.style.height = h + 'px';
    const ctx = c.getContext('2d');
    if (ctx) drawFallbackMap(ctx, w * 2, h * 2, threats);
  }, [threats]);
  return <canvas ref={canvasRef} style={{ width: '100%', height: '100%', display: 'block' }} />;
}

interface Props {
  threats?: ThreatPoint[];
  arcs?: ThreatArc[];
  onPointClick?: (point: ThreatPoint) => void;
  height?: string;
}

export default function ThreatGlobe({ threats = [], arcs = [], onPointClick, height = '100%' }: Props) {
  const globeEl = useRef<HTMLDivElement>(null);
  const globeRef = useRef<any>(null);
  const [loading, setLoading] = useState(true);
  const [globeFailed, setGlobeFailed] = useState(false);
  const [selectedPoint, setSelectedPoint] = useState<ThreatPoint | null>(null);

  useEffect(() => {
    if (!globeEl.current || globeRef.current) return;
    if (!webglSupported()) {
      setGlobeFailed(true);
      setLoading(false);
      return;
    }
    let timeoutId: ReturnType<typeof setTimeout>;
    let g: any;

    try {
      g = new Globe(globeEl.current);
      g.globeImageUrl('https://unpkg.com/three-globe/example/img/earth-blue-marble.jpg');
      g.backgroundImageUrl('https://unpkg.com/three-globe/example/img/night-sky.jpg');
    } catch (err) {
      console.error('Globe init failed:', err);
      setGlobeFailed(true);
      setLoading(false);
      return;
    }

    g.onGlobeReady(() => setLoading(false));
    timeoutId = setTimeout(() => setLoading(false), 8000);

    globeRef.current = g;

    const handleResize = () => {
      try {
        const el = globeEl.current;
        if (!el) return;
        g.width(el.clientWidth || 800);
        g.height(el.clientHeight || 500);
      } catch {}
    };
    handleResize();
    window.addEventListener('resize', handleResize);

    return () => {
      clearTimeout(timeoutId);
      window.removeEventListener('resize', handleResize);
      globeRef.current = null;
    };
  }, []);

  useEffect(() => {
    const g = globeRef.current;
    if (!g) return;

    const threatPoints = threats.map(t => ({
      lat: t.lat, lng: t.lng,
      color: t.color || TYPE_COLORS[t.type] || '#f44336',
      radius: t.size || 0.25,
      type: t.type, label: t.label, tooltip: t.tooltip,
      severity: t.severity, id: t.id,
    }));

    g.pointsData(threatPoints)
      .pointLat((d: any) => d.lat)
      .pointLng((d: any) => d.lng)
      .pointColor((d: any) => d.color)
      .pointRadius((d: any) => d.radius)
      .pointAltitude(0.01)
      .onPointClick((point: any) => {
        if (onPointClick) {
          setSelectedPoint(point);
          onPointClick({
            lat: point.lat, lng: point.lng, type: point.type,
            label: point.label, color: point.color, tooltip: point.tooltip,
            severity: point.severity, id: point.id,
          });
        }
      });

    g.labelsData(threatPoints)
      .labelLat((d: any) => d.lat)
      .labelLng((d: any) => d.lng)
      .labelText((d: any) => d.label)
      .labelColor(() => '#ffffff')
      .labelDotRadius(0.3)
      .labelDotOrientation(() => 'bottom')
      .labelSize((d: any) => (d.radius || 0.25) * 1.5);
  }, [threats, onPointClick]);

  useEffect(() => {
    const g = globeRef.current;
    if (!g) return;

    g.arcsData(arcs)
      .arcStartLat((d: any) => d.startLat)
      .arcStartLng((d: any) => d.startLng)
      .arcEndLat((d: any) => d.endLat)
      .arcEndLng((d: any) => d.endLng)
      .arcColor((d: any) => [d.color || '#ff9800', d.color || '#f44336'])
      .arcStroke(0.5)
      .arcDashLength(0.05)
      .arcDashGap(0.01)
      .arcDashAnimateTime(3000);
  }, [arcs]);

  const handleZoomIn = () => {
    const g = globeRef.current;
    if (!g) return;
    g.pointOfView({ altitude: g.pointOfView().altitude * 0.7 }, 600);
  };

  const handleZoomOut = () => {
    const g = globeRef.current;
    if (!g) return;
    g.pointOfView({ altitude: g.pointOfView().altitude * 1.3 }, 600);
  };

  const handleReset = () => {
    const g = globeRef.current;
    if (!g) return;
    g.pointOfView({ lat: 0, lng: 0, altitude: 2.5 }, 1000);
  };

  const totalsByType = threats.reduce((acc, t) => {
    acc[t.type] = (acc[t.type] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);

  return (
    <Box sx={{ position: 'relative', width: '100%', height, minHeight: '60vh' }}>
      {loading && (
        <Box sx={{ position: 'absolute', inset: 0, display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 10, bgcolor: 'rgba(0,0,0,0.3)' }}>
          <CircularProgress sx={{ color: '#0f766e' }} />
        </Box>
      )}

      {globeFailed ? (
        <FallbackMap threats={threats} />
      ) : (
        <div ref={globeEl} style={{ width: '100%', height: '100%', borderRadius: 16 }} />
      )}

      {!globeFailed && (
        <Box sx={{ position: 'absolute', top: 16, right: 16, display: 'flex', flexDirection: 'column', gap: 0.5 }}>
          <IconButton size="small" onClick={handleZoomIn}
            sx={{ bgcolor: 'rgba(0,0,0,0.6)', color: '#fff', '&:hover': { bgcolor: 'rgba(0,0,0,0.8)' } }}>
            <ZoomIn fontSize="small" />
          </IconButton>
          <IconButton size="small" onClick={handleZoomOut}
            sx={{ bgcolor: 'rgba(0,0,0,0.6)', color: '#fff', '&:hover': { bgcolor: 'rgba(0,0,0,0.8)' } }}>
            <ZoomOut fontSize="small" />
          </IconButton>
          <IconButton size="small" onClick={handleReset}
            sx={{ bgcolor: 'rgba(0,0,0,0.6)', color: '#fff', '&:hover': { bgcolor: 'rgba(0,0,0,0.8)' } }}>
            <RestartAlt fontSize="small" />
          </IconButton>
        </Box>
      )}

      <Box sx={{ position: 'absolute', bottom: 16, left: 16, display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
        {Object.entries(TYPE_COLORS).map(([type, color]) =>
          (totalsByType[type] || 0) > 0 && (
            <Chip key={type} size="small"
              icon={<Box sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: color, ml: 0.5 }} />}
              label={`${TYPE_LABELS[type]}: ${totalsByType[type]}`}
              sx={{ bgcolor: 'rgba(0,0,0,0.7)', color: '#fff', fontSize: '0.65rem', backdropFilter: 'blur(4px)' }} />
          )
        )}
      </Box>

      {selectedPoint && (
        <Paper sx={{ position: 'absolute', top: 16, left: 16, p: 1.5, maxWidth: 260, bgcolor: 'rgba(0,0,0,0.8)', color: '#fff', backdropFilter: 'blur(8px)', zIndex: 5 }}>
          <Box display="flex" justifyContent="space-between" alignItems="center">
            <Chip size="small" label={TYPE_LABELS[selectedPoint.type] || selectedPoint.type}
              sx={{ bgcolor: TYPE_COLORS[selectedPoint.type] || '#666', color: '#fff', fontSize: '0.6rem' }} />
            <Typography variant="caption" sx={{ cursor: 'pointer', opacity: 0.7 }} onClick={() => setSelectedPoint(null)}>✕</Typography>
          </Box>
          <Typography variant="body2" fontWeight="bold" sx={{ mt: 0.5 }}>{selectedPoint.label}</Typography>
          <Typography variant="caption" sx={{ opacity: 0.7 }}>
            {selectedPoint.lat.toFixed(2)}°, {selectedPoint.lng.toFixed(2)}°
          </Typography>
          {selectedPoint.tooltip && (
            <Typography variant="caption" sx={{ display: 'block', mt: 0.5, opacity: 0.8 }}>{selectedPoint.tooltip}</Typography>
          )}
        </Paper>
      )}
    </Box>
  );
}
