import { useState } from 'react';
import { Box, TextField, Button, Paper, Typography, Chip, Divider, CircularProgress } from '@mui/material';
import { Search, MyLocation } from '@mui/icons-material';

interface GeoSearchResult {
  type: string;
  label: string;
  lat: number;
  lng: number;
  severity?: string;
  details?: string;
}

interface Props {
  onSearch?: (query: string) => Promise<GeoSearchResult[]>;
  onLocate?: (lat: number, lng: number) => void;
  results?: GeoSearchResult[];
  searching?: boolean;
}

const PRESET_REGIONS = [
  { label: 'Eastern Africa', lat: -1.2, lng: 36.8 },
  { label: 'Western Africa', lat: 6.5, lng: -0.2 },
  { label: 'Central Europe', lat: 50.1, lng: 14.4 },
  { label: 'Eastern Europe', lat: 55.8, lng: 37.6 },
  { label: 'Southeast Asia', lat: 13.7, lng: 100.5 },
  { label: 'Middle East', lat: 25.2, lng: 55.3 },
  { label: 'North America', lat: 38.9, lng: -77.0 },
  { label: 'South America', lat: -23.5, lng: -46.6 },
];

export default function GeoSearchPanel({ onSearch, onLocate, results = [], searching = false }: Props) {
  const [query, setQuery] = useState('');
  const [localResults, setLocalResults] = useState<GeoSearchResult[]>(results);
  const [localSearching, setLocalSearching] = useState(false);

  const handleSearch = async () => {
    if (!query.trim()) return;
    if (onSearch) {
      setLocalSearching(true);
      try {
        const res = await onSearch(query);
        setLocalResults(res);
      } finally {
        setLocalSearching(false);
      }
    }
  };

  return (
    <Paper sx={{ p: 1.5, bgcolor: 'rgba(0,0,0,0.75)', backdropFilter: 'blur(8px)', color: '#fff', minWidth: 240 }}>
      <Typography variant="caption" fontWeight="bold" sx={{ opacity: 0.7, letterSpacing: '0.05em' }}>
        GEOGRAPHIC SEARCH
      </Typography>
      <Divider sx={{ my: 1, borderColor: 'rgba(255,255,255,0.1)' }} />

      <TextField size="small" fullWidth placeholder="Search threat actor, region, IP..."
        value={query} onChange={e => setQuery(e.target.value)}
        onKeyDown={e => e.key === 'Enter' && handleSearch()}
        sx={{ mb: 1, '& .MuiInputBase-input': { color: '#fff', fontSize: '0.8rem' },
          '& .MuiOutlinedInput-notchedOutline': { borderColor: 'rgba(255,255,255,0.2)' } }}
        InputProps={{ endAdornment: searching || localSearching ? <CircularProgress size={14} /> : null }}
      />

      <Box display="flex" gap={0.5} flexWrap="wrap">
        <Button size="small" variant="outlined" startIcon={<Search />} onClick={handleSearch}
          disabled={!query.trim() || searching || localSearching}
          sx={{ color: '#fff', borderColor: 'rgba(255,255,255,0.3)', fontSize: '0.7rem' }}>
          Search
        </Button>
      </Box>

      <Divider sx={{ my: 1, borderColor: 'rgba(255,255,255,0.1)' }} />
      <Typography variant="caption" fontWeight="bold" sx={{ opacity: 0.6, fontSize: '0.6rem' }}>QUICK LOCATE</Typography>
      <Box display="flex" gap={0.5} flexWrap="wrap" sx={{ mt: 0.5 }}>
        {PRESET_REGIONS.map(r => (
          <Chip key={r.label} size="small" label={r.label} onClick={() => onLocate?.(r.lat, r.lng)}
            icon={<MyLocation sx={{ fontSize: '0.7rem !important' }} />}
            sx={{ fontSize: '0.6rem', color: '#fff', borderColor: 'rgba(255,255,255,0.2)', '&:hover': { borderColor: '#0f766e' } }} variant="outlined" />
        ))}
      </Box>

      {localResults.length > 0 && (
        <>
          <Divider sx={{ my: 1, borderColor: 'rgba(255,255,255,0.1)' }} />
          <Typography variant="caption" fontWeight="bold" sx={{ opacity: 0.6 }}>RESULTS ({localResults.length})</Typography>
          <Box sx={{ maxHeight: 180, overflowY: 'auto', mt: 0.5 }}>
            {localResults.map((r, i) => (
              <Box key={i} display="flex" alignItems="center" gap={0.5} sx={{ py: 0.3, cursor: 'pointer', '&:hover': { opacity: 0.7 } }}
                onClick={() => onLocate?.(r.lat, r.lng)}>
                <Chip size="small" label={r.type} sx={{ fontSize: '0.55rem', bgcolor: '#0f766e', color: '#fff', height: 18 }} />
                <Typography variant="caption" noWrap>{r.label}</Typography>
              </Box>
            ))}
          </Box>
        </>
      )}
    </Paper>
  );
}
