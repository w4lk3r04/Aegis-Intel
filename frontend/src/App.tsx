import React from 'react';
import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { ThemeProvider, createTheme } from '@mui/material/styles';
import CssBaseline from '@mui/material/CssBaseline';

import Layout from './components/Layout';
import Dashboard from './pages/Dashboard';
import Alerts from './pages/Alerts';
import Vulnerabilities from './pages/Vulnerabilities';
import Indicators from './pages/Indicators';
import ThreatActors from './pages/ThreatActors';
import Campaigns from './pages/Campaigns';
import Feeds from './pages/Feeds';
import Reports from './pages/Reports';
import ZeroDayTracker from './pages/ZeroDayTracker';
import ScamNetworks from './pages/ScamNetworks';
import Defacements from './pages/Defacements';
import Investigation from './pages/Investigation';

const tipTheme = createTheme({
  palette: {
    mode: 'light',
    primary: {
      main: '#0f766e',
    },
    secondary: {
      main: '#b45309',
    },
    background: {
      default: '#f3f6f4',
      paper: '#ffffff',
    },
    text: {
      primary: '#102a2a',
      secondary: '#466667',
    },
  },
  typography: {
    fontFamily: '"Space Grotesk", "IBM Plex Sans", sans-serif',
    h4: {
      fontWeight: 700,
      letterSpacing: '-0.01em',
    },
    h6: {
      fontWeight: 700,
    },
  },
  shape: {
    borderRadius: 14,
  },
  components: {
    MuiPaper: {
      styleOverrides: {
        root: {
          border: '1px solid rgba(16, 42, 42, 0.08)',
          boxShadow: '0 6px 22px rgba(15, 118, 110, 0.08)',
        },
      },
    },
    MuiButton: {
      styleOverrides: {
        root: {
          textTransform: 'none',
          fontWeight: 600,
        },
      },
    },
  },
});

function App() {
  return (
    <ThemeProvider theme={tipTheme}>
      <CssBaseline />
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<Layout />}>
            <Route index element={<Dashboard />} />
            <Route path="alerts" element={<Alerts />} />
            <Route path="vulnerabilities" element={<Vulnerabilities />} />
            <Route path="indicators" element={<Indicators />} />
            <Route path="threat-actors" element={<ThreatActors />} />
            <Route path="campaigns" element={<Campaigns />} />
            <Route path="feeds" element={<Feeds />} />
            <Route path="reports" element={<Reports />} />
            <Route path="zero-days" element={<ZeroDayTracker />} />
            <Route path="scam-networks" element={<ScamNetworks />} />
            <Route path="defacements" element={<Defacements />} />
            <Route path="investigation" element={<Investigation />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </ThemeProvider>
  );
}

export default App;
