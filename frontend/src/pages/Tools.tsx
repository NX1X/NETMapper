// Tools Page - Network diagnostic tools
// DNS, Ping, Traceroute, Port Scan, MTU
// Route: #/tools
//
// Client-side input sanitisation mirrors backend validation for immediate
// feedback without a round-trip. The backend always re-validates.

import React, { useState } from 'react';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Divider,
  Paper,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Tabs,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  PlayArrow as RunIcon,
} from '@mui/icons-material';
// Tabs use `useToolRun` (async/persistent) instead of the sync
// `toolsApi.*` shortcuts. The sync API methods are still exported
// for scripts / curl probes; this page does not use them.
import { useToolRun } from '../hooks/useToolRun';
import { ToolRunsPanel } from '../components/ToolRunsPanel';
import { FeatureHint } from '../components/FeatureHint';
import type {
  ToolsDnsResult,
  ToolsPingResult,
  ToolsTracerouteHop,
  ToolsPortScanResult,
  ToolsMtuResult,
} from '../types';

// ---------------------------------------------------------------------------
// Input validation helpers (client-side; backend always re-validates)
// ---------------------------------------------------------------------------

/** Accept a valid hostname or IPv4/IPv6 address. */
const HOSTNAME_RE = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$|^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+$/;

function validateHostname(val: string): string | null {
  const trimmed = val.trim();
  if (!trimmed) return 'Target is required';
  if (!HOSTNAME_RE.test(trimmed)) return 'Enter a valid hostname or IP address';
  return null;
}

/**
 * Validate a port spec string: comma-separated ports or a single N-M range.
 * Max 100 unique ports.
 */
function validatePortSpec(val: string): string | null {
  const trimmed = val.trim();
  if (!trimmed) return 'Port spec is required (e.g. 22,80,443 or 1-1024)';

  // Range form: N-M
  const rangeMatch = /^(\d+)-(\d+)$/.exec(trimmed);
  if (rangeMatch) {
    const lo = parseInt(rangeMatch[1], 10);
    const hi = parseInt(rangeMatch[2], 10);
    if (lo < 1 || hi > 65535 || lo > hi) return 'Port range out of bounds (1-65535, lo <= hi)';
    if (hi - lo + 1 > 100) return 'Port range must cover at most 100 ports';
    return null;
  }

  // Comma-separated
  const parts = trimmed.split(',').map((p) => p.trim());
  if (parts.length > 100) return 'Maximum 100 ports per scan';
  for (const p of parts) {
    const n = parseInt(p, 10);
    if (!/^\d+$/.test(p) || n < 1 || n > 65535) {
      return `Invalid port: "${p}" - must be 1-65535`;
    }
  }
  return null;
}

function validateCount(val: string): string | null {
  const n = parseInt(val, 10);
  if (isNaN(n) || n < 1 || n > 20) return 'Count must be 1-20';
  return null;
}

// ---------------------------------------------------------------------------
// Tab panel
// ---------------------------------------------------------------------------

interface TabPanelProps {
  value: number;
  index: number;
  children: React.ReactNode;
}

const TabPanel: React.FC<TabPanelProps> = ({ value, index, children }) => (
  <Box role="tabpanel" hidden={value !== index} sx={{ pt: 3 }}>
    {value === index && children}
  </Box>
);

// ---------------------------------------------------------------------------
// DNS tab
// ---------------------------------------------------------------------------

const DnsTab: React.FC = () => {
  const [name, setName] = useState('');
  const [resolvers, setResolvers] = useState('');
  const [nameError, setNameError] = useState<string | null>(null);

  // Uses the async tool-run flow instead of sync `toolsApi.dns`.
  // The hook kicks off a tool_runs row, polls until it terminates, and
  // surfaces `run` (status / result / error) so the inline panel renders.
  // Navigating away does NOT cancel the run; the row remains in
  // tool_runs and the Recent Runs panel will surface it on return.
  const { submit, run, loading, error } = useToolRun('dns');

  const handleRun = async () => {
    const ne = validateHostname(name);
    setNameError(ne);
    if (ne) return;
    await submit({
      name: name.trim(),
      resolvers: resolvers.trim() || undefined,
    });
  };

  const results = (run && run.status === 'done' ? run.result : null) as
    | ToolsDnsResult[]
    | null;

  return (
    <Box>
      <Typography variant="h6" sx={{ mb: 2 }}>DNS Lookup</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Resolve a hostname against multiple DNS resolvers and compare latency.
        Default resolvers: 1.1.1.1, 8.8.8.8, 9.9.9.9. The result is saved to
        your Recent runs above so you can browse to another page and come
        back to it. Press Enter in any field to run.
      </Typography>
      <Box
        component="form"
        onSubmit={(e: React.FormEvent) => { e.preventDefault(); handleRun(); }}
        sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', alignItems: 'flex-start', mb: 2 }}
      >
        <TextField
          label="Hostname"
          value={name}
          onChange={(e) => { setName(e.target.value); setNameError(null); }}
          placeholder="example.com"
          error={!!nameError}
          helperText={nameError || 'Hostname to resolve'}
          sx={{ flex: '1 1 220px' }}
          slotProps={{
            htmlInput: { autoComplete: 'off' }
          }}
        />
        <TextField
          label="Resolvers (optional)"
          value={resolvers}
          onChange={(e) => setResolvers(e.target.value)}
          placeholder="1.1.1.1,8.8.8.8"
          helperText="Comma-separated resolver IPs"
          sx={{ flex: '1 1 220px' }}
          slotProps={{
            htmlInput: { autoComplete: 'off' }
          }}
        />
        <Tooltip title="Run DNS lookup in the background">
          <span>
            <Button
              type="submit"
              variant="contained"
              startIcon={loading ? <CircularProgress size={18} color="inherit" /> : <RunIcon />}
              disabled={loading}
              sx={{ mt: 1 }}
            >
              {loading ? 'Running...' : 'Run'}
            </Button>
          </span>
        </Tooltip>
      </Box>
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      {run && run.status === 'running' && (
        <Alert severity="info" sx={{ mb: 2 }}>
          Started at {new Date(run.started_at).toLocaleTimeString()}. You can
          navigate away - the result will appear in Recent runs.
        </Alert>
      )}
      {results && (
        <Paper variant="outlined">
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontWeight: 600 }}>Resolver</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>IP</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>Latency (ms)</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>Error</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {results.map((r, i) => (
                <TableRow key={i}>
                  <TableCell>{r.resolver}</TableCell>
                  <TableCell>{r.ip ?? '-'}</TableCell>
                  <TableCell>{r.latency_ms != null ? r.latency_ms.toFixed(1) : '-'}</TableCell>
                  <TableCell>
                    {r.error ? (
                      <Typography variant="caption" color="error">{r.error}</Typography>
                    ) : '-'}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Paper>
      )}
    </Box>
  );
};

// ---------------------------------------------------------------------------
// Ping tab
// ---------------------------------------------------------------------------

const PingTab: React.FC = () => {
  const [target, setTarget] = useState('');
  const [count, setCount] = useState('4');
  const [targetError, setTargetError] = useState<string | null>(null);
  const [countError, setCountError] = useState<string | null>(null);

  // Async tool-run flow. See DnsTab above for the pattern.
  const { submit, run, loading, error } = useToolRun('ping');

  const handleRun = async () => {
    const te = validateHostname(target);
    const ce = validateCount(count);
    setTargetError(te);
    setCountError(ce);
    if (te || ce) return;
    await submit({ target: target.trim(), count: parseInt(count, 10) });
  };

  const result = (run && run.status === 'done' ? run.result : null) as
    | ToolsPingResult
    | null;

  return (
    <Box>
      <Typography variant="h6" sx={{ mb: 2 }}>Ping</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Send ICMP echo requests and measure round-trip statistics.
        Saved to Recent runs - navigate away and come back any time.
        Press Enter in any field to run.
      </Typography>
      <Box
        component="form"
        onSubmit={(e: React.FormEvent) => { e.preventDefault(); handleRun(); }}
        sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', alignItems: 'flex-start', mb: 2 }}
      >
        <TextField
          label="Target"
          value={target}
          onChange={(e) => { setTarget(e.target.value); setTargetError(null); }}
          placeholder="192.168.1.1 or example.com"
          error={!!targetError}
          helperText={targetError || 'Hostname or IP address'}
          sx={{ flex: '1 1 220px' }}
          slotProps={{
            htmlInput: { autoComplete: 'off' }
          }}
        />
        <TextField
          label="Count"
          type="number"
          value={count}
          onChange={(e) => { setCount(e.target.value); setCountError(null); }}
          error={!!countError}
          helperText={countError || 'Packets to send (1-20)'}
          sx={{ width: 120 }}
          slotProps={{
            htmlInput: { min: 1, max: 20 }
          }}
        />
        <Tooltip title="Run ping in the background">
          <span>
            <Button
              type="submit"
              variant="contained"
              startIcon={loading ? <CircularProgress size={18} color="inherit" /> : <RunIcon />}
              disabled={loading}
              sx={{ mt: 1 }}
            >
              {loading ? 'Running...' : 'Run'}
            </Button>
          </span>
        </Tooltip>
      </Box>
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      {run && run.status === 'running' && (
        <Alert severity="info" sx={{ mb: 2 }}>
          Started at {new Date(run.started_at).toLocaleTimeString()}. You can
          navigate away - the result will appear in Recent runs.
        </Alert>
      )}
      {result && (
        <Paper variant="outlined" sx={{ p: 2 }}>
          <Typography variant="subtitle1" sx={{ mb: 1 }}>{result.target}</Typography>
          <Box sx={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
            <Box>
              <Typography variant="caption" color="text.secondary">Sent</Typography>
              <Typography>{result.sent}</Typography>
            </Box>
            <Box>
              <Typography variant="caption" color="text.secondary">Received</Typography>
              <Typography>{result.received}</Typography>
            </Box>
            <Box>
              <Typography variant="caption" color="text.secondary">Loss</Typography>
              <Typography>{result.loss_percent.toFixed(1)}%</Typography>
            </Box>
            <Box>
              <Typography variant="caption" color="text.secondary">Avg (ms)</Typography>
              <Typography>{result.avg_ms != null ? result.avg_ms.toFixed(2) : '-'}</Typography>
            </Box>
            <Box>
              <Typography variant="caption" color="text.secondary">Min (ms)</Typography>
              <Typography>{result.min_ms != null ? result.min_ms.toFixed(2) : '-'}</Typography>
            </Box>
            <Box>
              <Typography variant="caption" color="text.secondary">Max (ms)</Typography>
              <Typography>{result.max_ms != null ? result.max_ms.toFixed(2) : '-'}</Typography>
            </Box>
          </Box>
        </Paper>
      )}
    </Box>
  );
};

// ---------------------------------------------------------------------------
// Traceroute tab
// ---------------------------------------------------------------------------

const TracerouteTab: React.FC = () => {
  const [target, setTarget] = useState('');
  const [targetError, setTargetError] = useState<string | null>(null);

  // Async tool-run flow.
  const { submit, run, loading, error } = useToolRun('traceroute');

  const handleRun = async () => {
    const te = validateHostname(target);
    setTargetError(te);
    if (te) return;
    await submit({ target: target.trim() });
  };

  const results = (run && run.status === 'done' ? run.result : null) as
    | ToolsTracerouteHop[]
    | null;

  return (
    <Box>
      <Typography variant="h6" sx={{ mb: 2 }}>Traceroute</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Trace the network path to a target and show per-hop latency. Traceroute
        can take up to a minute; the run continues in the background if you
        navigate away. Press Enter to run.
      </Typography>
      <Box
        component="form"
        onSubmit={(e: React.FormEvent) => { e.preventDefault(); handleRun(); }}
        sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', alignItems: 'flex-start', mb: 2 }}
      >
        <TextField
          label="Target"
          value={target}
          onChange={(e) => { setTarget(e.target.value); setTargetError(null); }}
          placeholder="8.8.8.8 or example.com"
          error={!!targetError}
          helperText={targetError || 'Hostname or IP address'}
          sx={{ flex: '1 1 220px' }}
          slotProps={{
            htmlInput: { autoComplete: 'off' }
          }}
        />
        <Tooltip title="Run traceroute in the background">
          <span>
            <Button
              type="submit"
              variant="contained"
              startIcon={loading ? <CircularProgress size={18} color="inherit" /> : <RunIcon />}
              disabled={loading}
              sx={{ mt: 1 }}
            >
              {loading ? 'Running...' : 'Run'}
            </Button>
          </span>
        </Tooltip>
      </Box>
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      {run && run.status === 'running' && (
        <Alert severity="info" sx={{ mb: 2 }}>
          Started at {new Date(run.started_at).toLocaleTimeString()}. Traceroute
          can take a while; you can navigate away and check Recent runs.
        </Alert>
      )}
      {results && (
        <Paper variant="outlined">
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontWeight: 600 }}>Hop</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>IP</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>Latency (ms)</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {results.map((r, i) => (
                <TableRow key={i}>
                  <TableCell>{r.hop}</TableCell>
                  <TableCell>{r.ip ?? '*'}</TableCell>
                  <TableCell>{r.latency_ms != null ? r.latency_ms.toFixed(1) : '*'}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Paper>
      )}
    </Box>
  );
};

// ---------------------------------------------------------------------------
// Port Scan tab
// ---------------------------------------------------------------------------

const PortScanTab: React.FC = () => {
  const [target, setTarget] = useState('');
  const [ports, setPorts] = useState('22,80,443');
  const [targetError, setTargetError] = useState<string | null>(null);
  const [portsError, setPortsError] = useState<string | null>(null);

  // Async tool-run flow. Backend kind is `port_scan` (underscore)
  // to match the Pydantic body model and the existing param-model map.
  const { submit, run, loading, error } = useToolRun('port_scan');

  const handleRun = async () => {
    const te = validateHostname(target);
    const pe = validatePortSpec(ports);
    setTargetError(te);
    setPortsError(pe);
    if (te || pe) return;
    await submit({ target: target.trim(), ports: ports.trim() });
  };

  const results = (run && run.status === 'done' ? run.result : null) as
    | ToolsPortScanResult[]
    | null;

  return (
    <Box>
      <Typography variant="h6" sx={{ mb: 2 }}>Port Scan</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        TCP connect scan to check if specific ports are open. Max 100 ports per
        scan. Runs in the background; the result is saved to Recent runs.
        Press Enter to run.
      </Typography>
      <Box
        component="form"
        onSubmit={(e: React.FormEvent) => { e.preventDefault(); handleRun(); }}
        sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', alignItems: 'flex-start', mb: 2 }}
      >
        <TextField
          label="Target"
          value={target}
          onChange={(e) => { setTarget(e.target.value); setTargetError(null); }}
          placeholder="192.168.1.1"
          error={!!targetError}
          helperText={targetError || 'Hostname or IP address'}
          sx={{ flex: '1 1 220px' }}
          slotProps={{
            htmlInput: { autoComplete: 'off' }
          }}
        />
        <TextField
          label="Ports"
          value={ports}
          onChange={(e) => { setPorts(e.target.value); setPortsError(null); }}
          placeholder="22,80,443"
          error={!!portsError}
          helperText={portsError || 'Comma-separated or range (e.g. 1-1024, max 100 ports)'}
          sx={{ flex: '1 1 220px' }}
          slotProps={{
            htmlInput: { autoComplete: 'off' }
          }}
        />
        <Tooltip title="Run port scan in the background">
          <span>
            <Button
              type="submit"
              variant="contained"
              startIcon={loading ? <CircularProgress size={18} color="inherit" /> : <RunIcon />}
              disabled={loading}
              sx={{ mt: 1 }}
            >
              {loading ? 'Running...' : 'Run'}
            </Button>
          </span>
        </Tooltip>
      </Box>
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      {run && run.status === 'running' && (
        <Alert severity="info" sx={{ mb: 2 }}>
          Started at {new Date(run.started_at).toLocaleTimeString()}. You can
          navigate away - the result will appear in Recent runs.
        </Alert>
      )}
      {results && (
        <Paper variant="outlined">
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ fontWeight: 600 }}>Port</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>Status</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>Latency (ms)</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {results.map((r, i) => (
                <TableRow key={i}>
                  <TableCell>{r.port}</TableCell>
                  <TableCell>
                    <Typography
                      variant="body2"
                      color={r.status === 'open' ? 'success.main' : 'text.secondary'}
                      sx={{ fontWeight: r.status === 'open' ? 600 : 400 }}
                    >
                      {r.status}
                    </Typography>
                  </TableCell>
                  <TableCell>{r.latency_ms != null ? r.latency_ms.toFixed(1) : '-'}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Paper>
      )}
    </Box>
  );
};

// ---------------------------------------------------------------------------
// MTU tab
// ---------------------------------------------------------------------------

const MtuTab: React.FC = () => {
  const [target, setTarget] = useState('');
  const [targetError, setTargetError] = useState<string | null>(null);

  // Async tool-run flow.
  const { submit, run, loading, error } = useToolRun('mtu');

  const handleRun = async () => {
    const te = validateHostname(target);
    setTargetError(te);
    if (te) return;
    await submit({ target: target.trim() });
  };

  const result = (run && run.status === 'done' ? run.result : null) as
    | ToolsMtuResult
    | null;

  return (
    <Box>
      <Typography variant="h6" sx={{ mb: 2 }}>MTU Probe</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Estimate the path MTU using binary-search ICMP probes with the DF (do-not-fragment)
        bit set. Requires raw socket access on the server. Runs in the
        background; result is saved to Recent runs. Press Enter to run.
      </Typography>
      <Box
        component="form"
        onSubmit={(e: React.FormEvent) => { e.preventDefault(); handleRun(); }}
        sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', alignItems: 'flex-start', mb: 2 }}
      >
        <TextField
          label="Target"
          value={target}
          onChange={(e) => { setTarget(e.target.value); setTargetError(null); }}
          placeholder="8.8.8.8"
          error={!!targetError}
          helperText={targetError || 'Hostname or IP address'}
          sx={{ flex: '1 1 220px' }}
          slotProps={{
            htmlInput: { autoComplete: 'off' }
          }}
        />
        <Tooltip title="Run MTU probe in the background">
          <span>
            <Button
              type="submit"
              variant="contained"
              startIcon={loading ? <CircularProgress size={18} color="inherit" /> : <RunIcon />}
              disabled={loading}
              sx={{ mt: 1 }}
            >
              {loading ? 'Running...' : 'Run'}
            </Button>
          </span>
        </Tooltip>
      </Box>
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      {run && run.status === 'running' && (
        <Alert severity="info" sx={{ mb: 2 }}>
          Started at {new Date(run.started_at).toLocaleTimeString()}. You can
          navigate away - the result will appear in Recent runs.
        </Alert>
      )}
      {result && (
        <Paper variant="outlined" sx={{ p: 2 }}>
          <Box sx={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
            <Box>
              <Typography variant="caption" color="text.secondary">Path MTU</Typography>
              <Typography variant="h5">
                {result.path_mtu != null ? `${result.path_mtu} bytes` : 'Unknown'}
              </Typography>
            </Box>
            <Box>
              <Typography variant="caption" color="text.secondary">Fragmentation required</Typography>
              <Typography>{result.fragments ? 'Yes' : 'No'}</Typography>
            </Box>
          </Box>
        </Paper>
      )}
    </Box>
  );
};

// ---------------------------------------------------------------------------
// Main Tools page
// ---------------------------------------------------------------------------

const TOOL_TABS = ['DNS', 'Ping', 'Traceroute', 'Port Scan', 'MTU'] as const;

export const Tools: React.FC = () => {
  const [activeTab, setActiveTab] = useState(0);

  return (
    <Box>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mb: 1 }}>
        <Typography variant="h4" component="h1">
          Network Tools
        </Typography>
        <FeatureHint hint="tools" />
      </Box>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 3 }}>
        Diagnostic utilities run from the NETMapper server. Results reflect the
        network path from the server, not the browser. Runs go to a
        background task and persist - you can browse to another page and
        come back to find the result in Recent runs.
      </Typography>

      <Paper sx={{ width: '100%' }}>
        <Tabs
          value={activeTab}
          onChange={(_, v) => setActiveTab(v)}
          aria-label="Network tool tabs"
          variant="scrollable"
          scrollButtons="auto"
        >
          {TOOL_TABS.map((label) => (
            <Tab key={label} label={label} />
          ))}
        </Tabs>
        <Divider />
        <Box sx={{ p: 3 }}>
          <TabPanel value={activeTab} index={0}><DnsTab /></TabPanel>
          <TabPanel value={activeTab} index={1}><PingTab /></TabPanel>
          <TabPanel value={activeTab} index={2}><TracerouteTab /></TabPanel>
          <TabPanel value={activeTab} index={3}><PortScanTab /></TabPanel>
          <TabPanel value={activeTab} index={4}><MtuTab /></TabPanel>
        </Box>
      </Paper>

      {/* Recent runs panel below the tool tabs so the
          form stays on top and the history scrolls underneath. Polls every 5s. */}
      <Box sx={{ mt: 3 }}>
        <ToolRunsPanel limit={20} />
      </Box>
    </Box>
  );
};
