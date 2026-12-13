// PathTraceDialog - L2 path-trace between two switches via BFS on the neighbor graph.
//
// Opens a dialog where the user picks a start and end switch from autocomplete
// inputs. On submit, BFS traverses the in-memory neighbor graph and returns the
// list of hops (switches + ports) between the two nodes.
//
// The traced path is returned via onPathFound so the parent (Topology.tsx) can
// highlight the relevant nodes and edges on the canvas.
//
// "Copy path as text" copies a human-readable string like:
//   sw1 -> ge-0/0/4 -> sw2 -> et-0/0/1 -> sw3

import React, { useCallback, useMemo, useState } from 'react';
import {
  Autocomplete,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  ContentCopy as CopyIcon,
  SwapHoriz as TraceIcon,
} from '@mui/icons-material';
import type { Neighbor, Switch } from '../../types';

export interface PathHop {
  switchId: number;
  switchName: string;
  exitPort: string | null;
  enterPort: string | null;
}

export interface PathTraceDialogProps {
  open: boolean;
  onClose: () => void;
  switches: Switch[];
  neighbors: Neighbor[];
  onPathFound: (path: PathHop[] | null) => void;
}

// Build an adjacency map: switchId -> [{neighbor switchId, localPort, neighborPort}]
interface AdjEntry {
  switchId: number;
  localPort: string;
  neighborPort: string | null;
}

function buildAdjacency(
  switches: Switch[],
  neighbors: Neighbor[]
): Map<number, AdjEntry[]> {
  const switchByIp = new Map<string, number>();
  switches.forEach((sw) => switchByIp.set(sw.ip_address, sw.id));

  const adj = new Map<number, AdjEntry[]>();
  switches.forEach((sw) => adj.set(sw.id, []));

  neighbors.forEach((n) => {
    if (!n.neighbor_ip) return;
    const neighborId = switchByIp.get(n.neighbor_ip);
    if (neighborId === undefined) return;

    adj.get(n.switch_id)?.push({
      switchId: neighborId,
      localPort: n.local_port,
      neighborPort: n.neighbor_port,
    });
  });

  return adj;
}

// BFS between startId and endId. Returns ordered list of PathHop or null when
// there is no path.
function bfsPath(
  startId: number,
  endId: number,
  adj: Map<number, AdjEntry[]>,
  switchById: Map<number, Switch>
): PathHop[] | null {
  if (startId === endId) {
    const sw = switchById.get(startId);
    if (!sw) return null;
    return [{ switchId: startId, switchName: sw.name, exitPort: null, enterPort: null }];
  }

  // BFS: queue of [nodeId, path-so-far-as-PathHop[]]
  const visited = new Set<number>([startId]);
  const startSw = switchById.get(startId);
  if (!startSw) return null;

  const initialHop: PathHop = { switchId: startId, switchName: startSw.name, exitPort: null, enterPort: null };
  const queue: Array<[number, PathHop[]]> = [[startId, [initialHop]]];

  while (queue.length > 0) {
    const [current, path] = queue.shift()!;
    const edges = adj.get(current) ?? [];

    for (const edge of edges) {
      if (visited.has(edge.switchId)) continue;
      visited.add(edge.switchId);

      const neighborSw = switchById.get(edge.switchId);
      if (!neighborSw) continue;

      // Annotate the last hop with the exit port.
      const updatedPath = [...path];
      updatedPath[updatedPath.length - 1] = {
        ...updatedPath[updatedPath.length - 1],
        exitPort: edge.localPort,
      };

      const newHop: PathHop = {
        switchId: edge.switchId,
        switchName: neighborSw.name,
        exitPort: null,
        enterPort: edge.neighborPort,
      };

      const newPath = [...updatedPath, newHop];

      if (edge.switchId === endId) {
        return newPath;
      }

      queue.push([edge.switchId, newPath]);
    }
  }

  return null; // no path found
}

// Format the path as human-readable text for the clipboard.
function formatPath(path: PathHop[]): string {
  if (path.length === 0) return '';
  const parts: string[] = [path[0].switchName];
  for (let i = 0; i < path.length - 1; i++) {
    const hop = path[i];
    const next = path[i + 1];
    if (hop.exitPort) parts.push(hop.exitPort);
    if (next.enterPort) parts.push(next.enterPort);
    parts.push(next.switchName);
  }
  return parts.join(' -> ');
}

export const PathTraceDialog: React.FC<PathTraceDialogProps> = ({
  open,
  onClose,
  switches,
  neighbors,
  onPathFound,
}) => {
  const [startSwitch, setStartSwitch] = useState<Switch | null>(null);
  const [endSwitch, setEndSwitch] = useState<Switch | null>(null);
  const [tracedPath, setTracedPath] = useState<PathHop[] | null>(null);
  const [noPath, setNoPath] = useState(false);
  const [copied, setCopied] = useState(false);

  const adj = useMemo(
    () => buildAdjacency(switches, neighbors),
    [switches, neighbors]
  );
  const switchById = useMemo(() => {
    const m = new Map<number, Switch>();
    switches.forEach((sw) => m.set(sw.id, sw));
    return m;
  }, [switches]);

  const handleTrace = useCallback(() => {
    if (!startSwitch || !endSwitch) return;
    const path = bfsPath(startSwitch.id, endSwitch.id, adj, switchById);
    setTracedPath(path);
    setNoPath(path === null);
    onPathFound(path);
  }, [startSwitch, endSwitch, adj, switchById, onPathFound]);

  const handleCopyPath = useCallback(() => {
    if (!tracedPath) return;
    const text = formatPath(tracedPath);
    navigator.clipboard.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  }, [tracedPath]);

  const handleClose = () => {
    setStartSwitch(null);
    setEndSwitch(null);
    setTracedPath(null);
    setNoPath(false);
    setCopied(false);
    onClose();
  };

  const pathText = tracedPath ? formatPath(tracedPath) : '';

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <DialogTitle sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
        <TraceIcon />
        Trace L2 Path
      </DialogTitle>
      <DialogContent>
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, mt: 0.5 }}>
          <Autocomplete
            options={switches}
            getOptionLabel={(sw) => `${sw.name} (${sw.ip_address})`}
            value={startSwitch}
            onChange={(_, v) => {
              setStartSwitch(v);
              setTracedPath(null);
              setNoPath(false);
            }}
            renderInput={(params) => (
              <TextField
                {...params}
                label="Start switch"
                size="small"
                slotProps={{
                  ...params.slotProps,
                  htmlInput: { ...params.slotProps.htmlInput, 'aria-label': 'start switch' }
                }}
              />
            )}
          />
          <Autocomplete
            options={switches}
            getOptionLabel={(sw) => `${sw.name} (${sw.ip_address})`}
            value={endSwitch}
            onChange={(_, v) => {
              setEndSwitch(v);
              setTracedPath(null);
              setNoPath(false);
            }}
            renderInput={(params) => (
              <TextField
                {...params}
                label="End switch"
                size="small"
                slotProps={{
                  ...params.slotProps,
                  htmlInput: { ...params.slotProps.htmlInput, 'aria-label': 'end switch' }
                }}
              />
            )}
          />

          {/* Results */}
          {noPath && (
            <Typography variant="body2" sx={{
              color: "warning.main"
            }}>
              No L2 path found between the selected switches.
            </Typography>
          )}

          {tracedPath && tracedPath.length > 0 && (
            <>
              <Divider />
              <Box>
                <Typography variant="subtitle2" gutterBottom>
                  Path ({tracedPath.length} hop{tracedPath.length !== 1 ? 's' : ''}):
                </Typography>
                <Box
                  sx={{
                    fontFamily: 'monospace',
                    fontSize: '0.8rem',
                    background: (t) => t.palette.action.hover,
                    borderRadius: 1,
                    p: 1,
                    overflowX: 'auto',
                    whiteSpace: 'pre-wrap',
                    wordBreak: 'break-all',
                  }}
                >
                  {pathText}
                </Box>
              </Box>
            </>
          )}
        </Box>
      </DialogContent>
      <DialogActions>
        {tracedPath && (
          <Tooltip title={copied ? 'Copied!' : 'Copy path as text'}>
            <Button
              startIcon={<CopyIcon />}
              onClick={handleCopyPath}
              size="small"
            >
              {copied ? 'Copied' : 'Copy path'}
            </Button>
          </Tooltip>
        )}
        <Button
          variant="contained"
          onClick={handleTrace}
          disabled={!startSwitch || !endSwitch}
        >
          Trace
        </Button>
        <Button onClick={handleClose}>Close</Button>
      </DialogActions>
    </Dialog>
  );
};
