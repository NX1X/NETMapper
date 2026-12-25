// MiniMap - thin wrapper around react-flow's built-in MiniMap component.
//
// Default-visible in the bottom-right corner of the canvas.
// Toggleable via a settings icon button (stored in local component state).
// The wrapper exists so Topology.tsx can replace its inline MiniMap usage
// with this component and easily extend the toggle behaviour in the future.

import React, { useState } from 'react';
import { MiniMap as RFMiniMap, type Node } from 'reactflow';
import { IconButton, Tooltip, Box, useTheme } from '@mui/material';
import { Map as MapIcon, MapOutlined as MapOutlinedIcon } from '@mui/icons-material';

interface TopologyMiniMapProps {
  // Called with a node; should return a fill colour for the mini-map shape.
  nodeColor?: (node: Node) => string;
}

export const TopologyMiniMap: React.FC<TopologyMiniMapProps> = ({ nodeColor }) => {
  const [visible, setVisible] = useState(true);
  const nm = useTheme().nm;

  return (
    <>
      {/* Toggle button overlaid on the canvas - positioned just above
          the react-flow Controls which sit at bottom-left. */}
      <Box
        sx={{
          position: 'absolute',
          bottom: 10,
          left: 60,
          zIndex: 5,
        }}
      >
        <Tooltip title={visible ? 'Hide mini-map' : 'Show mini-map'}>
          <IconButton
            size="small"
            onClick={() => setVisible((v) => !v)}
            aria-label={visible ? 'hide mini-map' : 'show mini-map'}
            sx={{
              background: nm.surfaceRaised,
              color: nm.text,
              border: `1px solid ${nm.border}`,
              '&:hover': { background: nm.surfaceBand },
            }}
          >
            {visible ? <MapIcon fontSize="small" /> : <MapOutlinedIcon fontSize="small" />}
          </IconButton>
        </Tooltip>
      </Box>

      {visible && (
        <RFMiniMap
          nodeColor={nodeColor}
          nodeStrokeColor={nm.diagramNode}
          maskColor={nm.mode === 'dark' ? 'rgba(20, 24, 30, 0.6)' : 'rgba(247, 244, 238, 0.6)'}
          pannable
          zoomable
          style={{
            bottom: 48,
            right: 10,
            background: nm.surfaceRaised,
            border: `1px solid ${nm.border}`,
            borderRadius: 8,
          }}
        />
      )}
    </>
  );
};
