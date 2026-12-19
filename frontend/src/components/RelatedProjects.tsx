// RelatedProjects - short list of links to the planned companion
// repositories (CLI, extension SDK, extension catalog). The URLs live in
// branding.ts. Shown in the About dialog and the Settings About tab.

import React from 'react';
import { Box, Chip, Link, Typography } from '@mui/material';
import { RELATED_PROJECTS } from '../branding';

export const RelatedProjects: React.FC = () => (
  <Box data-testid="related-projects">
    <Typography
      variant="caption"
      component="h3"
      sx={{ color: 'text.secondary', display: 'block' }}
    >
      Related projects
    </Typography>
    <Box component="ul" sx={{ listStyle: 'none', p: 0, m: 0, mt: 0.5 }}>
      {RELATED_PROJECTS.map((project) => (
        <Box component="li" key={project.url} sx={{ mb: 1 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <Link
              href={project.url}
              target="_blank"
              rel="noopener noreferrer"
              variant="body2"
            >
              {project.name}
            </Link>
            <Chip label="planned" size="small" variant="outlined" />
          </Box>
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            {project.description}
          </Typography>
        </Box>
      ))}
    </Box>
  </Box>
);
