// KPI tile: the label on top, the number in the serif `kpi` variant in the
// body text colour, then an optional one-line note. The tile colour marks
// the icon only, never the number.

import React from 'react';
import { Card, CardContent, Typography, Box } from '@mui/material';

interface StatCardProps {
  title: string;
  value: string | number;
  subtitle?: string;
  icon?: React.ReactNode;
  /** Icon colour: a theme palette path such as `success.main`. */
  color?: string;
}

export const StatCard: React.FC<StatCardProps> = ({ title, value, subtitle, icon, color }) => {
  return (
    <Card sx={{ height: '100%' }}>
      <CardContent>
        <Box
          sx={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'flex-start',
            gap: 1,
          }}>
          <Box sx={{ minWidth: 0 }}>
            <Typography
              variant="overline"
              component="div"
              sx={{ color: 'text.secondary', mb: 0.5 }}
            >
              {title}
            </Typography>
            <Typography
              variant="kpi"
              component="div"
              data-testid="kpi-value"
              sx={{ color: 'text.primary', overflowWrap: 'anywhere' }}
            >
              {value}
            </Typography>
            {subtitle && (
              <Typography variant="caption" component="div" sx={{ color: 'text.secondary', mt: 1 }}>
                {subtitle}
              </Typography>
            )}
          </Box>
          {icon && (
            <Box aria-hidden sx={{ color: color || 'primary.main', fontSize: 40, display: 'flex' }}>
              {icon}
            </Box>
          )}
        </Box>
      </CardContent>
    </Card>
  );
};
