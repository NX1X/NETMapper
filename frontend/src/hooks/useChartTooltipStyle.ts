// Styles for Recharts tooltips that follow the MUI theme.
//
// By default Recharts draws the tooltip on a white panel and colours each
// row in its series colour. Those colours fail the 4.5:1 text contrast on
// white (axe), and in dark mode the label inherits the light page text, so
// it is almost invisible on the white panel. The tooltip uses the theme's
// paper and text colours instead; the legend still shows each series colour.
//
// Spread the result on the tooltip: <ChartTooltip {...tooltipStyle} />.

import { useTheme } from '@mui/material';

export function useChartTooltipStyle() {
  const theme = useTheme();
  const text = { color: theme.palette.text.primary };
  return {
    contentStyle: {
      ...text,
      backgroundColor: theme.palette.background.paper,
      borderColor: theme.palette.divider,
    },
    itemStyle: text,
    labelStyle: text,
  };
}
