// Styles for Recharts tooltips that follow the MUI theme.
//
// By default Recharts draws the tooltip on a white panel and colours each
// row in its series colour. Those colours fail the 4.5:1 text contrast on
// white (axe), and in dark mode the label inherits the light page text, so
// it is almost invisible on the white panel. The tooltip uses the theme's
// paper and text colours instead; the legend still shows each series colour.
//
// Spread the result on the tooltip: <ChartTooltip {...tooltipStyle} />.
// The values come from theme/dataviz.ts, with the other chart styles.

import { useDataviz } from '../theme/dataviz';

export function useChartTooltipStyle() {
  return useDataviz().tooltip;
}
