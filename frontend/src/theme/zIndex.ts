// Canonical z-index registry for NETMapper overlays.
//
// All overlay components must import from this module instead of using inline
// numbers.  Values are aligned with MUI defaults (modal=1300, tooltip=1500)
// so custom overlays stack predictably relative to built-in MUI components.
//
// Stack order (lowest -> highest):
//   appBar < drawer < modal/dialog < snackbar/toast < tooltip < commandPalette < pageTour

export const Z_INDEX = {
  /** MUI AppBar default (1100). */
  appBar: 1100,
  /** MUI Drawer default (1200). */
  drawer: 1200,
  /** MUI Modal / Dialog default (1300). */
  modal: 1300,
  /** MUI Snackbar default (1400). Toasts use Snackbar so they appear above modals. */
  snackbar: 1400,
  /** MUI Tooltip default (1500). */
  tooltip: 1500,
  /** Command palette - sits above tooltips but below the tour overlay. */
  commandPalette: 1600,
  /** PageTour backdrop - above the command palette so the tour has full focus. */
  pageTourBackdrop: 1700,
  /** PageTour floating card - one step above the backdrop. */
  pageTourCard: 1701,
} as const;
