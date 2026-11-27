import { createTheme } from '@mui/material/styles';
export const theme = createTheme({
  palette: { mode: 'light', primary: { main: '#263d49' }, background: { default: '#f6f7f8', paper: '#ffffff' }, text: { primary: '#202830', secondary: '#58636d' }, error: { main: '#b3261e' } },
  typography: { fontFamily: 'system-ui, -apple-system, "Segoe UI", sans-serif', fontSize: 14, h1: { fontSize: '1.125rem', fontWeight: 650 }, h2: { fontSize: '1rem', fontWeight: 650 }, button: { textTransform: 'none' } },
  shape: { borderRadius: 4 },
  components: { MuiButton: { defaultProps: { size: 'small', disableElevation: true } }, MuiTextField: { defaultProps: { size: 'small' } }, MuiTableCell: { defaultProps: { size: 'small' } }, MuiDialog: { defaultProps: { fullWidth: true, maxWidth: 'sm' } } },
});
