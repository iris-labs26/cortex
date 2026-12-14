//! RAII terminal lifecycle guard for Ratatui + Crossterm alternate-screen mode.

use crossterm::{
    cursor::{Hide, Show},
    event::{DisableMouseCapture, EnableMouseCapture},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{Terminal, backend::CrosstermBackend};
use std::io::{self, Stdout};

/// Owns raw-mode & alternate-screen state and guarantees clean restoration on `Drop`.
pub struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    /// Enters alternate screen + raw mode and wraps stdout in a Ratatui `Terminal`.
    pub fn new() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen, EnableMouseCapture, Hide) {
            let _ = disable_raw_mode();
            return Err(err);
        }
        let backend = CrosstermBackend::new(stdout);
        let terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(err) => {
                let _ = execute!(
                    io::stdout(),
                    Show,
                    DisableMouseCapture,
                    LeaveAlternateScreen
                );
                let _ = disable_raw_mode();
                return Err(err);
            }
        };
        Ok(Self { terminal })
    }

    /// Mutable access to the underlying Ratatui terminal.
    pub fn terminal_mut(&mut self) -> &mut Terminal<CrosstermBackend<Stdout>> {
        &mut self.terminal
    }
}

/// Returns `true` when the active terminal reliably renders Unicode box/bullet glyphs.
///
/// On Windows, modern terminals (`WT_SESSION`, `TERM_PROGRAM`, `ConEmuANSI`) support full UTF-8;
/// legacy `conhost.exe` raster fonts fall back cleanly to ASCII-safe mask glyphs.
pub fn supports_utf8_glyphs() -> bool {
    #[cfg(windows)]
    {
        std::env::var_os("WT_SESSION").is_some()
            || std::env::var_os("TERM_PROGRAM").is_some()
            || std::env::var_os("ConEmuANSI").is_some()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(
            self.terminal.backend_mut(),
            Show,
            DisableMouseCapture,
            LeaveAlternateScreen
        );
        let _ = self.terminal.show_cursor();
    }
}
