//! # SECURE MASKED PASSPHRASE PROMPTER
//!
//! Cross-platform `crossterm` raw-mode TTY prompter that writes prompts and `*`
//! masks to `stderr` (keeping `stdout` clean for piped/headless reports) and
//! zeroizes buffers on cancel or mismatch.

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use std::io::{self, IsTerminal, Write};
use std::time::Duration;
use zeroize::Zeroize;

/// Result of an interactive encryption passphrase prompt with confirmation.
#[derive(Debug, PartialEq, Eq)]
pub enum PromptOutcome {
    /// Operator entered and confirmed a non-empty passphrase.
    Entered(String),
    /// Operator pressed Enter on an empty line when empty fallback is permitted.
    Empty,
    /// Operator cancelled via Esc / Ctrl+C or exceeded confirmation retries.
    Cancelled,
}

struct RawModeGuard;

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
    }
}

#[derive(Debug, PartialEq, Eq)]
enum KeyStep {
    Continue,
    Submit,
    Cancel,
    BackspacePopped,
    Appended,
}

fn process_key_event(buf: &mut String, key: KeyEvent) -> KeyStep {
    if key.kind != KeyEventKind::Press {
        return KeyStep::Continue;
    }
    match key.code {
        KeyCode::Enter => KeyStep::Submit,
        KeyCode::Esc => {
            buf.zeroize();
            KeyStep::Cancel
        }
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            buf.zeroize();
            KeyStep::Cancel
        }
        KeyCode::Backspace => {
            if buf.pop().is_some() {
                KeyStep::BackspacePopped
            } else {
                KeyStep::Continue
            }
        }
        KeyCode::Char(ch)
            if !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
        {
            buf.push(ch);
            KeyStep::Appended
        }
        _ => KeyStep::Continue,
    }
}

/// Prompts on `stderr` for a single masked passphrase line.
///
/// Returns `Ok(Some(pass))` for non-empty input, `Ok(None)` for empty Enter,
/// or `Err(())` when cancelled via Esc/Ctrl+C or if raw mode cannot be enabled.
fn read_masked_line(prompt: &str) -> Result<Option<String>, ()> {
    if !io::stdin().is_terminal() {
        return Err(());
    }

    eprint!("{prompt}");
    let _ = io::stderr().flush();

    enable_raw_mode().map_err(|_| ())?;
    let _raw = RawModeGuard;

    // Drain any residual key events (e.g. Windows Enter KeyEventKind::Release from launching command).
    while event::poll(Duration::ZERO).unwrap_or(false) {
        let _ = event::read();
    }

    let mut buf = String::new();
    loop {
        let Ok(ev) = event::read() else {
            buf.zeroize();
            return Err(());
        };
        if let Event::Key(key) = ev {
            match process_key_event(&mut buf, key) {
                KeyStep::Continue => {}
                KeyStep::Appended => {
                    eprint!("*");
                    let _ = io::stderr().flush();
                }
                KeyStep::BackspacePopped => {
                    eprint!("\x08 \x08");
                    let _ = io::stderr().flush();
                }
                KeyStep::Submit => {
                    eprint!("\r\n");
                    let _ = io::stderr().flush();
                    if buf.is_empty() {
                        return Ok(None);
                    }
                    return Ok(Some(buf));
                }
                KeyStep::Cancel => {
                    eprint!("\r\n");
                    let _ = io::stderr().flush();
                    return Err(());
                }
            }
        }
    }
}

/// Prompts the operator on an interactive TTY for a masked passphrase without echoing plaintext.
///
/// Returns `None` if cancelled or if an empty line is submitted.
pub fn prompt_passphrase_masked(prompt: &str) -> Option<String> {
    read_masked_line(prompt).ok().flatten()
}

/// Prompts for a new encryption passphrase with a confirmation check (up to 3 attempts).
///
/// When `allow_empty` is `true` (e.g., Windows host-bound fallback), pressing Enter on an
/// empty line returns `PromptOutcome::Empty`.
#[allow(dead_code)]
pub fn prompt_passphrase_with_confirm(allow_empty: bool) -> PromptOutcome {
    let first_prompt = if allow_empty {
        "[?] Enter encryption passphrase (Enter for host-bound, Esc to cancel): "
    } else {
        "[?] Enter encryption passphrase (Esc to cancel): "
    };

    for _attempt in 0..3 {
        let first = match read_masked_line(first_prompt) {
            Ok(Some(pass)) => pass,
            Ok(None) => {
                if allow_empty {
                    return PromptOutcome::Empty;
                }
                eprintln!("[!] Passphrase cannot be empty.");
                continue;
            }
            Err(()) => return PromptOutcome::Cancelled,
        };

        let confirm = match read_masked_line("[?] Confirm encryption passphrase: ") {
            Ok(Some(c)) => c,
            Ok(None) => {
                let mut f = first;
                f.zeroize();
                eprintln!("[!] Passphrases did not match. Try again.");
                continue;
            }
            Err(()) => {
                let mut f = first;
                f.zeroize();
                return PromptOutcome::Cancelled;
            }
        };

        if first == confirm {
            let mut c = confirm;
            c.zeroize();
            return PromptOutcome::Entered(first);
        }

        let mut f = first;
        let mut c = confirm;
        f.zeroize();
        c.zeroize();
        eprintln!("[!] Passphrases did not match. Try again.");
    }

    PromptOutcome::Cancelled
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn test_process_key_event_typing_backspace_and_submit() {
        let mut buf = String::new();
        assert_eq!(
            process_key_event(&mut buf, press(KeyCode::Char('a'))),
            KeyStep::Appended
        );
        assert_eq!(
            process_key_event(&mut buf, press(KeyCode::Char('b'))),
            KeyStep::Appended
        );
        assert_eq!(
            process_key_event(&mut buf, press(KeyCode::Backspace)),
            KeyStep::BackspacePopped
        );
        assert_eq!(
            process_key_event(&mut buf, press(KeyCode::Char('c'))),
            KeyStep::Appended
        );
        assert_eq!(
            process_key_event(&mut buf, press(KeyCode::Enter)),
            KeyStep::Submit
        );
        assert_eq!(buf, "ac");
    }

    #[test]
    fn test_process_key_event_cancel_zeroizes_buffer() {
        let mut buf = String::from("secret");
        assert_eq!(
            process_key_event(&mut buf, press(KeyCode::Esc)),
            KeyStep::Cancel
        );
        assert!(buf.is_empty());

        let mut buf2 = String::from("secret2");
        assert_eq!(
            process_key_event(
                &mut buf2,
                KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)
            ),
            KeyStep::Cancel
        );
        assert!(buf2.is_empty());
    }

    #[test]
    fn test_process_key_event_ignores_release_events() {
        let mut buf = String::new();
        let mut release = press(KeyCode::Char('x'));
        release.kind = KeyEventKind::Release;
        assert_eq!(process_key_event(&mut buf, release), KeyStep::Continue);
        assert!(buf.is_empty());
    }
}
