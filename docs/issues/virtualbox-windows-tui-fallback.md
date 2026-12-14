# Issue Note: VirtualBox Windows 10/11 Triggers TUI Fallback Instead of GUI

**Date:** 2026-12-15  
**Component:** `eframe` / `egui_glow` GUI Initialization & Terminal Fallback (`src/main.rs`)  
**Status:** Expected Fallback Behavior (Graphics Driver / OpenGL 2.0+ Constraint)

---

## Summary

Running `cortex.exe` inside a VirtualBox Windows 10 or Windows 11 VM falls back to the terminal cockpit (TUI), whereas running the same binary on a physical Windows 11 host opens the desktop GUI.

The TUI is **not Linux-only**—it is Cortex's cross-platform fallback whenever hardware-accelerated OpenGL initialization fails.

---

## Root Cause

1. **OpenGL 2.0+ Requirement (`eframe` / `glow`):**
   - `Cargo.toml` configures `eframe = "0.30"` with its default `glow` (`egui_glow`) renderer, which requires **OpenGL 2.0+** context creation.
2. **VirtualBox Graphics Context:**
   - A physical Windows 11 host has a native GPU driver (Intel/AMD/NVIDIA) with full WGL / OpenGL 2.0+ support, so `eframe::run_native` succeeds and renders the GUI.
   - A VirtualBox Windows 10/11 guest without 3D Acceleration and VirtualBox Guest Additions WDDM/OpenGL drivers falls back to Microsoft's **GDI Generic OpenGL 1.1** software renderer, which fails `egui_glow`'s OpenGL 2.0+ check.
3. **Automatic TUI Fallback (`src/main.rs`):**
   - When `eframe::run_native` returns an error, `main()` logs `GUI_ERROR` to `cortex.log` and passes the error string to `gui_error_is_graphics()`.
   - `gui_error_is_graphics()` matches `"OpenGL"`, `"egui_glow"`, `"graphics"`, `"WinitEventLoop"`, `"EventLoopError"`, etc.
   - On match, `main()` calls `attach_console_for_cli(true)` (which invokes `AttachConsole(ATTACH_PARENT_PROCESS)` / `AllocConsole()` on Windows) and launches the TUI via `cortex::ui::run_cli(...)`.

---

## How to Verify

Inspect `cortex.log` in the same directory as `cortex.exe` for the `GUI_ERROR` entry to confirm the exact `eframe` / `egui_glow` / `OpenGL` initialization error.

---

## Resolution Options

### Option A — Enable OpenGL 2.0+ in VirtualBox (No Code Changes)
1. Shut down the VM and open **VM Settings → Display → Screen**:
   - Set **Graphics Controller** to **`VBoxSVGA`**.
   - Enable **3D Acceleration**.
   - Increase **Video Memory** (e.g., `128 MB`).
2. Boot the Windows 10/11 guest and install **VirtualBox Guest Additions** so the WDDM/OpenGL driver is active.

### Option B — Support Non-OpenGL Environments in Code (Future Enhancement)
- Switch `eframe` in `Cargo.toml` from the default `glow` backend to `wgpu` (`default-features = false, features = ["wgpu", "default_fonts"]`), which supports DirectX 11/12 and Windows WARP software rendering on VMs without OpenGL 2.0+ (trade-off: larger binary size and longer compile times).
