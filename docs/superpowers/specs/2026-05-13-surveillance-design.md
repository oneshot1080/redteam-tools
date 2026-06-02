# Design Spec: Stealthy Surveillance Module (Screen & Keys)

**Date:** 2026-05-13  
**Status:** Draft  
**Target Platform:** Windows x64 (Zig 0.16.0)

## 1. Overview
The Surveillance Module provides stealthy monitoring capabilities, including keystroke logging and screen capturing, designed to bypass EDR/AV detection through low-level system interaction and behavioral obfuscation.

## 2. Architecture
- **Location:** `src/core/spy.zig`
- **Integration:** Managed by `src/core/tasking.zig`.
- **Concurrency:** Operates in a dedicated background thread or via an asynchronous loop to prevent blocking the main agent execution.

## 3. Keylogger (Stealth Polling)
### 3.1. Mechanism
- Uses `NtUserGetAsyncKeyState` (undocumented syscall) to poll the state of 256 virtual keys.
- **Why:** Avoids `SetWindowsHookEx` (User-mode hooks) and `GetKeyboardState` (Heuristic red flags).
### 3.2. Evasion
- Called via **Indirect Syscall** to bypass hooks on `user32.dll`.
- Logic resides entirely in memory; no persistent hooks registered with the OS.
### 3.3. Data Handling
- **Batching:** Keystrokes are buffered in an `ArrayList(u8)`.
- **Trigger:** Sent to C2 when the buffer reaches `BatchSize` (default: 50 characters) or after a `Timeout` (default: 30s).

## 4. Screen Capture (DXGI Desktop Duplication)
### 4.1. Mechanism
- Uses **Windows Desktop Duplication API (IDXGIOutputDuplication)**.
- Accesses the frame buffer directly from the GPU/Desktop Duplication manager.
### 4.2. Evasion
- Bypasses GDI-based hooks (e.g., `BitBlt`, `GetDC`).
- Low CPU footprint by leveraging GPU-accelerated frame acquisition.
### 4.3. Smart Filtering
- **Hash Comparison:** Calculates a fast checksum (CRC32/Pixel Hash) for every acquired frame.
- **Condition:** A frame is only compressed and exfiltrated if it differs significantly from the previous frame.
### 4.4. Compression
- Raw frames (~8MB) are compressed into JPEG/WebP format in memory to minimize network traffic and detection risk.

## 4. Operation Modes
### 4.1. Exfiltration Mode (Burst)
- **Goal:** One-time high-fidelity data grab.
- **Action:** Captures a fixed number of frames/keystrokes and sends them as a single encrypted bundle.
### 4.2. Monitoring Mode (Smart Stream)
- **Goal:** Long-term surveillance.
- **Action:** Runs continuously, streaming batched keys and "changed" screen frames at specified intervals.

## 5. Security & Stealth Mandates
- **No IAT Leakage:** All APIs (`dxgi.dll`, `user32.dll`) resolved via API Hashing.
- **No Strings:** Window titles or process names involved in filtering are hashed.
- **Encrypted Exfiltration:** Datan is encrypted using the agent's session key before being sent over the network.

## 6. Success Criteria
1.  **Functional:** Correctly identifies keystrokes and captures screen changes.
2.  **Stealth:** Zero calls to `SetWindowsHookEx` or `BitBlt`. No entries in IAT for input/graphics APIs.
3.  **Stability:** No crashes or system hangs during frame acquisition or syscall polling.
