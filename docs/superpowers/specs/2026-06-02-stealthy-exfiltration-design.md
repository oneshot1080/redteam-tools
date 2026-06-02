# Design Spec: Adaptive Stealthy Exfiltration (Option A)

**Date:** 2026-06-02
**Status:** Approved (Revised)
**Topic:** Stealthy file upload/download via HTTPS Beaconing with size-adaptive strategies and ChaCha20 encryption.

## 1. Overview
This feature enables the stealthy exfiltration of files and folders from a target host to a C2 server using HTTPS. It prioritizes evasion of DLP and IDS/IPS systems by mimicking legitimate web traffic and avoiding large, continuous network streams.

## 2. Architecture

### 2.1 Strategy Selector
The `ExfilManager` determines the transmission strategy based on the file size.
- **Threshold:** 5MB.
- **Under 5MB:** Uses the **Quick-Shot Engine**.
- **Over 5MB:** Uses the **Fragment-Stream Engine**.

### 2.2 Quick-Shot Engine (Small Files)
- **Mechanism:** Single HTTPS POST request.
- **Mimicry:** Disguised as a profile photo upload or a standard JSON telemetry report.
- **Headers:** `Content-Type: image/png` or `application/json`.
- **Payload:** Entire file is read, encrypted using **ChaCha20**, and sent in one shot.

### 2.3 Fragment-Stream Engine (Large Files)
- **Mechanism:** File is split into chunks and sent over multiple HTTPS requests.
- **Chunk Size:** 512KB (Fixed).
- **Mimicry:** Each chunk is wrapped in a JSON structure disguised as recurring telemetry or heartbeat logs.
- **Headers:** Randomized endpoints (e.g., `/api/v1/metrics`, `/static/js/analytics.js`).
- **Jitter:** Random delay between requests (`min_sleep` to `max_sleep`) to break traffic patterns.

## 3. Data Structures (Zig 0.16.0 Compatibility)

```zig
const CHUNK_HEADER = extern struct {
    file_id: u64,       // Hash of filename or UUID
    chunk_index: u32,   // Current fragment index
    total_chunks: u32,  // Total number of fragments
    data_size: u32,     // Actual payload size in this chunk
    checksum: u32,      // CRC32 integrity check
    nonce: [12]u8,      // ChaCha20 Nonce (96-bit) per chunk
};

const RESUME_STATE = extern struct {
    magic: u32 = 0x53544154, // "STAT"
    file_path_hash: u64,     // To identify the file being processed
    last_offset: u64,        // Last successful byte offset
    chunk_index: u32,        // Last successful chunk index
    key: [32]u8,             // Session key for this file
    reserved: [16]u8,        // Future-proofing
};
```

## 4. Encryption (ChaCha20)
- **Algorithm:** ChaCha20 stream cipher.
- **Key Size:** 256-bit (32 bytes).
- **Nonce:** 96-bit (12 bytes), randomized per chunk to prevent key-stream reuse.
- **Rationale:** Superior security over RC4 with comparable performance on modern CPUs without AES-NI.

## 5. Resume & Cleanup Mechanism
To handle interruptions (reboots, network loss) without leaving obvious forensics:

1. **State Persistence:** A temporary file containing `RESUME_STATE` is stored in the `%TEMP%` directory with a randomized, "trash" filename.
2. **Resume Logic:** Upon startup, the manager scans for matching state files. If found, it seeks to the `last_offset` and continues.
3. **Mandatory Cleanup:**
    - Upon successful transmission of the final chunk, the temporary state file is immediately deleted.
    - If the C2 issues a cancel command, the state file is also deleted.
    - The state file is encrypted to prevent casual discovery of the exfiltration target.

## 6. Stealth Tactics
- **User-Agent:** Mimic modern browsers (Chrome/Edge).
- **Endpoint Randomization:** Cycle through common web paths.
- **Entropy Control:** Payloads are encrypted but may be further encoded (Base64) to fit within JSON strings if telemetry mimicry is used.
- **Time Randomization:** Jitter ensures no predictable heartbeat frequency.

## 7. Verification Plan
- **Unit Tests:** Verify chunking logic, ChaCha20 encryption/decryption consistency, and state file serialization.
- **Integration Tests:** Mock C2 server to verify successful reassembly of small and large files.
- **Evasion Tests:** Monitor network traffic for "spikes" and verify headers mimic standard browser requests.
