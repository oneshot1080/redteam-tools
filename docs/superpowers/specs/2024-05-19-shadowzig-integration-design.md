# Design Spec: ShadowZig Havoc Integration (v1)

## 1. Overview
ShadowZig is a custom agent integration for the Havoc Framework written in Zig. This spec defines the communication protocol and the initial command set for version 1.

## 2. Architecture
- **Agent:** Zig-based executable/DLL running on the target.
- **Translator:** `ShadowZig.py` script running on the Havoc Teamserver to manage the agent.
- **Protocol:** Binary over HTTP(S) POST requests.

## 3. Communication Protocol
### 3.1 Header (Big-Endian)
| Offset | Field | Size | Description |
|--------|-------|------|-------------|
| 0      | Size  | 4    | Total packet size |
| 4      | Magic | 4    | `0x5A6B7C8D` |
| 8      | AgID  | 4    | Agent ID |
| 12     | CmdID | 4    | Command ID |

### 3.2 Registration (Init - ID: 99)
Agent -> Teamserver
- AES Key (32 bytes)
- AES IV (16 bytes)
- Magic (4 bytes)
- Agent ID (4 bytes)
- Hostname (Havoc String)
- Username (Havoc String)
- Domain (Havoc String)
- Internal IP (Havoc String)

*Havoc String: [Size (4 bytes, Little-Endian)][Data (N bytes)][Null Term]*

### 3.3 Tasking (Check-in - ID: 100)
Agent -> Teamserver: Request for tasks (Header only).
Teamserver -> Agent: 
- `[1 byte Task ID][N bytes Arguments]`

### 3.4 Command Set (v1)
| Command | Task ID | Description |
|---------|---------|-------------|
| `shell` | `0x12`  | Execute system command via `cmd.exe /c` |
| `exit`  | `0x02`  | Terminate agent process |
| `info`  | `0x03`  | Get basic system info |

## 4. Implementation Plan
1. **Update `src/core/tasking.zig`:**
   - Add logic for `PROC_SPAWN` (0x12) to execute shell commands and capture output.
2. **Update `src/network/havoc.zig`:**
   - Implement `sendTaskOutput` to return command results to Havoc.
3. **Create `ShadowZig.py`:**
   - Define agent metadata and command handlers.
   - Implement response parser for Registration and Task Output.

## 5. Success Criteria
- Agent registers in Havoc UI after execution.
- `shell whoami` returns the current username in the Havoc console.
- `exit` kills the agent.
