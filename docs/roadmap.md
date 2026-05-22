# Lộ trình nghiên cứu Malware Development (Tham chiếu: Goodboy Framework)

Tài liệu này hệ thống hóa các giai đoạn phát triển phần mềm độc hại (malware) từ mức độ cơ bản đến các kỹ thuật tương tác tầng thấp với hệ điều hành. Tiến trình nghiên cứu được xây dựng dựa trên phương pháp **Phân tích đối ngẫu (Dual Perspective)**: mỗi kỹ thuật tấn công (Offensive) được triển khai đều đi kèm với việc phân tích các cơ chế nhận diện từ phía phòng thủ (Defensive - AV/EDR/YARA).

## Phương pháp luận (Methodology)
Tiến trình học tập yêu cầu thực hiện đầy đủ các bước đối với mỗi giai đoạn:
1. **Lý thuyết:** Phân tích kiến trúc Windows Internals liên quan.
2. **Triển khai (Offensive):** Lập trình cơ chế ẩn danh/thực thi bằng ngôn ngữ Zig.
3. **Phân tích nhận diện (Defensive):** Xác định các dấu vết (IOCs, ETW, Call Stack, Memory Forensics) mà kỹ thuật để lại.
4. **Bypass:** Tinh chỉnh mã nguồn để giảm thiểu điểm nghẽn nhận diện đã phân tích.

---

## 📍 Tiến độ hiện tại (Current Progress)

Các kỹ thuật sau đã được nghiên cứu và triển khai thành công:

1.  **Stage 1: [Standard WinAPI Execution Flow](./stage_1_winapi.md)**
    - *Nội dung:* Cơ chế thực thi PIC (Position Independent Code).
    - *Phân tích nhận diện:* Sự hiện diện của các hàm API phân bổ bộ nhớ trong IAT (Import Address Table); nhận diện chữ ký tĩnh của shellcode.
2.  **Stage 2: [Static Signature Evasion](./stage_2_static_evasion.md)**
    - *Nội dung:* Thuật toán mã hóa LCG (Rolling Key) và kỹ thuật phân mảnh dữ liệu (Binary Jigsaw).
    - *Phân tích nhận diện:* Chỉ số độ hỗn loạn dữ liệu (Entropy) và các mẫu hình giải mã tĩnh.
3.  **Stage 3: [Runtime API Resolution (API Hashing)](./stage_3_dynamic_evasion.md)**
    - *Nội dung:* Tương tác với PEB (Process Environment Block) để phân giải động các API thông qua Hash.
    - *Phân tích nhận diện:* Kỹ thuật Inline Hooking tại tầng User-mode của các giải pháp EDR.
4.  **Stage 4: [Native API Interaction (Direct Syscalls)](./stage_4_syscall_evasion.md)**
    - *Nội dung:* Lời gọi hệ thống trực tiếp (Direct Syscall), trích xuất SSN động và thao tác với Call Stack/Shadow Space.
    - *Phân tích nhận diện:* Quét mã máy ngoài luồng ntdll.dll và cơ chế Instrumentation Callbacks.

---

## ✅ Các kỹ thuật đã triển khai (Implemented Features)

### Core Infrastructure
- **Agent DLL & Loader:** Trình nạp DLL khổng tàng với export function `OpenProject`
- **Injection Test:** Chương trình test tiêm shellcode vào notepad.exe
- **Build System:** Zig build với hai target (Agent DLL + Injection Test)

### Evasion Techniques
- **API Hashing Runtime Resolution:** Phân giải API qua PEB traversal với additive hash
- **Direct Syscalls:** Lời gọi hệ thống trực tiếp qua assembly stubs
- **Stack Spoofing:** 3 kỹ thuật giả mạo stack (SilentMoonwalk, DESYNC, SYNTHETIC)
- **Anti-Debugging:** Phát hiện debugger qua PEB, NtQueryInformationProcess, RDTSC timing
- **Anti-Sandbox:** Kiểm tra VM, hypervisor, hardware specs, uptime, drivers
- **Sleep Obfuscation:** Mã hóa/giải mã memory trong sleep với NtProtectVirtualMemory
- **Behavior Simulation:** Giả lập GUI lifecycle, decoy protocols, computational noise

### Process Manipulation
- **Process Creation:** Spawning suspended processes
- **Process Enumeration:** Liệt kê processes qua NtQuerySystemInformation
- **Thread Hijacking:** Cướp quyền điều khiển threads đang hoạt động
- **Module Stomping:** Ghi đè memory của DLL hợp pháp với shellcode

### Cryptography & Steganography
- **RC4 Encryption:** Thuật toán mã hóa RC4 full implementation
- **LCG Encryption:** Linear Congruential Generator rolling key
- **XOR Obfuscation:** String obfuscation với XOR key
- **Binary Jigsaw:** Phân mảnh dữ liệu để tránh static signatures
- **Steganography:** Ẩn/extract data trong bitmap images

### Network & C2
- **Havoc C2 Protocol:** Đăng ký agent, metadata gathering, packet formatting
- **HTTP Communication:** Client HTTP với encryption support
- **Agent Metadata:** Thu thập hostname, username, domain, IP, process info, OS version

### Tasking System
- **System Tasks:** Sleep, Die, System Info
- **Process Tasks:** List Processes, Kill Process, Spawn Process
- **File System Tasks:** List, Download, Upload
- **Injection Tasks:** Shellcode injection, Remote injection, BOF injection
- **Post-Exploitation Tasks:** Screenshot, Keylogger

### Code Loading
- **COFF/BOF Loader:** Parser và loader cho Beacon Object Files
- **Manual PE Loading:** COFF format parsing, section handling, symbol resolution

### Post-Exploitation
- **Screenshot Capture:** GDI-based screen capture với BMP save
- **Keylogger:** Keyboard state monitoring via NtUserGetAsyncKeyState
- **Process Listing:** Enhanced process enumeration

---

## 🛣 Lộ trình phát triển tiếp theo (Future Roadmap)

Dựa trên kiến trúc của Goodboy Framework và tiến trình thực tế, các kỹ thuật sau sẽ được nghiên cứu và tích hợp trong các giai đoạn tiếp theo:

### Giai đoạn 5: Kỹ thuật tiêm nhiễm tiến trình nâng cao (Advanced Process Injection)
- **Stage 5 (Cross-Process Injection):** Tiêm và thực thi mã trên một tiến trình hợp pháp khác.
- **Stage 6 (Early Bird APC):** Lợi dụng Asynchronous Procedure Calls (APC) trên một luồng (thread) đang bị tạm dừng (suspended) để thực thi mã trước khi tiến trình khởi chạy hoàn toàn.
- **Stage 7 (Thread Hijacking):** Cướp quyền điều khiển thread đang hoạt động để thực thi shellcode.
- **Stage 8 (Module Stomping):** Ghi đè mã thực thi lên vùng nhớ của một DLL hợp pháp (ví dụ: `.text` section) để đảm bảo tính hợp lệ của Control Flow Guard (CFG).

### Giai đoạn 6: Kỹ thuật Syscall nâng cao (Advanced Syscalls)
- **Stage 9 (Indirect Syscalls):** Khắc phục nhược điểm của Direct Syscall bằng cách lợi dụng các câu lệnh `syscall` nguyên bản bên trong `ntdll.dll` (Gadget Scanning), giả mạo Call Stack hợp lệ.
- **Stage 10 (Stack Spoofing):** Ba kỹ thuật giả mạo stack (SilentMoonwalk, DESYNC, SYNTHETIC) để ẩn dấu vết thực thi.

### Giai đoạn 7: Kỹ thuật phân tích ngược và né tránh môi trường (Anti-Analysis)
- **Stage 11 (Anti-Debug):** Triển khai các phương pháp phát hiện môi trường gỡ lỗi (PEB flags, NtQueryInformationProcess, Hardware Breakpoints).
- **Stage 12 (Anti-Sandbox):** Thu thập thông tin phần cứng (Hardware fingerprinting) và thời gian thực thi (Timing attacks) để nhận diện môi trường ảo hóa.
- **Stage 13 (Sleep Obfuscation):** Mã hóa bộ nhớ tiến trình (RX -> RW) trong thời gian chờ (Sleep) để né tránh các engine quét bộ nhớ (Memory Scanners) định kỳ.

### Giai đoạn 8: Kỹ thuật giấu dữ liệu và tải mã nâng cao (Data Hiding & Code Loading)
- **Stage 14 (Steganography):** Ẩn dữ liệu payload trong ảnh bitmap để tránh phát hiện tĩnh.
- **Stage 15 (BOF/COFF Loader):** Trình nạp Beacon Object File cho phép thực thi các module .obj chưa được link.

### Giai đoạn 9: Triển khai hoàn chỉnh (C2 & Persistence)
- **Stage 16 (Tasking System):** Hệ thống xử lý lệnh từ C2 với nhiều loại task (System, Process, File System, Injection, Post-Exploitation).
- **Stage 17 (C2 Communication):** Tích hợp giao thức Havoc C2 Framework.
- **Stage 18 (Post-Exploitation):** Các kỹ thuật thu thập thông tin (Screenshot, Keylogger, Process Listing).
- **Stage 19 (Persistence):** Các phương pháp duy trì quyền truy cập (Registry, Path obfuscation).

---

## Yêu cầu kỹ thuật hệ thống:
- Hệ sinh thái Windows 10/11 x64.
- Công cụ phân tích: Ghidra, x64dbg, PE-bear, Process Hacker.
- Ngôn ngữ triển khai: Zig 0.16.0 (thao tác bộ nhớ thủ công).
- C2 Framework: Havoc Teamserver.

---
*Dữ liệu phục vụ mục đích nghiên cứu an toàn thông tin và đánh giá các giải pháp phòng thủ.*