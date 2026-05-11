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

## 🛣 Lộ trình phát triển tiếp theo (Future Roadmap)

Dựa trên kiến trúc của Goodboy Framework, các kỹ thuật sau sẽ được nghiên cứu và tích hợp trong các giai đoạn tiếp theo:

### Giai đoạn 5: Kỹ thuật tiêm nhiễm tiến trình (Process Injection)
- **Stage 5 (Cross-Process Injection):** Tiêm và thực thi mã trên một tiến trình hợp pháp khác.
- **Stage 6 (Early Bird APC):** Lợi dụng Asynchronous Procedure Calls (APC) trên một luồng (thread) đang bị tạm dừng (suspended) để thực thi mã trước khi tiến trình khởi chạy hoàn toàn.

### Giai đoạn 6: Kỹ thuật Syscall nâng cao (Advanced Syscalls)
- **Stage 7 (Indirect Syscalls):** Khắc phục nhược điểm của Direct Syscall bằng cách lợi dụng các câu lệnh `syscall` nguyên bản bên trong `ntdll.dll` (Gadget Scanning), giả mạo Call Stack hợp lệ.

### Giai đoạn 7: Kỹ thuật phân tích ngược và né tránh môi trường (Anti-Analysis)
- **Stage 8 (Anti-Debug):** Triển khai các phương pháp phát hiện môi trường gỡ lỗi (PEB flags, NtQueryInformationProcess, Hardware Breakpoints).
- **Stage 9 (Anti-Sandbox):** Thu thập thông tin phần cứng (Hardware fingerprinting) và thời gian thực thi (Timing attacks) để nhận diện môi trường ảo hóa.

### Giai đoạn 8: Kỹ thuật ẩn danh bộ nhớ nâng cao (Memory Evasion)
- **Stage 10 (Module Stomping):** Ghi đè mã thực thi lên vùng nhớ của một DLL hợp pháp (ví dụ: `.text` section) để đảm bảo tính hợp lệ của Control Flow Guard (CFG).
- **Stage 11 (Sleep Obfuscation):** Mã hóa bộ nhớ tiến trình (RX -> RW) trong thời gian chờ (Sleep) để né tránh các engine quét bộ nhớ (Memory Scanners) định kỳ.

### Giai đoạn 9: Triển khai hoàn chỉnh (C2 & Persistence)
- **Stage 12 (Persistence):** Các phương pháp duy trì quyền truy cập (Registry, Path obfuscation).
- **Stage 13 (Combined Loader & C2 Agent):** Tổng hợp các kỹ thuật thành một chuỗi tấn công hoàn chỉnh, bao gồm giao tiếp HTTP được mã hóa với máy chủ Command & Control (C2).

## Yêu cầu kỹ thuật hệ thống:
- Hệ sinh thái Windows 10/11 x64.
- Công cụ phân tích: Ghidra, x64dbg, PE-bear, Process Hacker.
- Ngôn ngữ triển khai: Zig 0.16.0 (thao tác bộ nhớ thủ công).

---
*Dữ liệu phục vụ mục đích nghiên cứu an toàn thông tin và đánh giá các giải pháp phòng thủ.*
