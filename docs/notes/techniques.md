# Kỹ thuật chuyên sâu và Nhật ký gỡ lỗi (Technical Notes & Debugging Log)

Tài liệu này tập trung vào các vấn đề kỹ thuật phát sinh, phương pháp giải quyết và tiến độ phát triển các kỹ thuật trốn tránh (Evasion) của Stealthy Loader bằng Zig 0.16.0.

---

## 1. Process Injection & Module Stomping (Smart Injection)

### Nhắm mục tiêu tiến trình hợp lệ (Notepad)
- **Vấn đề:** Việc thực thi Shellcode trực tiếp trong tiến trình hiện tại (Self-injection) rất dễ bị phát hiện bởi Memory Scanners do tạo ra vùng nhớ `RWX` hoặc `RX` không có file "chống lưng" (unbacked memory).
- **Kỹ thuật hiện tại:** Sử dụng kỹ thuật `Smart Injection` nhắm vào các tiến trình hệ thống vô hại như `notepad.exe`.
- **Cơ chế:** Mở handle tiến trình từ xa (`NtOpenProcess`), cấp phát bộ nhớ (`NtAllocateVirtualMemory`), ghi payload (`NtWriteVirtualMemory`), và kích hoạt luồng từ xa (`NtCreateThreadEx`).
- **Gỡ lỗi:** Việc sử dụng các hàm Nt-API yêu cầu truyền đúng cấu trúc `CLIENT_ID` và `OBJECT_ATTRIBUTES`. Trong Zig, bắt buộc sử dụng `extern struct` để đảm bảo Alignment tương thích hoàn toàn với Windows Kernel.

---

## 2. Call Stack Evasion (Stack Spoofing)

### Giả mạo nguồn gốc lệnh gọi (Syscalls)
- **Vấn đề:** Mặc dù sử dụng Direct Syscalls giúp tránh user-land hooks (như hooks tại `ntdll.dll`), EDR hiện đại tiến hành kiểm tra ngăn xếp (Call Stack) khi syscall chuyển ngữ cảnh vào Kernel (thông qua Event Tracing for Windows - ETWTi). Nếu Return Address trỏ về vùng nhớ không xác định (unbacked memory) thay vì `ntdll.dll` hoặc `kernel32.dll`, payload sẽ bị cờ (flagged).
- **Giải pháp (Stack Spoofing):** 
  - Khởi tạo `SpoofData` frame, ghi đè RBP/RSP và giả mạo `Return Address`.
  - Tìm các gadgets hợp lệ (ví dụ: `JMP RBX`) trong không gian nhớ của các module hợp pháp (như `kernel32.dll`).
  - Lắp ráp "Synthetic Stack" (Ngăn xếp nhân tạo) để khi EDR phân tích quá trình Unwind (stack walking), nó sẽ thấy luồng thực thi xuất phát từ các hàm API bình thường của Windows (như `BaseThreadInitThunk` hay `RtlUserThreadStart`).
- **Khó khăn trong Zig:** Việc tính toán chính xác frame size (`frame_size`) và đảm bảo tương thích 100% với chuẩn x64 ABI (đặc biệt là ROP chain và Shadow Space 32-bytes) đòi hỏi hiểu biết sâu sắc về biên dịch của LLVM backend.

---

## 3. Payload Delivery & Host Integration (Havoc C2 & COFF)

### COFF Loader (Beacon Object Files)
- **Mục tiêu:** Chuyển đổi loader thành agent tương thích với các C2 hiện đại, hỗ trợ tải các tệp đối tượng chưa được liên kết (Unlinked Object Files - BOF).
- **Cơ chế hoạt động:** 
  1. Parse cấu trúc tệp BOF (`IMAGE_FILE_HEADER` và Section Headers).
  2. Tính toán và cấp phát bộ nhớ cần thiết thông qua Indirect Syscalls (thay vì `VirtualAlloc`).
  3. Xử lý quá trình Copy Sections và Symbol Resolution (API Resolution nội bộ) để resolve các hàm API mà BOF yêu cầu thông qua IAT ẩn.
  4. Cập nhật bảng Relocations để sửa chữa lại địa chỉ gọi hàm trong bộ nhớ tĩnh trước khi truyền quyền kiểm soát cho điểm vào (`entry`).
- **Lợi ích:** Cho phép tải và thực thi các tính năng hậu xâm nhập (Post-exploitation) trực tiếp trong RAM mà không chạm vào ổ cứng (Fileless).

---

## 4. Anti-Forensics & Payload Hiding (Steganography)

### Lưu trữ tải trọng qua kỹ thuật giấu tin
- **Vấn đề:** Nhúng trực tiếp mảng payload mã hóa cứng (hardcoded array) vào file nhị phân sẽ làm tăng Entropy của tệp thực thi, khiến AV/EDR nghi ngờ thông qua phân tích tĩnh.
- **Kỹ thuật hiện tại:** Triển khai EOF Steganography. Dữ liệu Payload/BOF được nối ghép vào cuối các tệp ảnh giả mạo (decoy images trong `assets/decoy_images`).
- **Cơ chế tìm kiếm:** Loader khi khởi chạy sẽ đọc tệp ảnh, phân tích ngược từ cuối lên trên (reverse scanning) để tìm chữ ký nhận dạng (Magic Bytes: `0xB0F0B0F0` đối với BOF Payload).
- **Định hướng tiếp theo:** Thay vì nối ghép (EOF appending), sẽ nâng cấp lên thuật toán giấu tin LSB (Least Significant Bit) kết hợp với thuật toán mã hóa RC4 (`crypto.zig`) nhằm ẩn giấu thông tin hoàn toàn vào trong các khối dữ liệu Pixel thực tế.

---

## 5. Đặc thù ngôn ngữ Zig 0.16.0 và Memory Layout

### Quản lý Optional Pointers và Alignment
- **Optional Pointers:** Việc giải phóng Optional Pointers (`.?`) trong các module liên quan đến Syscall/Injection cần được che chắn bởi việc kiểm tra NTSTATUS (`NT_SUCCESS`). Lỗi panic khi crash do `null` pointer sẽ làm lộ các chuỗi traceback của LLVM nếu không sử dụng Custom Panic Handler.
- **PEB Alignment:** Mọi struct tương tác với PEB/TEB phải được gắn cờ `extern` và cần padding chính xác. Việc offset sai sẽ dẫn đến hàm kiểm tra anti-debug (`is_debugged()`) trả về kết quả sai lệch và có thể làm hỏng logic của loader.
- **Indirect/Direct Syscalls:** Luôn đọc đúng số SSN (2 bytes `u16`) vì SSN trên hệ thống hiện đại thường vượt quá giá trị 255 (`0xFF`). Đảm bảo truyền tham số 5, 6 chuẩn xác ở vị trí `RSP+0x28` và `RSP+0x30`.

---

## 6. Exfiltration Strategy Options (Future Tasks)

Dưới đây là 3 hướng tiếp cận cho tính năng Upload/Download file/folder:

1.  **Option A: HTTPS Beaconing (Đang thực hiện)**
    - Tận dụng lưu lượng HTTP/S thông thường đến C2.
    - Cần kỹ thuật chia nhỏ (Chunking), làm trễ (Jitter) và mã hóa để trốn tránh DLP/IDS.

2.  **Option B: Cloud Service Abusing**
    - Sử dụng API của các dịch vụ tin cậy (Google Drive, OneDrive, Discord, Telegram).
    - Lợi thế: Bypass bộ lọc domain vì đi đến các địa chỉ "sạch".

3.  **Option C: DNS Tunneling**
    - Mã hóa dữ liệu vào các bản ghi DNS (TXT, AAAA).
    - Lợi thế: Cực kỳ khó bị chặn trong các môi trường thắt chặt.
    - Nhược điểm: Tốc độ rất chậm, chỉ dùng cho dữ liệu nhỏ/nhạy cảm.

---
*Ghi chú: Update thường xuyên để phản ánh các kỹ thuật Evasion mới nhất của dự án.*