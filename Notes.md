# Kỹ thuật chuyên sâu và Nhật ký gỡ lỗi (Technical Notes & Debugging Log)

Tài liệu này tập trung vào các vấn đề kỹ thuật phát sinh và phương pháp giải quyết trong quá trình phát triển Stealthy Loader bằng Zig 0.16.0.

---

## 1. Triển khai Direct Syscalls (x64)

### Trích xuất System Service Number (SSN)
- **Vấn đề:** SSN thay đổi tùy theo phiên bản Windows và bản cập nhật (Service Pack).
- **Kinh nghiệm:** Trích xuất SSN trực tiếp từ stub của `ntdll.dll` tại runtime.
- **Lưu ý kỹ thuật:** SSN nằm tại offset `+4` của hàm. Cần đọc đủ 2 byte (`u16`) vì SSN có thể lớn hơn `0x00FF` trên các phiên bản Windows hiện đại.

### Cấu trúc ngăn xếp (Stack Alignment & Shadow Space)
- **Vấn đề:** Chương trình crash ngay lập tức khi thực thi lệnh `syscall`.
- **Nguyên nhân:** Thiếu Shadow Space (32 byte) hoặc sai lệch offset cho các tham số thứ 5 trở đi.
- **Giải pháp:** Thiết lập chính xác tham số thứ 5 (`AllocationType`) tại `RSP+0x28` và tham số thứ 6 (`Protect`) tại `RSP+0x30`.
- **Cú pháp Assembly:** Sử dụng AT&T syntax với các hậu tố kích thước (`movq`, `subq`) để đảm bảo LLVM backend phân giải đúng kích thước register.

---

## 2. Quản lý phụ thuộc (Dependency Resolution)

### Sự hiện diện của DLL trong bộ nhớ
- **Vấn đề:** Shellcode (ví dụ: `MessageBoxA`) không thực thi hoặc gây crash âm thầm trong bản build `ReleaseSmall`.
- **Nguyên nhân:** Bản build tối ưu hóa loại bỏ các tham chiếu không cần thiết, dẫn đến việc các DLL như `user32.dll` hoặc `shell32.dll` không được nạp sẵn vào tiến trình.
- **Giải pháp:** Sử dụng `LoadLibraryW` (thông qua API Hashing) để nạp các DLL cần thiết trước khi thực thi shellcode. Đảm bảo toàn bộ quá trình phân giải API chỉ thực hiện sau khi các module liên quan đã hiện diện trong bộ nhớ.

---

## 3. Tính toàn vẹn của Payload (Payload Integrity)

### Xử lý XOR Layer
- **Vấn đề:** Shellcode bị hỏng (corrupted) sau khi giải mã.
- **Nguyên nhân:** Sai lệch giữa script tiền xử lý (Python) và logic giải mã (Zig). Script `jigsaw.py` thiếu lớp mã hóa XOR mà loader mặc định thực hiện.
- **Kỹ thuật kiểm tra:** Luôn thực hiện kiểm tra 8 byte đầu tiên của shellcode (`Shellcode Prefix`) trong bộ nhớ sau khi giải mã. Ví dụ: Chữ ký `FC 48 81 E4` đối với `msfvenom` x64 payload.

---

## 4. Đặc thù ngôn ngữ Zig 0.16.0

### Cấu trúc dữ liệu (Memory Layout)
- **Kinh nghiệm:** Luôn sử dụng `extern struct` khi định nghĩa các cấu trúc hệ thống (PEB, Ldr, Image Headers). Zig struct thông thường không đảm bảo thứ tự và padding của các field, dẫn đến sai lệch địa chỉ khi tương tác với dữ liệu từ Kernel.
- **PEB Alignment (x64):** Cần cực kỳ cẩn thận với alignment 8-byte. Ví dụ: `NtGlobalFlag` nằm tại offset `0xBC`. Nếu struct không được padding chính xác (ví dụ: thiếu `u32` padding sau các pointer), field này sẽ bị lệch, dẫn đến việc `is_debugged()` trả về kết quả sai (false-positive) và kích hoạt `decoy_protocol`.

### Xử lý Optional Pointers
- **Vấn đề:** Lỗi biên dịch liên quan đến kiểu dữ liệu `?*anyopaque`.
- **Giải pháp:** Thực hiện kiểm tra mã trạng thái (`NTSTATUS`) hoặc kết quả trả về trước khi sử dụng toán tử `.?` để giải phóng giá trị từ optional pointer.

### Windowing API & Stealth Simulation
- **Vấn đề:** Segmentation fault tại `CreateWindowExW` hoặc khi gọi `DefWindowProcW`.
- **Nguyên nhân:** Việc ép kiểu (cast) địa chỉ hàm từ `resolveAPI` sang con trỏ hàm có calling convention `WINAPI` cực kỳ nhạy cảm với Stack Alignment. Trong các bản build `ReleaseSmall`, trình biên dịch có thể tối ưu hóa stack frame dẫn đến crash khi callback từ OS (như `window_proc`) cố gắng truy cập vào các vùng nhớ không hợp lệ hoặc sai lệch địa chỉ struct `WNDCLASSW`.
- **Giải pháp:** Chuyển đổi sang **GUI Simulation Loop**. Thay vì tạo cửa sổ thật, ta sử dụng vòng lặp tính toán nhiễu (noise generation) kết hợp với `GetTickCount64` để mô phỏng sự chờ đợi tương tác người dùng. Phương pháp này đảm bảo tính ổn định tuyệt đối trên mọi phiên bản Windows mà vẫn đạt được mục tiêu "Stealth" (bypass sandbox bằng cách trì hoãn thực thi payload).

---

## 5. Dependency Management & Side-loading

### GDI32 và các DLL đồ họa
- **Hiện tượng:** Resolver không tìm thấy các hàm GDI (như `BitBlt`, `CreateCompatibleDC`) mặc dù hash đúng.
- **Nguyên nhân:** Các tiến trình tối giản (như PowerShell hoặc headless services) thường không nạp sẵn `gdi32.dll`. Do agent được nạp theo kiểu reflective (Manual Map), nó không tự động kích hoạt IAT loading cho các DLL phụ thuộc.
- **Giải pháp:** Chủ động gọi `LoadLibraryW` (thông qua obfuscated string/hash) cho `gdi32.dll` ngay khi khởi tạo agent để đảm bảo resolver có thể tìm thấy export table.

---

## 6. Quy trình xác minh (Verification Checklist)
Mọi bản cập nhật loader cần được kiểm tra qua các bước:
1.  **IAT Verification:** Sử dụng `dumpbin /imports` để xác nhận không có các hàm nhạy cảm nạp sẵn.
2.  **String Analysis:** Sử dụng `strings.exe` để xác nhận không có plaintext nhạy cảm.
3.  **Entropy Check:** Đảm bảo độ hỗn loạn của payload không vượt quá mức cho phép để tránh bị engine phân tích tĩnh đánh dấu.

---
*Ghi chú: Update thường xuyên (tối thiểu 3 ngày/lần) dưới sự giám sát của thầy Toản (aka @xF4t3)*
