# Project Coding Conventions & Standards

Tài liệu này tổng hợp toàn bộ các quy chuẩn (Conventions), tiêu chuẩn kỹ thuật và mẫu thiết kế (Patterns) được áp dụng trong dự án Stealthy Loader (Zig 0.16.0).

## 1. Quy chuẩn đặt tên (Naming Conventions)

### 1.1 Zig Code
-   **Functions**: `camelCase` (ví dụ: `resolveAPI`, `sendHavocRequest`).
-   **Variables**: `snake_case` (ví dụ: `api_cache_count`, `b64_data`).
-   **Constants**: `UPPER_CASE` hoặc `snake_case` tùy ngữ cảnh (ví dụ: `CACHE_SIZE`, `global_syscall_gadget`).
-   **Types / Structs**: 
    -   Zig native: `PascalCase` (ví dụ: `CacheEntry`).
    -   Windows Extern Types: `UPPER_CASE` (ví dụ: `IMAGE_DOS_HEADER`, `LDR_DATA_TABLE_ENTRY`).
-   **Enums**: `PascalCase` cho tên enum, `UPPER_CASE` cho các trường (ví dụ: `TaskId.PROC_LIST`).
-   **Files**: `snake_case` (ví dụ: `task_output_buffer.zig`). Ngoại lệ: file trong `src/definitions/` đặt theo tên DLL viết hoa (`KERNEL32.zig`, `NTDLL.zig`) vì mỗi file là một bản đồ API của một DLL.

### 1.2 Python Helpers
-   Sử dụng quy chuẩn chuẩn của Python (PEP 8):
    -   `snake_case` cho hàm và biến.
    -   `PascalCase` cho Classes.

---

## 2. Cấu trúc dự án (Project Structure)

Dự án được tổ chức theo domain-driven:
-   `src/core/`: Các tính năng cốt lõi của agent (injection, tasking, process listing).
-   `src/definitions/`: Định nghĩa Windows API và cấu trúc hệ thống (PE, PEB, NTDLL).
-   `src/evasion/`: Các kỹ thuật ẩn mình (behavior, environmental checks, stack spoofing).
-   `src/network/`: Giao thức và logic kết nối C2 (WinHTTP, Havoc protocol).
-   `src/storage/`: Mã hóa và lưu trữ payload (RC4, Steganography).
-   `src/analyser/`: Quét source (import, call, definition) và dựng đồ thị phụ thuộc.
-   `src/config.zig`: Cấu hình tại build time (C2 host, danh tính báo về) — không hardcode host/IP trong code.
-   `helpers/`: Các script Python hỗ trợ mã hóa/băm.

---

## 3. Quản lý bộ nhớ (Memory Management)

Dự án áp dụng triết lý **Explicit Allocation** của Zig 0.16.0:

### 3.1 Allocators
-   **Arena Allocator**: Sử dụng cho các tác vụ ngắn hạn (transient tasks) như parse lệnh JSON hoặc xây dựng packet gửi đi. Arena được giải phóng sau mỗi vòng lặp `Tasking Loop`.
-   **Page Allocator (`std.heap.page_allocator`)**: Sử dụng cho các vùng nhớ cần tồn tại lâu dài (persistent), ví dụ: `task_output_buffer` toàn cục.
-   **Heap Allocator**: Sử dụng cho các buffer lớn tạm thời (ví dụ: 10MB JSON buffer).

### 3.2 Resource Cleanup
-   Sử dụng `defer` ngay sau khi mở Handle hoặc cấp phát bộ nhớ thành công.
-   Sử dụng `errdefer` để dọn dẹp tài nguyên trung gian chỉ khi có lỗi xảy ra trong quá trình khởi tạo phức tạp.

---

## 4. Xử lý lỗi (Error Handling)

-   **Error Unions (`!T`)**: Tuyệt đối không trả về `null` im lặng cho các lỗi hệ thống hoặc logic. Mọi hàm có khả năng thất bại phải trả về error union.
-   **Explicit Errors**: Định nghĩa các error set rõ ràng (ví dụ: `NetworkError`, `MissingAPI`).
-   **Silent Panic**: Trong môi trường malware, `panic` handler được ghi đè để thoát âm thầm (`ExitProcess(1)`), tránh hiện cửa sổ thông báo lỗi của Windows.

---

## 5. Tiêu chuẩn Ẩn mình (Stealth Standards)

-   **Dynamic API Resolution**: Không sử dụng IAT. Mọi hàm Windows được tìm kiếm qua PEB và Export Table bằng Hash.
-   **API Caching**: Kết quả resolve được lưu vào `api_cache` (128 entries) để giảm thiểu số lần duyệt bộ nhớ hệ thống.
-   **String Obfuscation**: Các chuỗi nhạy cảm (tên DLL, tên hàm, chuỗi VM detection) phải được XOR hoặc Hash tại compile-time.
-   **Base64 Transmission**: Mọi dữ liệu exfiltration (screenshot, process list) phải được Base64 encoded để tránh corrupt dữ liệu và bypass các signature quét stream đơn giản.

---

## 6. Quy chuẩn Build (Build Standards)

-   **Build bằng `zig build`**: mọi bước (agent DLL, test, tool) khai báo trong `build.zig`; không chạy `zig build-exe` thủ công rồi commit binary.
-   **ReleaseSmall**: Luôn ưu tiên build với tối ưu kích thước.
-   **Symbol Stripping**: Luôn xóa symbol (`-fstrip`) để gây khó khăn cho việc dịch ngược.
-   **Indirect Syscalls**: Sử dụng Indirect Syscalls thay vì gọi trực tiếp hoặc qua NTDLL hooks.

---

## 7. Inline Assembly

-   Sử dụng cú pháp struct literal cho registers clobbers: `:.{ .rax = true }`.
-   Sử dụng `asm volatile` để ngăn chặn trình biên dịch tối ưu hóa loại bỏ code nhạy cảm.

---

## 8. Ranh giới module & Phân bổ bộ nhớ (rút ra từ review clean-code)

Quy tắc rút ra từ review toàn codebase (biên bản: docs/notes/clean-code-review.md), áp dụng cho mọi code thêm mới:

-   **Tách theo domain, không theo loại file:** core/ (injection, tasking), evasion/, network/, definitions/, storage/ — không thêm thư mục utils/ chung chung.
-   **Hàm ngắn, một nhiệm vụ:** smartInject, moduleStomping, sendHavocRequest là chuẩn tham chiếu về độ tập trung.
-   **Không dựa vào std.os.windows:** tự định nghĩa struct (PEB/TEB/Context) để giảm footprint và các import đáng ngờ.
-   **Transient memory:** ArenaAllocator scoped trong while của task loop, deinit() rồi khởi tạo lại mỗi vòng — điều kiện để chạy C2 dài hạn không leak.
-   **Persistent buffer:** std.heap.page_allocator (ví dụ task_output_buffer, network.havoc.init_havoc).

## 9. Syscall (bổ sung từ review)

-   **Indirect Syscalls bắt buộc cho NTAPI:** dùng syscalls.callSyscall(...) trích SSN động từ ntdll.dll (HalosGate pattern) rồi nhảy qua stub, thay vì gọi trực tiếp hoặc đi qua NTDLL hook.
-   **Không gọi thẳng API Windows bằng IAT** — luôn qua resolver.resolveAPI(dll_hash, func_hash).

---

## Bản đồ tài liệu

-   [CONVENTIONS.md](CONVENTIONS.md) — nguồn duy nhất cho quy chuẩn code (tệp này).
-   [docs/zig-reference.md](docs/zig-reference.md) — tham chiếu ngôn ngữ Zig 0.16.0, I/O model, allocator.
-   [docs/notes/techniques.md](docs/notes/techniques.md) — nhật ký kỹ thuật: injection, stack spoofing, COFF, steganography.
-   [docs/notes/clean-code-review.md](docs/notes/clean-code-review.md) — biên bản review clean-code (lịch sử).
-   [docs/roadmap.md](docs/roadmap.md) — lộ trình 4 stage.
