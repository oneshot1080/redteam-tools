# Stage 1: Standard WinAPI Execution Flow

## 1. Windows Internals: Virtual Address Space (VAS)
Mọi tiến trình trên Windows x64 đều hoạt động trong một không gian địa chỉ ảo 64-bit biệt lập. Việc thực thi mã PIC (Position Independent Code) yêu cầu tương tác với trình quản lý bộ nhớ của Windows (Memory Manager).

### Memory Allocation Lifecycle
- **MEM_RESERVE:** Đánh dấu một vùng địa chỉ ảo là đã được giữ chỗ, chưa tiêu tốn tài nguyên vật lý (RAM/Page file).
- **MEM_COMMIT:** Cấp phát bộ nhớ vật lý thực tế cho các trang (pages) đã được reserve.
- **Protection Flags:** Mỗi vùng nhớ có các thuộc tính bảo vệ (`PAGE_NOACCESS`, `PAGE_READONLY`, `PAGE_READWRITE`, `PAGE_EXECUTE_READ`).

## 2. Implementation Methodology (The Trilogy)

### Bước 1: Memory Allocation
Sử dụng hàm `VirtualAlloc` để cấp phát vùng nhớ mới. Tham số `flProtect` khởi điểm thường được đặt là `PAGE_READWRITE` (RW) thay vì `PAGE_EXECUTE_READWRITE` (RWX) để giảm thiểu các chỉ số bất thường ngay tại thời điểm cấp phát.

### Bước 2: Payload Transfer
Sao chép shellcode vào vùng nhớ mục tiêu. Trong môi trường C/Zig, hành vi này tương đương với lệnh `memcpy` hoặc trỏ con trỏ và gán giá trị theo từng byte.

### Bước 3: Execution Transition
Sử dụng `VirtualProtect` để chuyển đổi quyền bảo vệ vùng nhớ từ RW sang `PAGE_EXECUTE_READ` (RX). Sau đó, hàm `CreateThread` được gọi với `lpStartAddress` trỏ tới địa chỉ bộ nhớ vừa cấp phát để khởi tạo luồng thực thi shellcode.

## 3. Defensive Perspective (Blue Team Analysis)

### IAT Artifacts (Static Analysis)
Bảng Import Address Table (IAT) của file thực thi chứa danh sách các DLL và hàm API mà chương trình khai báo. Sự hiện diện của bộ ba hàm `VirtualAlloc`, `WriteProcessMemory` (hoặc tương đương) và `CreateThread` trong một tệp tin không có chữ ký số (unsigned) là một dấu hiệu nhận diện mã độc (IOC) mạnh mẽ cho các engine phân tích tĩnh.

### Signature-based Detection
Shellcode ở dạng nguyên bản (plaintext) dễ bị nhận diện bởi các engine quét byte-stream. Các giải pháp bảo mật sử dụng cơ sở dữ liệu hàng triệu mẫu chữ ký để đối soát và ngăn chặn thực thi ngay khi tệp tin được ghi vào đĩa hoặc nạp lên bộ nhớ.

## 4. Limitation and Evasion Strategy
Hạn chế lớn nhất của Stage 1 là tính minh bạch (Transparency). Mọi hành động từ việc khai báo hàm đến nội dung payload đều được phơi bày trước các công cụ phân tích cơ bản.
- **Chiến lược Stage 2:** Triển khai mã hóa và xáo trộn cấu trúc dữ liệu để vô hiệu hóa engine quét chữ ký.
- **Chiến lược Stage 3:** Loại bỏ khai báo hàm khỏi IAT thông qua cơ chế runtime API resolution.
