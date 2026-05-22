# Stage 3: Runtime API Resolution (API Hashing)

## 1. Windows Internals: PEB & Ldr
Để tránh việc Windows Loader tự động nạp các hàm API nhạy cảm vào bảng IAT, chương trình phải thực hiện phân giải địa chỉ hàm một cách thủ công tại thời điểm thực thi (runtime).

### Process Environment Block (PEB)
`PEB` là một cấu trúc dữ liệu quan trọng nằm trong bộ nhớ của mỗi tiến trình, chứa siêu dữ liệu về trạng thái thực thi. 
- **Access:** Trên x86_64, địa chỉ `PEB` được lưu trữ tại `gs:[0x60]`.
- **PEB_LDR_DATA:** Một trường trong `PEB` trỏ tới danh sách các module (DLL) đã được nạp vào không gian địa chỉ của tiến trình.
- **InLoadOrderModuleList:** Một danh sách liên kết kép (doubly linked list) chứa cấu trúc `LDR_DATA_TABLE_ENTRY` cho từng module.

## 2. Methodology: API Hashing Resolution
Thay vì lưu trữ tên hàm ở dạng văn bản thuần (plaintext strings), kỹ thuật này sử dụng các giá trị băm (hashes).

### The Resolution Logic
1.  **Duyệt PEB:** Truy cập danh sách `Ldr` để tìm địa chỉ gốc (Base Address) của module mục tiêu (ví dụ: `kernel32.dll`, `ntdll.dll`).
2.  **Phân tích PE Header:** Từ Base Address, xác định vị trí của `IMAGE_EXPORT_DIRECTORY` (thông qua `DataDirectory[0]` của NT Headers).
3.  **Duyệt Export Table:**
    - `AddressOfNames`: Mảng chứa RVA tới tên của các hàm được export.
    - `AddressOfNameOrdinals`: Mảng chứa số thứ tự tương ứng.
    - `AddressOfFunctions`: Mảng chứa địa chỉ thực thi thực tế (RVA).
4.  **Hashing & Comparison:** Thực hiện băm tên từng hàm tìm được và so sánh với giá trị băm mục tiêu. Nếu trùng khớp, sử dụng `ordinal` để truy xuất địa chỉ hàm từ `AddressOfFunctions`.

## 3. Defensive Perspective (Blue Team Analysis)

### Invariant Detection: `gs:[0x60]` Access
Việc truy cập trực tiếp vào thanh ghi `GS` để lấy địa chỉ `PEB` là một hành vi đặc trưng của shellcode và malware loaders. Các engine phân tích hành vi (Dynamic Analysis) thường đánh dấu các lệnh assembly như `mov rax, gs:[60h]` là chỉ số nghi vấn cao.

### Inline Hooking (User-mode Monitoring)
EDR thiết lập cơ chế giám sát bằng cách ghi đè 5 byte đầu tiên của các hàm API quan trọng bằng lệnh `JMP` hướng tới driver của chúng. 
- Dù bạn tìm được địa chỉ hàm một cách bí mật thông qua API Hashing, khi thực hiện lời gọi hàm (Call), luồng thực thi vẫn đi vào điểm kiểm soát của EDR.
- EDR sẽ thực hiện phân tích **Call Stack**: Nếu địa chỉ trả về (Return Address) nằm trong một vùng nhớ không thuộc code section của bất kỳ module hợp pháp nào, hành vi sẽ bị chặn đứng.

## 4. Operational Pitfalls
- **Hash Collisions:** Thuật toán băm đơn giản (ví dụ additive hash) có xác suất trùng lặp. Cần lựa chọn hàm băm có độ phân tán tốt (ví dụ: DJB2, MurmurHash) hoặc kiểm tra va chạm trước khi triển khai.
- **Module Names:** Tên module trong PEB có thể ở dạng Unicode (`UNICODE_STRING`). Cần xử lý chuyển đổi hoặc băm tương ứng.

---
**Chuyển sang Stage 4:** Triển khai Direct Syscalls để bypass các điểm kiểm soát (hooks) tại tầng ứng dụng (User-mode).
