# Stage 4: Syscall Evasion (Direct & Indirect Syscalls)

## 1. Bản chất của Syscalls (The Gateway to Kernel)
Mọi yêu cầu tài nguyên hệ thống (bộ nhớ, luồng, file) cuối cùng đều phải đi qua **Kernel**. Quy trình chuẩn:
`Win32 API (kernel32.dll) -> Native API (ntdll.dll) -> SYSCALL -> Kernel Mode`.

Vấn đề là EDR đặt các **Inline Hooks** (lệnh `JMP`) ngay tại `ntdll.dll` để giám sát tham số. Stage 4 tập trung vào việc vượt qua các rào cản này.

## 2. Kỹ thuật 1: Direct Syscalls (Nói chuyện trực tiếp với Kernel)
Thay vì gọi hàm trong `ntdll.dll`, ta tự dựng lại môi trường thực thi syscall ngay trong code của mình.

### Cơ chế thực thi:
1.  **Lấy SSN (System Service Number):** Mã định danh syscall thay đổi theo phiên bản Windows. Ta duyệt `ntdll.dll` trong bộ nhớ để trích xuất SSN.
2.  **Thiết lập Stack (Shadow Space):** Windows x64 yêu cầu 32 byte trống trên stack và căn chỉnh 16-byte.
3.  **Lệnh Assembly:** Chuyển tham số vào các thanh ghi (`RCX` -> `R10`, `RDX`, `R8`, `R9`) và thực thi lệnh `syscall`.

**Điểm yếu:** EDR hiện đại có thể phát hiện lệnh `syscall` nằm bên trong vùng nhớ của file EXE (vốn không được phép thực hiện syscall trực tiếp). Đây là dấu hiệu "chắc chắn là malware".

## 3. Kỹ thuật 2: Indirect Syscalls (Bước tiến tiến hóa)
Thay vì thực thi lệnh `syscall` trong code của mình, ta nhảy (`JMP`) hoặc gọi (`CALL`) tới lệnh `syscall` hợp pháp nằm bên trong `ntdll.dll`.

### Tại sao Indirect Syscall lại mạnh hơn?
*   **Bypass "Syscall Outside ntdll":** EDR quét các lệnh syscall được thực thi. Nếu `RIP` (Instruction Pointer) nằm ngoài dải địa chỉ của `ntdll.dll`, nó sẽ bị chặn. Indirect Syscall thực thi lệnh `syscall` ngay tại "nhà" của nó.
*   **Call Stack Legitimacy:** Khi Kernel kiểm tra xem lệnh syscall đến từ đâu, nó thấy địa chỉ quay về trỏ vào `ntdll.dll`, làm cho hành vi trông có vẻ hợp lệ hơn.
*   **Halo's Gate Integration:** Kết hợp với Halo's Gate để tìm SSN ngay cả khi hàm mục tiêu bị Hook, bằng cách quét các hàm lân cận (+/- 32 byte) để tìm SSN hợp lệ rồi tính toán lại.

## 4. Phân tích Kỹ thuật (Indirect Syscall in Zig)

### Tìm kiếm Syscall Gadget
Ta không thể nhảy bừa bãi. Ta phải tìm đúng cặp lệnh `syscall; ret` (`0x0F 0x05 0xC3`) trong module `ntdll.dll` để luồng thực thi có thể quay về loader một cách an toàn.

### Cấu trúc Assembly (Indirect Call)
```zig
\\ subq $0x38, %%rsp      // Căn chỉnh stack & tạo shadow space
\\ movq %[arg5], 0x20(%%rsp) // Tham số thứ 5
\\ movq %[arg6], 0x28(%%rsp) // Tham số thứ 6
\\ movq %%rcx, %%r10      // R10 thay thế RCX cho syscall
\\ movq %[ssn], %%rax     // Đưa SSN vào RAX
\\ callq *%[target]       // Gọi tới Syscall Gadget trong ntdll
\\ addq $0x38, %%rsp      // Hoàn trả stack
```

## 5. Kết luận: Sự tiến hóa của khả năng ẩn mình
*   **WinAPI:** Dễ bị soi IAT và Hook.
*   **API Hashing:** Bypass IAT, nhưng vẫn dính Hook.
*   **Direct Syscall:** Bypass Hook, nhưng bị lộ vị trí thực thi syscall (không tự nhiên).
*   **Indirect Syscall:** Bypass Hook + Giả lập luồng thực thi hợp lệ. Đây là đỉnh cao hiện tại trong cuộc chiến chống EDR ở User-mode.

