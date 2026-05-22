# Red-Team Malware Development Learning Path (Zig 0.16.0)

Dự án nghiên cứu và phát triển stealthy loader tập trung vào các kỹ thuật giảm thiểu khả năng nhận diện (Evasion) và tương tác tầng thấp với Windows Kernel.

## Tính năng nổi bật
- **Direct Syscalls:** Thực thi `NtAllocateVirtualMemory` thông qua lời gọi hệ thống trực tiếp, bypass hoàn toàn các user-mode hooks của EDR.
- **Dynamic SSN Extraction:** Tự động phân giải System Service Number tại runtime, đảm bảo tính tương thích trên các phiên bản Windows.
- **Binary Jigsaw Obfuscation:** Phá vỡ tính tuyến tính của shellcode bằng kỹ thuật phân mảnh và chèn dữ liệu nhiễu.
- **API Hashing & PEB Traversal:** Không sử dụng IAT (Import Address Table), tìm kiếm địa chỉ hàm trực tiếp từ bộ nhớ DLL.
- **Multi-layered Encryption:** Bảo vệ payload qua nhiều lớp (XOR -> Jigsaw -> LCG).

## Lộ trình nghiên cứu (Roadmap)
Dự án được cấu trúc theo các giai đoạn tiến hóa kỹ thuật để phục vụ mục đích đào tạo:
1. [Stage 1: WinAPI Basics](./docs/stage_1_winapi.md)
2. [Stage 2: Static Evasion](./docs/stage_2_static_evasion.md)
3. [Stage 3: Dynamic Evasion](./docs/stage_3_dynamic_evasion.md)
4. [Stage 4: Hook Evasion (Syscalls)](./docs/stage_4_syscall_evasion.md)

## How to use this repo
1. **Read `docs/stage_X.md`**: Hiểu rõ mục tiêu và cơ chế bypass của từng giai đoạn.
2. **Understand the theory**: Nắm vững Windows Internals trước khi đi vào mã nguồn.
3. **Code it yourself**: Tự triển khai lại các kỹ thuật để hiểu sâu bản chất.
4. **Enjoy the world**: Explore memory management, complex algorithms, and ~~stupid~~ Windows.

## Build Command
```powershell
zig build-exe loader.zig -O ReleaseSmall -fstrip -target x86_64-windows
```

## Tham khảo (References)
Dự án được phát triển dựa trên các khái niệm và kỹ thuật từ:
- [goodboy-framework](https://github.com/F2u0a0d3/goodboy-framework)

---
*Disclaimer: This repository is for educational purposes only. Always practice ethical hacking and stay within legal boundaries.*
