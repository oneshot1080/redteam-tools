# Stage 2: Static Signature Evasion

## 1. Concepts: Data Entropy & Signatures
Engine quét tĩnh của các phần mềm bảo mật (AV) hoạt động dựa trên cơ chế so khớp mẫu. Khi shellcode được lưu trữ dưới dạng mảng byte liên tục trong phân đoạn dữ liệu (`.rdata` hoặc `.data`), các mẫu đặc trưng (ví dụ: chuỗi hướng dẫn thiết lập socket, giải mã stack) dễ dàng bị nhận diện.

### Entropy (Độ hỗn loạn dữ liệu)
Chỉ số Shannon Entropy đo lường mức độ ngẫu nhiên của một tập dữ liệu (từ 0 đến 8). 
- File EXE bình thường có entropy trung bình (khoảng 4-6).
- Dữ liệu mã hóa mạnh (AES, ChaCha20) đẩy entropy vùng chứa lên mức sát 8.0.
- Các giải pháp bảo mật sử dụng chỉ số entropy cao là một trọng số quan trọng để đánh dấu tệp tin nghi vấn (Packed/Encrypted Malware).

## 2. Implementation: Multi-layered Obfuscation

### Layer 1: LCG (Linear Congruential Generator) Rolling Key
Thay vì sử dụng thuật toán mã hóa tiêu chuẩn (Standard Encryption), kỹ thuật này sử dụng một bộ sinh số giả ngẫu nhiên đơn giản để tạo ra dòng khóa (key stream).
- **Công thức:** `next_state = (multiplier * current_state + increment) % modulus`.
- **Ưu điểm:** Phá vỡ tính liên tục của shellcode signatures mà không tạo ra các đặc điểm thống kê (entropy spikes) cực đoan như các thuật toán mã hóa mạnh.

### Layer 2: Binary Jigsaw (Data Fragmentation)
Thực hiện chia nhỏ payload thành các mảnh dữ liệu phi tuyến tính.
- **Fragment Structure (9-byte):** `[4 bytes Junk][4 bytes Original Index][1 byte Shellcode Value]`.
- **Logic:** Các mảnh này được xáo trộn vị trí ngẫu nhiên trong file thực thi. Khi runtime, loader dựa vào Index để tái cấu trúc shellcode vào vùng nhớ đích.
- **Bypass:** Engine quét không thể tìm thấy bất kỳ chuỗi byte shellcode hợp lệ nào dài quá 1 byte trong file EXE.

## 3. Workflow: Pre-encryption Pattern
Tiến trình học tập yêu cầu tách biệt tuyệt đối giữa "Shellcode thô" và "Trình biên dịch".
1. Sử dụng script Python xử lý `shellcode.bin` tạo ra `shellcode.enc` đã được fragment và encrypt.
2. Loader Zig chỉ thực hiện nhúng `shellcode.enc` thông qua `@embedFile`.
Điều này ngăn chặn trình biên dịch tự động tối ưu hóa hoặc để lộ các chuỗi dữ liệu nguyên bản trong file object (`.obj`) hoặc tệp tin tạm.

## 4. Defensive Perspective (Blue Team Analysis)

### Statistical Analysis
Chuyên viên phân tích bảo mật sử dụng các công cụ như `PE-bear` hoặc script Python để đo lường entropy từng section. Một section dữ liệu có entropy bất thường so với code section là một dấu hiệu cảnh báo.

### Loop Pattern Recognition
Engine phân tích hành vi (Emulation/Sandboxing) giám sát các vòng lặp thực hiện thao tác XOR hoặc biến đổi dữ liệu trên một vùng nhớ lớn. Các mẫu hình giải mã (Decryption loops) là một trong những đặc điểm nhận diện hành vi malware (Behavioral signature).

---
**Chuyển sang Stage 3:** Nghiên cứu kỹ thuật triệt tiêu hoàn toàn sự hiện diện của các API nhạy cảm trong IAT để tăng mức độ ẩn danh trước engine phân tích tĩnh.
