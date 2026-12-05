# Stealthy Loader — Red-Team Malware Development Lab (Zig 0.16.0)

Một agent Windows viết bằng Zig để nghiên cứu kỹ thuật né tránh (evasion) ở tầng thấp:
direct/indirect syscall, API hashing qua PEB, stack spoofing, injection và một đường
liên lạc C2 kiểu Havoc. Mục đích là học Windows Internals từ cả hai phía — viết được thì
cũng phải biết phòng thủ thế nào.

> **Chỉ dùng trong lab.** Mọi thử nghiệm phải nằm trong máy ảo của bạn hoặc hệ thống mà
> bạn được phép tấn công bằng văn bản. Tác giả không chịu trách nhiệm cho việc dùng ngoài
> phạm vi đó.

## Yêu cầu

| Thứ | Phiên bản / ghi chú |
|---|---|
| Zig | **0.16.0** (`minimum_zig_version` khai báo trong `build.zig.zon`) |
| OS đích | Windows 10/11 x86_64 (build cross-compile được từ Linux/macOS) |
| Chạy test tích hợp | PowerShell trên Windows (`test.ps1`) |

## Build

```bash
zig build                 # -> zig-out/bin/OnedriveUpdate.dll
zig build -Dc2-host=10.10.14.7   # đổi host C2 (mặc định là IP lab trong build.zig)
zig build stack-verify    # -> zig-out/bin/stack_verify.exe (in ra synthetic stack)
zig build check-agent     # build rồi inject DLL vào tiến trình test qua test.ps1 (Windows)
```

Host C2 là **build option**, không nằm trong source: `src/config.zig` đọc từ
`@import("build_options")`.

## Test

```bash
zig build test
```

`build.zig` khai báo 6 test root, tất cả đều thật sự chạy:

- `src/root.zig` — ChaCha20 + exfil (Windows)
- `src/analyser/{crawler,graph,scanner,scanner_call,scanner_definitions}_test.zig` — scanner source, chạy được cả trên host không phải Windows

## Có gì trong này

| Kỹ thuật | Nơi cài đặt |
|---|---|
| Indirect syscall + SSN động (HalosGate) | `src/core/syscalls.zig`, `src/core/syscall_stub.S` |
| API resolution qua PEB, không dùng IAT | `src/resolver.zig`, `src/definitions/HASHES.zig` |
| Stack spoofing (synthetic frames) | `src/evasion/stack_spoof.zig`, xem bằng `stack_verify.zig` |
| Injection + module stomping + COFF loader | `src/core/injector.zig`, `src/core/coff_loader.zig` |
| Kiểm tra môi trường / hành vi | `src/evasion/environmental.zig`, `src/evasion/behavior.zig` |
| C2 Havoc protocol + exfil qua WinHTTP | `src/network/havoc.zig`, `src/network/client.zig`, `src/network/exfil.zig` |
| Mã hoá payload (ChaCha20, RC4) + steganography | `src/storage/crypto.zig`, `src/storage/stegano.zig` |
| Tasking (process list, screenshot, keylog) | `src/core/tasking.zig`, `src/core/spy.zig` |
| Bộ phân tích source của chính project | `src/analyser/`, diagram trong `docs/diagrams/` |

## Cấu trúc

```text
agent.zig                 entry point của DLL (export: OpenProject)
analyse_tool.zig          công cụ phân tích source -> graph
stack_verify.zig          in synthetic stack để kiểm chứng stack spoofing
build.zig, build.zig.zon  build graph + metadata (Zig 0.16.0)
src/common.zig            tiện ích dùng chung (dbg, chuỗi mã hoá)
src/config.zig            cấu hình build time (C2 host, danh tính báo về)
src/definitions/          bản đồ API Windows, mỗi DLL một file
src/core/                 syscall, injection, tasking, COFF, process, spy
src/evasion/              environmental, behavior, iat, stack spoof
src/network/              WinHTTP client, Havoc protocol, exfil
src/storage/              crypto, stegano
src/analyser/             scanner + graph (có test)
docs/                     roadmap, 4 stage, ghi chú kỹ thuật, diagram
```

## Góc nhìn phòng thủ

Repo này hữu ích nhất khi đọc ngược: mỗi kỹ thuật ở trên đều có một dấu vết để phát hiện.

| Kỹ thuật của agent | Telemetry / dấu vết phòng thủ |
|---|---|
| Indirect syscall | Return address trỏ vào `ntdll` nhưng call stack không khớp module hợp lệ; ETW `Microsoft-Windows-Kernel-Audit` |
| Stack spoofing | Frame giả không có unwind info tương ứng; kiểm tra `RtlVirtualUnwind` với module backing |
| API hashing (không IAT) | Import table quá nhỏ so với API thực sự dùng; PEB walk trong shellcode |
| Module stomping / injection | Vùng nhớ executable không có file backing; thread start trong module lạ |
| Exfil qua WinHTTP | Beacon đều theo chu kỳ tới host lạ; JA3/User-Agent của browser giả trên process không phải browser |

## Giới hạn đã biết

- `OS Build` gửi về teamserver đang để rỗng — chưa đọc từ `RtlGetVersion`.
- Danh tính báo về (`src/config.zig`) là hằng số, chưa lấy từ host thật.
- Toàn bộ là Windows-only: test đơn vị chạy được trên host khác, test tích hợp thì không.
- Chưa có kiểm thử tự động cho phần syscall/injection (cần máy Windows thật).

## Tài liệu

- [docs/roadmap.md](docs/roadmap.md) — lộ trình 4 giai đoạn
- [docs/stage_1_winapi.md](docs/stage_1_winapi.md) · [stage 2](docs/stage_2_static_evasion.md) · [stage 3](docs/stage_3_dynamic_evasion.md) · [stage 4](docs/stage_4_syscall_evasion.md)
- [docs/zig-reference.md](docs/zig-reference.md) — ghi chú Zig 0.16.0 (I/O model, allocator)
- [docs/notes/techniques.md](docs/notes/techniques.md) — nhật ký kỹ thuật và gỡ lỗi
- [CONVENTIONS.md](CONVENTIONS.md) — quy chuẩn code
- `docs/diagrams/*.dot` — đồ thị kiến trúc (Graphviz, render bằng `dot -Tpng`)

## Tham khảo

- [goodboy-framework](https://github.com/F2u0a0d3/goodboy-framework) — nguồn ý tưởng ban đầu

## License

MIT — xem [LICENSE](LICENSE).
