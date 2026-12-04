# Zig 0.16.0: Language Reference & Coding Standards

Tài liệu này lưu trữ các kiến thức, quy chuẩn lập trình và các lưu ý đặc thù khi sử dụng Zig 0.16.0 cho phát triển hệ thống.

## 1. Naming Conventions (Quy chuẩn đặt tên)
-   **Functions**: `camelCase` (ví dụ: `resolveAPI`).
-   **Types/Structs**: `UPPER_CASE` (ví dụ: `IMAGE_DOS_HEADER`, `LIST_ENTRY`).
-   **Type Aliases**: `UPPER_CASE` (ví dụ: `VIRTUAL_ALLOC_FN`).
-   **Variables/Constants**: `snake_case` (ví dụ: `old_protect`).

## 2. Control Flow & Error Handling
-   **Error Unions**: Mọi hàm có khả năng lỗi phải trả về `!T`.
-   **try/catch**: Sử dụng `try` để chuyển tiếp lỗi lên cấp cao hơn.
-   **errdefer**: Cực kỳ quan trọng để dọn dẹp tài nguyên (ví dụ: giải phóng bộ nhớ, đóng handle) chỉ khi có lỗi xảy ra.

## 3. Memory Management (Quản lý bộ nhớ)
Zig 0.16.0 không có bộ dọn rác (GC). Mọi việc cấp phát bộ nhớ phải được thực hiện tường minh thông qua một con trỏ `std.mem.Allocator`.

### 3.1 Các Allocator phổ biến
- **`init.gpa`**: Bộ cấp phát đa năng (General Purpose Allocator). Được cung cấp sẵn qua struct `Init` trong `main`. Tự động bật tính năng kiểm tra rò rỉ bộ nhớ (leak detection) trong chế độ Debug/ReleaseSafe.
- **`init.arena.allocator()`**: Arena Allocator. Cực kỳ hữu ích cho việc cấp phát một lượng lớn dữ liệu tạm thời và giải phóng toàn bộ chúng cùng một lúc khi `main` kết thúc.
- **`std.heap.page_allocator`**: Cấp phát trực tiếp các trang bộ nhớ từ hệ điều hành. Hiệu năng thấp cho các cấp phát nhỏ nhưng tốt cho các vùng nhớ lớn (như buffer shellcode).
- **`std.heap.FixedBufferAllocator`**: Sử dụng một buffer cố định (thường nằm trên stack) làm vùng nhớ để cấp phát. Không yêu cầu syscall, cực nhanh và an toàn cho các tác vụ nhỏ.

### 3.2 Các hàm cấp phát cơ bản
- **`allocator.alloc(T, n)`**: Cấp phát một slice gồm `n` phần tử kiểu `T`. Trả về `![]T`.
- **`allocator.create(T)`**: Cấp phát bộ nhớ cho một thực thể kiểu `T`. Trả về `!*T`.
- **`allocator.free(slice)`**: Giải phóng một slice.
- **`allocator.destroy(ptr)`**: Giải phóng một con trỏ.
- **`allocator.dupe(u8, string)`**: Tạo một bản sao của chuỗi trong vùng nhớ mới.

### 3.3 Quy tắc an toàn (RAII)
- Luôn sử dụng `defer` ngay sau khi cấp phát thành công:
```zig
const buf = try allocator.alloc(u8, 1024);
defer allocator.free(buf);
```
- Sử dụng `errdefer` nếu tài nguyên chỉ cần giải phóng khi có lỗi xảy ra.
- Ưu tiên sử dụng `init.arena` cho các biến có vòng đời bằng với chương trình để triệt tiêu lỗi memory leak.
### 3.4 Deep Dive: Allocator là gì?
Trong các ngôn ngữ như C, ta dùng `malloc/free`. Trong C++ hay Rust, ta có các cơ chế phức tạp hơn (RAII/Ownership). Zig chọn cách tiếp cận **Explicit Allocation**: Mọi hàm cần bộ nhớ heap phải nhận một tham số `allocator: std.mem.Allocator`.

`std.mem.Allocator` trong Zig thực chất là một **Struct Interface**. Nó chứa một con trỏ (`ptr`) trỏ đến dữ liệu của bộ cấp phát và một bảng hàm (`vtable`) chứa các con trỏ hàm cho các thao tác: `alloc`, `free`, `resize`, `realloc`. Việc tách biệt này cho phép bạn viết code thuật toán một lần và chạy được với bất kỳ bộ cấp phát nào.

#### 1. General Purpose Allocator (init.gpa)
-   **Tác dụng**: Là bộ cấp phát "tiêu chuẩn", được tối ưu cho sự an toàn. Nó có khả năng phát hiện sử dụng bộ nhớ sau khi giải phóng (use-after-free) và rò rỉ bộ nhớ (memory leak).
-   **Cơ chế**: Thường sử dụng `DebugAllocator` bên dưới để theo dõi từng block bộ nhớ.
-   **Code mẫu**:
```zig
pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa; // GPA mặc định trong 0.16.0
    const bytes = try gpa.alloc(u8, 100);
    defer gpa.free(bytes);
}
```

#### 2. ArenaAllocator (init.arena)
-   **Tác dụng**: Quản lý bộ nhớ theo "lô". Bạn có thể cấp phát hàng ngàn lần nhưng không cần giải phóng từng cái. Khi Arena bị hủy, toàn bộ bộ nhớ bên trong nó sẽ được trả lại cho OS chỉ bằng một lệnh duy nhất.
-   **Khi nào dùng**: Xử lý một tác vụ có điểm bắt đầu và kết thúc rõ ràng (như xử lý một file config, một luồng giải mã). Cực kỳ hiệu quả về hiệu năng và triệt tiêu lỗi leak.
-   **Code mẫu**:
```zig
const arena = init.arena.allocator();
// Cấp phát thoải mái, không cần defer free
const p1 = try arena.create(u32);
const p2 = try arena.alloc(u8, 512);
// Toàn bộ sẽ tự động sạch bóng khi chương trình kết thúc
```

#### 3. FixedBufferAllocator (FBA)
-   **Tác dụng**: Cấp phát bộ nhớ từ một vùng nhớ có kích thước cố định được chuẩn bị trước (thường là một mảng trên Stack).
-   **Ưu điểm**: Không tốn chi phí Syscall, tốc độ cực nhanh, hoàn toàn xác định (deterministic).
-   **Code mẫu**:
```zig
var buffer: [2048]u8 = undefined;
var fba = std.heap.FixedBufferAllocator.init(&buffer);
const allocator = fba.allocator();

const data = try allocator.alloc(u8, 128); // Dữ liệu nằm ngay trên Stack
```

#### 4. PageAllocator
-   **Tác dụng**: Cấp phát trực tiếp các "trang" bộ nhớ (thường là 4KB) từ kernel.
-   **Khi nào dùng**: Khi cần vùng nhớ rất lớn hoặc cần căn chỉnh (Alignment) theo trang hệ thống (ví dụ: buffer cho Shellcode trước khi thực thi).
-   **Code mẫu**:
```zig
const page_alloc = std.heap.page_allocator;
const shellcode_buf = try page_alloc.alloc(u8, 4096);
defer page_alloc.free(shellcode_buf);
```

---
## 4. Zig 0.16.0 I/O Model (std.Io)
Mọi thao tác I/O trong 0.16.0 yêu cầu instance của `io` (lấy từ `init.io`).

### 4.1 Writing Raw Bytes (Ghi dữ liệu thô)
Zig 0.16.0 cung cấp hai cách chính để ghi dữ liệu ra file tùy vào độ phức tạp của tác vụ.

**Cách 1: Sử dụng `Dir.writeFile` (Nhanh & Đơn giản)**
Phù hợp để ghi toàn bộ một khối dữ liệu vào một file mới hoặc ghi đè file cũ.
```zig
const cwd = std.Io.Dir.cwd();
const data: []const u8 = &[_]u8{ 0x90, 0x90, 0x90 }; // NOP sled

try cwd.writeFile(io, .{ 
    .sub_path = "payload.bin", 
    .data = data 
});
```

**Cách 2: Sử dụng `Writer` (Ghi theo luồng / Phức tạp)**
Phù hợp khi cần ghi dữ liệu nhiều lần vào cùng một file hoặc cần buffer trung gian.
```zig
const file = try cwd.createFile(io, "output.dat", .{});
defer file.close(io);

var writer_buf: [4096]u8 = undefined;
var w = file.writer(io, &writer_buf);

// Ghi một mảng byte
try w.writeAll(&[_]u8{ 0xDE, 0xAD, 0xBE, 0xEF });

// Ghi nhiều slice cùng lúc (Vector write)
const header = "HDR";
const payload = &[_]u8{ 0x01, 0x02 };
const bytes_written = try w.writeVec(&.{ header, payload });

// Quan trọng: Flush dữ liệu từ buffer ra file thực tế
try w.flush();
```

### 4.2 Reading Raw Bytes (Đọc dữ liệu thô)
Trong 0.16.0, việc đọc file yêu cầu tạo một `Reader` kèm theo một bộ đệm trung gian (internal buffer).

**Đọc vào bộ đệm có sẵn:**
```zig
const file = try cwd.openFile(io, "data.bin", .{});
defer file.close(io);

var reader_buf: [4096]u8 = undefined;
var r = file.reader(io, &reader_buf);

var target_buf: [1024]u8 = undefined;
// readVec nhận một mảng các slice (iovec)
const bytes_read = try r.readVec(&.{&target_buf});
```

**Đọc toàn bộ file (Read to End):**
```zig
// Sử dụng allocRemaining để cấp phát và đọc toàn bộ phần còn lại của file
const content = try r.allocRemaining(allocator, 10 * 1024 * 1024); // Giới hạn 10MB
defer allocator.free(content);
```

## 5. Advanced Low-Level Features

### 5.1 Noinline Functions
Để ngăn chặn trình biên dịch gộp code (code folding) và tạo stack frame riêng (tốt cho Anti-Analysis), sử dụng keyword `noinline`:
```zig
noinline fn sensitiveTask() void { ... }
```
*Lưu ý: `@setNoInline(true)` không tồn tại trong phiên bản này.*

### 5.2 Inline Assembly (asm volatile)
Sử dụng để truy cập trực tiếp vào các thanh ghi CPU:
```zig
asm volatile ("mov %%gs:0x60, %[peb]" : [peb] "=r" (-> *const PEB));
```

### 5.3 std.mem.doNotOptimizeAway
Đảm bảo biến không bị tối ưu hóa loại bỏ, rất quan trọng khi viết "decoy code" (mã giả):
```zig
std.mem.doNotOptimizeAway(junk_variable);
```

## 6. Command Line Arguments (Juicy Main pattern)
Trong Zig 0.16.0, tham số dòng lệnh được truy cập thông qua struct `Init` truyền vào `main`.

### 6.1 Cơ chế quản lý bộ nhớ
- **`init.gpa`**: Bộ cấp phát chính, thường dùng cho các tác vụ cần kiểm soát leak chặt chẽ.
- **`init.arena`**: Một `ArenaAllocator` được hệ thống quản lý, tự động giải phóng toàn bộ bộ nhớ khi `main` kết thúc.

### 6.2 Truy cập và Tránh Memory Leak
Trên Windows, việc xử lý `args` yêu cầu chuyển đổi UTF-16 sang UTF-8, quá trình này cấp phát bộ nhớ ngầm. Nếu dùng `init.gpa`, bạn sẽ bị memory leak vì iterator `Args` không cung cấp API `deinit` công khai để giải phóng bộ đệm nội bộ này.

**Cách giải quyết chuẩn:** Luôn sử dụng `init.arena.allocator()` cho `args`.

```zig
pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    
    // Sử dụng arena để tránh memory leak và "Invalid free" panic
    const args = try init.minimal.args.toSlice(arena);
    
    // args và các chuỗi bên trong sẽ tự động được dọn dẹp khi process exit
}
```

## 7. Windows API Integration
Khi định nghĩa các hàm extern từ Windows DLLs, bắt buộc phải sử dụng `callconv(WINAPI)` (với `const WINAPI = std.builtin.CallingConvention.winapi`):
```zig
extern "kernel32" fn GetTickCount64() callconv(WINAPI) u64;
```

### 7.1 Manual DLL Side-loading
Trong môi trường reflective loading hoặc shellcode, IAT không được OS xử lý. Nếu agent cần các DLL không được nạp sẵn bởi host (ví dụ: `gdi32.dll` trong console app), bạn phải chủ động nạp chúng:
1. Phân giải `LoadLibraryW` từ `kernel32.dll`.
2. Gọi `LoadLibraryW(L"gdi32.dll")`.
3. Sau đó mới dùng `resolveAPI` để tìm hàm.

### 7.2 Struct Alignment & Padding
Khi làm việc với `extern struct` để mapping vùng nhớ hệ thống (PEB, TEB):
- **Alignment**: Zig 0.16.0 mặc định alignment theo thành viên lớn nhất.
- **Padding**: Luôn kiểm tra tài liệu (như của Geoff Chappell) để chèn các trường `reserved` hoặc `padding` (kiểu `u32`, `u64`) nhằm đảm bảo các trường quan trọng (như `NtGlobalFlag`) nằm đúng offset.
- **Tip**: Sử dụng `@offsetOf` trong các bài test để kiểm chứng offset của struct tại compile-time hoặc runtime.

## 8. Những hạn chế và thay đổi (Gotchas)
Trong quá trình phát triển trên 0.16.0, các thành phần sau có sự thay đổi so với các tài liệu Zig hiện đại:
- **`std.fs.MAX_PATH_BYTES`**: Không tồn tại. Nên sử dụng buffer cố định (ví dụ `[1024]u8`).
- **`std.process.getCwd`**: Không tồn tại trong namespace chuẩn.
- **`std.fs.selfExePath`**: Không tồn tại trong namespace chuẩn.
- **`std.unicode`**: Thiếu các helper cao cấp cho UTF-16, nên thực hiện convert thủ công khi cần gọi Windows API W-functions.

## 9. Standard Data Structures
Zig 0.16.0 cung cấp các cấu trúc dữ liệu mạnh mẽ trong `std`. Luôn chú ý đến việc quản lý bộ nhớ (Explicit Allocation).

### 9.1 ArrayList(T)
Dùng cho mảng động có kích thước thay đổi. Trong Zig 0.16.0, `std.ArrayList(T)` hoạt động tương tự như bản Unmanaged cũ: không lưu trữ allocator bên trong.

```zig
// Khởi tạo (không dùng .init(allocator))
var list = std.ArrayList(u32).empty; 
// Hoặc
var list = std.ArrayList(u32){};

// Giải phóng yêu cầu truyền allocator
defer list.deinit(allocator);

// Các method yêu cầu truyền allocator làm tham số đầu tiên
try list.append(allocator, 42);
try list.appendSlice(allocator, &[_]u32{1, 2, 3});

const items: []u32 = list.items;

// Chuyển đổi thành slice sở hữu (Owned Slice)
const slice = try list.toOwnedSlice(allocator);
```

### 9.2 AutoHashMap(K, V)
Dùng cho bảng băm với key là các kiểu dữ liệu cơ bản. Lưu ý: `std.HashMap` vẫn là bản **Managed** (lưu allocator bên trong).

```zig
var map = std.AutoHashMap(u32, []const u8).init(allocator);
defer map.deinit();

try map.put(1, "ServiceA");
```

### 9.3 StringHashMap(V)
Tối ưu cho key là chuỗi (`[]const u8`). Bản Managed.

```zig
var config = std.StringHashMap(u32).init(allocator);
defer config.deinit();

try config.put("timeout", 30);
```

### 9.4 Unmanaged Variants
Trong 0.16.0, `std.ArrayListUnmanaged` đã được gộp (alias) vào `std.ArrayList`. Các cấu trúc Unmanaged khác (như `HashMapUnmanaged`) vẫn tồn tại để tối ưu bộ nhớ (giảm kích thước struct bằng cách không lưu allocator).

```zig
var map = std.AutoHashMapUnmanaged(u32, u32).empty;
defer map.deinit(allocator);

try map.put(allocator, 1, 100);
```

### 9.5 Vectors (@Vector)
Dùng cho tính toán SIMD (Single Instruction, Multiple Data).
```zig
const vec1: @Vector(4, f32) = .{ 1.0, 2.0, 3.0, 4.0 };
const vec2: @Vector(4, f32) = .{ 5.0, 6.0, 7.0, 8.0 };
const result = vec1 + vec2; // Cộng song song 4 phần tử
```

## 10. Process Initialization (std.process.Init) - DEPRECATED
~~Trong Zig 0.16.0, hàm `main` nhận struct `Init` cung cấp mọi tài nguyên hệ thống cần thiết.~~
**Lưu ý:** Việc sử dụng `std.process.Init` sẽ kéo theo rất nhiều chuỗi (strings) từ `ntdll.dll` và `std` library vào binary, làm giảm tính stealth.

### 10.1 Silent Main Pattern (Recommended)
Sử dụng entry point không tham số và tự quản lý tài nguyên để tối ưu hóa kích thước và tính bí mật.

```zig
pub fn main() void {
    // Tự khởi tạo allocator nếu cần
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    
    // Tự parse command line bằng WinAPI (GetCommandLineW)
}
```

## 11. Reducing Binary String Footprint (Tối ưu hóa chuỗi)

### 11.1 Custom Panic Handler
Để loại bỏ các chuỗi báo lỗi mặc định của Zig (như "AntivirusInterference", "stack tracing is disabled"), hãy định nghĩa một hàm `panic` tùy chỉnh:

```zig
pub fn panic(msg: []const u8, error_return_trace: ?*std.builtin.StackTrace, ret_addr: ?usize) noreturn {
    _ = msg; _ = error_return_trace; _ = ret_addr;
    // Thoát âm thầm mà không in gì cả
    windows.kernel32.ExitProcess(1);
}
```

### 11.2 Avoiding std.os.windows
Namespace `std.os.windows` chứa hàng trăm định nghĩa hàm và chuỗi ntdll. Để binary "sạch", hãy tự định nghĩa các kiểu dữ liệu và extern functions:

```zig
// Tự định nghĩa thay vì dùng std.os.windows
const HANDLE = ?*anyopaque;
const DWORD = u32;
const LPVOID = ?*anyopaque;

extern "kernel32" fn VirtualAlloc(lpAddress: LPVOID, dwSize: usize, flAllocationType: DWORD, flProtect: DWORD) callconv(WINAPI) LPVOID;
```

### 11.3 Comptime Debug Stripping
Luôn bọc các hàm in debug bằng `comptime` check để trình biên dịch xóa bỏ hoàn toàn các chuỗi debug trong bản Release.

```zig
const is_debug = builtin.mode == .Debug;
fn dbg(comptime fmt: []const u8, args: anytype) void {
    if (is_debug) std.debug.print(fmt, args);
}
```

---
*Tham chiếu: Thực nghiệm trên môi trường Zig 0.16.0*
