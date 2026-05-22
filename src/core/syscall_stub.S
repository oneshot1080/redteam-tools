# AT&T Syntax for Zig 0.16.0 LLVM Backend
.section .text
.global DoSyscall
.global SpoofCall

# DoSyscall(ssn: u16, gadget: usize, arg_count: usize, args_ptr: [*]const usize)
# %rcx = ssn
# %rdx = gadget
# %r8  = arg_count
# %r9  = args_ptr

DoSyscall:
    pushq %rbp
    movq %rsp, %rbp
    
    # Save non-volatile registers
    pushq %rbx
    pushq %rsi
    pushq %rdi
    
    movl %ecx, %eax      # eax = ssn
    movq %rdx, %r11      # r11 = gadget address
    
    movq %r8, %rbx       # rbx = arg_count
    movq %r9, %rsi       # rsi = args_ptr
    
    # We need to allocate at least 32 bytes (shadow space)
    # plus space for args 5, 6, ...
    movq %rbx, %rdi
    cmpq $4, %rdi
    jge .ds_calc_space
    movq $4, %rdi
.ds_calc_space:
    shlq $3, %rdi        # rdi = bytes needed (arg_count * 8)
    
    subq %rdi, %rsp
    andq $-16, %rsp
    
    # Copy all arguments to our new stack frame
    testq %rbx, %rbx
    jz .ds_do_call
    
    movq %rbx, %rcx
    xorq %rdx, %rdx
.ds_copy_loop:
    movq (%rsi, %rdx, 8), %r10
    movq %r10, (%rsp, %rdx, 8)
    incq %rdx
    loop .ds_copy_loop
    
.ds_do_call:
    # Load first 4 args into registers from our new stack
    movq 0(%rsp), %rcx
    movq 8(%rsp), %rdx
    movq 16(%rsp), %r8
    movq 24(%rsp), %r9
    
    # Special: syscall uses r10 instead of rcx
    movq %rcx, %r10
    
    # Call the gadget (syscall; ret)
    callq *%r11
    
    # Epilogue
    leaq -24(%rbp), %rsp # 24 = pushed rbx(8) + rsi(8) + rdi(8)
    popq %rdi
    popq %rsi
    popq %rbx
    popq %rbp
    retq

# SpoofCall(ssn: u16, target: usize, gadget: usize, arg_count: usize, args_ptr: [*]usize, spoof_data: *SpoofData)
# %rcx = ssn
# %rdx = target
# %r8  = gadget (if target == 0, this is the syscall gadget (0F 05))
# %r9  = arg_count
# [rbp+0x30] = args_ptr
# [rbp+0x38] = spoof_data

SpoofCall:
    pushq %rbp
    movq %rsp, %rbp
    
    # Save the struct pointer to R11 immediately
    movq 0x38(%rbp), %r11
    
    # Save non-volatile registers to struct
    movq %rbx, 0x10(%r11)
    movq %rdi, 0x18(%r11)
    movq %rsi, 0x58(%r11)
    movq %r12, 0x60(%r11)
    movq %r13, 0x68(%r11)
    movq %r14, 0x70(%r11)
    movq %r15, 0x78(%r11)
    
    # Save ssn, target, gadget to structured fields
    movq %rcx, 0x48(%r11)       # ssn
    movq %rdx, 0x80(%r11)       # target API
    movq %r8,  0x88(%r11)       # syscall gadget (0F 05)
    
    # Save original return address
    movq 8(%rbp), %rax
    movq %rax, 0x08(%r11)
    
    # Store restoration point in data.fixup
    leaq .fixup(%rip), %rax
    movq %rax, 0x00(%r11)
    
    # 2. Pivot Stack and build Synthetic frames
    andq $-16, %rsp
    
    # Push 0 to terminate stack walk
    pushq $0
    
    # Frame 0: RtlUserThreadStart
    subq 0x38(%r11), %rsp       # data.frame_0_size
    movq 0x40(%r11), %rax       # data.frame_0_ret
    movq %rax, (%rsp)
    
    # Frame 1: BaseThreadInitThunk
    subq 0x20(%r11), %rsp       # data.frame_1_size
    movq 0x28(%r11), %rax       # data.frame_1_ret
    movq %rax, (%rsp)
    
    # Proxy Gadget Frame: JMP [RBX]
    subq 0x30(%r11), %rsp       # data.gadget_size
    movq 0x50(%r11), %rax       # data.gadget_ret (the 'jmp [rbx]' gadget)
    movq %rax, (%rsp)
    
    # 3. Prepare for Execution
    # Set RBX to the struct pointer (it will be used as jump target by gadget)
    movq %r11, %rbx
    
    # Copy stack arguments (5+)
    movq %r9, %rcx              # arg_count
    cmpq $4, %rcx
    jle .sc_load_regs
    
    subq $4, %rcx               # num stack args to copy
    movq 0x30(%rbp), %r10       # args_ptr
    xorq %rax, %rax
.sc_copy_loop:
    movq 32(%r10, %rax, 8), %r14 # source arg (index 4+)
    movq %r14, 40(%rsp, %rax, 8) # target stack offset
    incq %rax
    loop .sc_copy_loop

.sc_load_regs:
    # Load first 4 args into registers from args_ptr
    movq 0x30(%rbp), %r10       # args_ptr
    movq 0(%r10), %rcx
    movq 8(%r10), %rdx
    movq 16(%r10), %r8
    movq 24(%r10), %r9
    
    # Target API or Syscall?
    movq 0x80(%rbx), %rax       # retrieved target API
    testq %rax, %rax
    jnz .sc_do_jump
    
    # It's a syscall
    movq 0x48(%rbx), %rax       # ssn
    movq %rcx, %r10             # syscall uses r10
    movq 0x88(%rbx), %r11       # syscall gadget (0F 05)
    jmpq *%r11                  # Jump to syscall gadget

.sc_do_jump:
    jmpq *%rax

.fixup:
    # 4. Restoration Point
    # Upon return, the gadget "jmp [rbx]" brings us here.
    # RBX still points to our SpoofData struct.
    # RAX contains the status code from the target.
    
    movq %rbx, %r11             # r11 = SpoofData*
    
    # Save the status code (RAX) temporarily in R10 (volatile)
    movq %rax, %r10
    
    # Restore non-volatile registers
    movq 0x18(%r11), %rdi
    movq 0x58(%r11), %rsi
    movq 0x60(%r11), %r12
    movq 0x68(%r11), %r13
    movq 0x70(%r11), %r14
    movq 0x78(%r11), %r15
    
    # Restore RBX last
    movq 0x10(%r11), %rbx
    
    # Restore status to RAX
    movq %r10, %rax
    
    # Clean up stack and return to main
    movq %rbp, %rsp
    popq %rbp
    retq
