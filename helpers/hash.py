def additive_hash(s: str) -> int:
    h = 0x1F2E3D4C
    for b in s.encode('utf-8'):
        h = (h + b) & 0xFFFFFFFF
        h = (h * 0x1003F) & 0xFFFFFFFF
        h ^= (h >> 11)
    return h

def additive_hash_ci16(s: str) -> int:
    h = 0x1F2E3D4C
    for c in s.lower():
        b = ord(c)
        h = (h + b) & 0xFFFFFFFF
        h = (h * 0x1003F) & 0xFFFFFFFF
        h ^= (h >> 11)
    return h

print("kernel32.dll :", hex(additive_hash_ci16("kernel32.dll")))
print("LoadLibraryA :", hex(additive_hash("LoadLibraryA")))
print("VirtualAlloc :", hex(additive_hash("VirtualAlloc")))
print("VirtualProtect:", hex(additive_hash("VirtualProtect")))
print("MessageBoxA  :", hex(additive_hash("MessageBoxA")))