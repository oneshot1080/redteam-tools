import sys

def lcg_encrypt(data, seed):
    state = seed
    encrypted = bytearray()
    for b in data:
        state = (state * 1103515245 + 12345) & 0xFFFFFFFF
        key_byte = (state >> 0) & 0xFF
        encrypted.append(b ^ key_byte)
    return encrypted

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python encrypt.py <input_file> <output_file>")
        sys.exit(1)
        
    input_file = sys.argv[1]
    output_file = sys.argv[2]
    seed = 0x1337BEEF
    
    with open(input_file, "rb") as f:
        data = f.read()
        
    encrypted_data = lcg_encrypt(data, seed)
    
    with open(output_file, "wb") as f:
        f.write(encrypted_data)
        
    print(f"Done! Encrypted {len(data)} bytes to {output_file}")
