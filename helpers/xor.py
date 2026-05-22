import sys
import argparse

def xor_data(data, key_bytes):
    """Applies XOR encryption/decryption with a multi-byte key."""
    return bytearray([b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(data)])

def main():
    parser = argparse.ArgumentParser(description="Multi-byte XOR encryption/decryption utility.")
    parser.add_argument("input", help="Input file path")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--key", default="41424344", help="XOR key in hex (e.g., 41424344 for 'ABCD')")
    
    args = parser.parse_args()
    
    try:
        key_bytes = bytes.fromhex(args.key)
    except ValueError:
        print("[-] Error: Key must be a valid hex string.")
        sys.exit(1)
    
    try:
        with open(args.input, "rb") as f:
            data = f.read()
    except Exception as e:
        print(f"[-] Error reading input file: {e}")
        sys.exit(1)
        
    result = xor_data(data, key_bytes)
    
    try:
        with open(args.output, "wb") as f:
            f.write(result)
        print(f"[+] XOR operation complete: {args.input} -> {args.output}")
        print(f"[+] Key (hex): {args.key}")
    except Exception as e:
        print(f"[-] Error writing output file: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
