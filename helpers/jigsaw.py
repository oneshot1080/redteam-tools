import sys
import random
import argparse

def jigsaw_binary(data):
    indices = list(range(len(data)))
    random.shuffle(indices)
    
    output = bytearray()
    for idx in indices:
        # Format: [4 bytes junk][4 bytes index][1 byte value] = 9 bytes per fragment
        junk = random.getrandbits(32).to_bytes(4, 'little')
        output.extend(junk)
        output.extend(idx.to_bytes(4, 'little'))
        output.extend(data[idx].to_bytes(1, 'little'))
    return output

def main():
    parser = argparse.ArgumentParser(description="Binary Jigsaw Obfuscator")
    parser.add_argument("input", help="Input file")
    parser.add_argument("output", help="Output file")
    
    args = parser.parse_args()
    
    with open(args.input, "rb") as f:
        data = f.read()
        
    obfuscated = jigsaw_binary(data)
    
    with open(args.output, "wb") as f:
        f.write(obfuscated)
    print(f"[+] Binary Jigsaw complete: {len(data)} bytes -> {len(obfuscated)} bytes")

if __name__ == "__main__":
    main()
