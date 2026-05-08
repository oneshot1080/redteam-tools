import sys
import random

WORDLIST = [
    "system", "update", "service", "network", "kernel", 
    "buffer", "status", "report", "config", "memory",
    "driver", "process", "thread", "socket", "packet",
    "device", "handle", "access", "policy", "active"
]

def split_shellcode(data):
    indexed_pieces = list(enumerate(data))
    
    random.shuffle(indexed_pieces)
    
    final_payload = ""
    
    for original_index, byte_value in indexed_pieces:
        junk_word = random.choice(WORDLIST)
        
        fragment = f"{junk_word}-{original_index}-{byte_value} "
        final_payload += fragment

    return final_payload.encode('utf-8')

if __name__ == "__main__":
    if (len(sys.argv) < 2):
        print("Usage: python jigsaw.py <input_file> [output_file]")
        sys.exit(1)
    
    input_file = sys.argv[1]
    
    parts = input_file.rsplit('.', 1)
    if len(sys.argv) == 2:
        output_file = f"{parts[0]}_splitted.{parts[1]}" if len(parts) > 1 else f"{input_file}_splitted"
    else:
        output_file = sys.argv[2]

    try:
        with open(input_file, 'rb') as f:
            data = f.read()

        splitted_data = split_shellcode(data)

        with open(output_file, "wb") as f:
            f.write(splitted_data)

        print(f"[*] Done! {input_file} has been splitted and mixed with junk data.")
        print(f"[*] Output file: {output_file}")
        print(f"[*] Original Len: {len(data)} bytes")
        print(f"[*] Splitted Len: {len(splitted_data)} bytes")
        
    except Exception as e:
        print(f"[!] Error: {e}")