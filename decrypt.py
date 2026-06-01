# Decrypts 8-byte XOR encrypted passwords (key: B2 37 3A 63 01 3E D6 4C)
import sys

KEY = [0xB2, 0x37, 0x3A, 0x63, 0x01, 0x3E, 0xD6, 0x4C]

ct = bytes.fromhex(sys.argv[1].replace(" ", ""))
result = ""
for i in range(8):
    ch = ct[i] ^ KEY[i]
    if ch != 0:
        result = result + chr(ch)
print(result)
