def poly1305(key, message):
    if len(key) != 32:
        raise ValueError("Key must be 32 bytes")
    r_bytes = bytearray(key[:16])
    s = int.from_bytes(key[16:], "little")
    r_bytes[3] &= 15
    r_bytes[7] &= 15
    r_bytes[11] &= 15
    r_bytes[15] &= 15
    r_bytes[4] &= 252
    r_bytes[8] &= 252
    r_bytes[12] &= 252
    r = int.from_bytes(r_bytes, "little")
    p = (2 ** 130) - 5
    a = 0
    for i in range(0, len(message), 16):
        block = message[i:i+16]
        n = int.from_bytes(block, "little")
        n += 1 << (8 * len(block))
        a = ((a + n) * r) % p
    tag = (a + s) % (2 ** 128)
    return tag.to_bytes(16, "little")
def verify(key, message, tag):
    new_tag = poly1305(key, message)
    if len(new_tag) != len(tag):
        return False
    diff = 0
    for a, b in zip(new_tag, tag):
        diff |= a ^ b
    return diff == 0
 
key = bytes(range(1, 33))
tag = poly1305(key, b"Hello World")
print(tag.hex())
print(verify(key, b"Hello World", tag))
print(verify(key, b"Hello world", tag))