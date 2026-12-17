# Poly1305: A Fast One-Time Message Authentication Code

A from-scratch Python implementation of **Poly1305** (Daniel J. Bernstein, 2005; standardized in [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439)). Built for our Security & Cryptography course.

## Quick start

```bash
python poly1305.py
```

Expected output:

```
ec1d0f41db1b7bf9cda26b7549a38f7c
True
False
```

No dependencies. Requires Python 3.

To use it in your own code:

```python
from poly1305 import poly1305, verify

key = bytes(range(1, 33))            # 32 bytes, use a NEW key for every message
tag = poly1305(key, b"Hello World")  # 16-byte tag
verify(key, b"Hello World", tag)     # True
```

## Files

| File | Purpose |
|---|---|
| `poly1305.py` | The implementation and a small demo |
| `README.md` | This write-up |

## 1. What is a MAC?

| | Encryption | MAC (Poly1305) |
|---|---|---|
| Goal | Hide the data | Detect any change |
| Output | Ciphertext (reversible with the key) | 16-byte tag (not reversible) |
| Message | Becomes unreadable | Stays readable |
| Gives | Confidentiality | Integrity + authenticity |

**The problem it solves:** a sender sends "Transfer 100 EGP" with a tag. An attacker changes it to "Transfer 900 EGP". The receiver recomputes the tag, it does not match, and the message is rejected.

Poly1305 is used together with ChaCha20 (ChaCha20-Poly1305) in TLS, SSH and WireGuard.

## 2. Overview

| Item | Size |
|---|---|
| Key | 256 bits (32 bytes) |
| Message | Any length |
| Tag | 128 bits (16 bytes) |

The message is treated as a **polynomial in $r$**, evaluated modulo the prime $p = 2^{130} - 5$, then masked by adding $s$.

> [!WARNING]
> A key must be used for **one message only**. Reusing it lets an attacker recover $r$ and $s$.

## 3. How it works

### Key structure (32 bytes)

- $r$ = `key[0:16]`, the multiplier. It is **clamped** before use.
- $s$ = `key[16:32]`, added at the end. It hides the accumulator.

### Clamping $r$

| Bytes | Operation | Effect |
|---|---|---|
| 3, 7, 11, 15 | `AND 15` | clears the top 4 bits |
| 4, 8, 12 | `AND 252` | clears the lowest 2 bits |

```
Before: 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10
After : 01 02 03 04 04 06 07 08 08 0a 0b 0c 0c 0e 0f 00
```

This keeps $r$ in a safe range so the arithmetic stays secure and efficient.

### Message processing

1. **Split** the message into 16-byte blocks.
2. **Convert** each block to a little-endian integer.
3. **Pad** by adding a `1` right after the last byte of the block: `n += 1 << (8 * len(block))`.
4. **Feed** $n$ into the formula.

The extra `1` makes `"a"` and `"a" + 0x00` produce different tags.

### The math

$$acc \leftarrow (acc + n) \cdot r \bmod (2^{130} - 5)$$

repeated for every block, starting from $acc = 0$, then:

$$tag = (acc + s) \bmod 2^{128}$$

The prime modulus keeps every number bounded. Adding $s$ hides $acc$, so $r$ cannot be recovered from the tag.

## 4. Implementation

See [`poly1305.py`](poly1305.py). The core function:

```python
def poly1305(key, message):
    if len(key) != 32:
        raise ValueError("Key must be 32 bytes")
    r_bytes = bytearray(key[:16])
    s = int.from_bytes(key[16:], "little")
    # clamp r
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
```

`verify` compares tags with XOR and OR instead of `==`, so the comparison time does not leak how many bytes matched (a timing-attack defence).

## 5. Worked example (Test Case 1)

Key = bytes `01 02 03 … 1f 20`, message = `"Hello World"` (11 bytes: `48 65 6c 6c 6f 20 57 6f 72 6c 64`).

| Step | Value |
|---|---|
| 1. Split key | `r = 0102…0f10`, `s = 0x201f1e1d1c1b1a191817161514131211` |
| 2. Clamp $r$ | `0x000f0e0c0c0b0a080807060404030201` |
| 3. Block $n$ | `0x01646c726f57206f6c6c6548` |
| 4. $acc = (0 + n) \cdot r \bmod p$ | `0x5c70852c595088b4e16405c62cfc0bdb` |
| 5. $tag = (acc + s) \bmod 2^{128}$ | `ec1d0f41db1b7bf9cda26b7549a38f7c` |

## 6. Test cases

| # | Message | Key | Tag | Result |
|---|---|---|---|---|
| 1 | `Hello World` | `0102…1f20` | `ec1d0f41db1b7bf9cda26b7549a38f7c` | Authentic |
| 2 | `Cryptographic Forum Research Group` | `85d6be78…4149f51b` | `a8061dc1305136c6c22b8baf0c0127a9` | Authentic (RFC 8439 vector) |
| 3 | `Hello world` (tampered) | same as #1 | `ec1d0f41…` | Rejected |

Full key for Test Case 2: `85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b`

## 7. Security notes

- **One key, one message.** Never reuse a Poly1305 key. In ChaCha20-Poly1305 a fresh one-time key is derived for every nonce.
- **Not a hash.** Without the secret key nobody can compute a valid tag.
- **Forgery probability** for a single guess is negligible (on the order of $2^{-100}$ for typical message sizes).
- **Compare tags in constant time**, as `verify` does.
- This is an educational implementation. For production, use a vetted library.

## 8. References

- D. J. Bernstein, *The Poly1305-AES message-authentication code*, 2005.
- RFC 8439, *ChaCha20 and Poly1305 for IETF Protocols*.

## Team

Mai Hamdy Sobhy, Fatma Sameh Abdelkhalek, Malak Mohammed Eyada
