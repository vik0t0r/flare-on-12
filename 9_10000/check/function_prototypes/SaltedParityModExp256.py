from typing import ByteString

# ---------- shared helpers ----------

def _mul256_le(x: ByteString, y: ByteString) -> bytes:
    """Schoolbook multiply of two 32-byte little-endian numbers mod 2^256."""
    assert len(x) == len(y) == 32
    out = [0] * 32
    carry = 0
    for n in range(32):
        s = carry
        for k in range(n + 1):
            s += x[k] * y[n - k]
        out[n] = s & 0xFF
        carry = s >> 8
    return bytes(out)  # higher limbs are discarded (mod 2^256)

def _pow_mod_2_256_le(base_le: bytes, exp: int) -> bytes:
    """base^exp mod 2^256 using little-endian byte multiplication."""
    assert len(base_le) == 32
    acc = (1).to_bytes(32, "little")
    a = base_le
    e = exp
    while e:
        if e & 1:
            acc = _mul256_le(acc, a)
        a = _mul256_le(a, a)
        e >>= 1
    return acc

def _exp_bytes_le_31(A,B,C,D) -> list:
    """
    Rebuild the 31-byte exponent window exactly as in the binary:
      qword stores at rbp-0x68, -0x60, -0x59, -0x51 (little-endian),
      then read 31 bytes starting at rbp-0x68.
    """
    #A = 0x82F070781862E9C3  # mov rax,-0x7d0f8f87e79d163d
    #B = 0xC09CC59CD86C9F8D  # mov rdx,-0x3f633a6327936073
    #C = 0x5AC430882825A4C0
    #D = 0x0C80FB948E4DBC65

    stack = {}
    def store(off, q):
        for i in range(8):
            stack[off + i] = (q >> (8 * i)) & 0xFF
    store(-0x68, A)
    store(-0x60, B)
    store(-0x59, C)
    store(-0x51, D)

    return [(stack.get(-0x68 + i, 0) & 0xFF) for i in range(31)]

def exp_int_le(A,B,C,D) -> int:
    """Exponent as an integer, LSB-first across the 31 bytes."""
    eb = _exp_bytes_le_31(A,B,C,D)
    return sum(b << (8*i) for i, b in enumerate(eb))  # 248-bit odd integer


# ---------- forward (for reference/testing) ----------

def forward(buf: bytearray,E: int, key32: int) -> None:
    if len(buf) != 32:
        raise ValueError("buffer must be exactly 32 bytes")

    # xor first dword with key (LE)
    d0 = int.from_bytes(buf[0:4], "little") ^ (key32 & 0xFFFFFFFF)
    buf[0:4] = d0.to_bytes(4, "little")

    # stash original LSB; force odd
    orig_lsb = buf[0] & 1
    buf[0] |= 1

    # exponentiation
    #E = _exp_int_le()

    out = _pow_mod_2_256_le(bytes(buf), E)
    buf[:] = out

    # final LSB tweaks
    buf[0] ^= orig_lsb
    buf[0] ^= 1


# ---------- inverse ----------

def inverse_inteneral(buf: bytearray,E:int, key32: int) -> None:
    """
    In-place inverse of f56025090076703518484.

    Steps:
      1) orig_lsb := buf[0] & 1  (final LSB equals original LSB)
      2) undo final LSB tweaks: buf[0] ^= 1; buf[0] ^= orig_lsb
      3) buf <- buf^(E^{-1} mod 2^(256-2)) (still odd throughout)
      4) restore original LSB: buf[0] = (buf[0] & 0xFE) | orig_lsb
      5) undo initial xor: buf[0:4] ^= key32
    """
    if len(buf) != 32:
        raise ValueError("buffer must be exactly 32 bytes")

    # 1) recover original LSB directly from the output buffer
    orig_lsb = buf[0] & 1

    # 2) undo final LSB xors (reverse order of forward, though XOR order doesn’t matter)
    buf[0] ^= 1
    buf[0] ^= orig_lsb

    # 3) invert exponentiation on the odd subgroup (units modulo 2^256)
    # In (Z/2^nZ)^× for n>=3, the automorphism x->x^E is invertible iff E is odd,
    # with inverse exponent taken modulo 2^(n-2).
    #E = _exp_int_le()                 # 248-bit odd exponent
    MOD = 1 << 254                    # 2^(256-2)
    E_inv = pow(E, -1, MOD)           # modular inverse exponent
    pre = _pow_mod_2_256_le(bytes(buf), E_inv)
    buf[:] = pre

    # 4) restore the original LSB that existed *before* the forward "force odd" step
    buf[0] = (buf[0] & 0xFE) | orig_lsb

    # 5) undo initial 32-bit xor
    d0 = int.from_bytes(buf[0:4], "little") ^ (int(key32) & 0xFFFFFFFF)
    buf[0:4] = d0.to_bytes(4, "little")


def inverse(buf: bytes,E:int, key32: int) -> bytes:
    bt = bytearray(buf)
    inverse_inteneral(bt, E, key32)
    return bytes(bt)

# ---------- quick round-trip check (uses key32=0 as example) ----------
if __name__ == "__main__":
    E = exp_int_le(0xbb1a12211a69067, 0x97D399C46579DD84, 0x8E65FFACBB70DF97, 0xDD1AD28BEEEE55D8)


    prev = bytearray.fromhex("3b352e452366223a90d5d61533339883aa4276a4545af703f2b9c834633e0941")
    forward(prev, E, key32=0)
    print(prev.hex())

    prev = bytearray.fromhex("12 e5 a5 0d 58 48 e5 a2 80 be 79 01 6f 68 10 26 e3 70 0c dd c3 42 85 55 4c 45 7f 9c d7 d0 0b 4b")
    inverse_inteneral(prev, E, key32=0)
    print(prev.hex())

    prev = bytearray.fromhex("13 E5 A5 0D 58 48 E5 A2 80 BE 79 01 6F 68 10 26 E3 70 0C DD C3 42 85 55 4C 45 7F 9C D7 D0 0B 4B")
    inverse_inteneral(prev, E, key32=0)
    print(prev.hex())