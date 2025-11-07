from typing import Iterable, List, Sequence


def sbox_from_qwords(qwords: Iterable[int], byteorder: str = "little") -> List[int]:
    """
    Build an S-box (list of bytes) from 64-bit integers.

    Args:
        qwords: iterable of Python ints (each 0..2**64-1)
        byteorder: "little" (default) or "big" — how to expand each 64-bit value

    Returns:
        List[int] of length 8 * len(qwords), with values in 0..255
    """
    if byteorder not in ("little", "big"):
        raise ValueError("byteorder must be 'little' or 'big'")

    out: List[int] = []
    for i, q in enumerate(qwords):
        if not (0 <= q < 1 << 64):
            raise ValueError(f"qword #{i} is out of range for 64-bit unsigned")
        out.extend(q.to_bytes(8, byteorder))  # <-- fixed line (no .tolist())
    return list(out)


def forward(buf: bytearray, key32_le: int, sbox: Sequence[int]) -> None:
    """
    Forward transform (in place), mirroring the function you posted.

    Steps:
      1) *(uint32_le*)buf ^= key32_le
      2) For i in 0..31: buf[i] = sbox[ buf[i] ]

    Args:
        buf: 32-byte buffer, modified in place
        key32_le: 32-bit integer applied little-endian to buf[0:4]
        sbox: substitution table; must be length 32 or 256 with values in [0,255]
              (the disassembly shows 32 entries; pass 32 if that’s what you have)
    """
    if len(buf) != 32:
        raise ValueError("buf must be exactly 32 bytes")
    if len(sbox) not in (32, 256):
        raise ValueError("sbox must have length 32 or 256")
    if any(not (0 <= x <= 0xFF) for x in sbox):
        raise ValueError("sbox values must be bytes (0..255)")

    # 1) XOR first dword with the key (LE)
    d0 = int.from_bytes(buf[0:4], "little") ^ (key32_le & 0xFFFFFFFF)
    buf[0:4] = d0.to_bytes(4, "little")

    # 2) Byte-wise substitution on the first 32 bytes
    if len(sbox) == 32:
        # faithful to the C: indices must be in 0..31
        for i in range(32):
            b = buf[i]
            if b >= 32:
                raise ValueError(f"byte {i} ({b}) out of 0..31 for 32-entry table")
            buf[i] = sbox[b]
    else:
        # accepts any byte as index when a 256-entry table is provided
        for i in range(32):
            buf[i] = sbox[buf[i]]



def inverse_inteneral(buf: bytearray, sbox: Sequence[int],key32_le: int) -> None:
    """
    Exact inverse (in place).

    It applies the inverse substitution for i in 0..31 and then undoes the
    initial little-endian dword XOR.

    Args:
        buf: 32-byte buffer, modified in place
        key32_le: same 32-bit key used for the forward call (LE)
        sbox: the same table used in the forward call; must be a permutation
              on its index set (length 32 or 256), otherwise inversion is undefined.
    """
    if len(buf) != 32:
        raise ValueError("buf must be exactly 32 bytes")
    if len(sbox) not in (32, 256):
        raise ValueError("sbox must have length 32 or 256")
    if any(not (0 <= x <= 0xFF) for x in sbox):
        raise ValueError("sbox values must be bytes (0..255)")

    # Build inverse sbox and validate permutation on the relevant domain
    n = len(sbox)
    inv = [-1] * n
    for i, v in enumerate(sbox):
        if v >= n or inv[v] != -1:
            raise ValueError("sbox is not a permutation over its index set")
        inv[v] = i
    inv = bytes(inv)

    # 1) inverse substitution on the first 32 bytes
    if n == 32:
        for i in range(32):
            v = buf[i]
            if v >= 32:
                raise ValueError(f"byte {i} ({v}) out of 0..31 for 32-entry table")
            buf[i] = inv[v]
    else:
        for i in range(32):
            buf[i] = inv[buf[i]]

    # 2) undo the initial little-endian dword XOR
    d0 = int.from_bytes(buf[0:4], "little") ^ (int(key32_le) & 0xFFFFFFFF)
    buf[0:4] = d0.to_bytes(4, "little")

def inverse(buf: bytes,E:Sequence[int], key32: int) -> bytes:
    bt = bytearray(buf)
    inverse_inteneral(bt, E, key32)
    return bytes(bt)

if __name__ == "__main__":
    qwrds = [0xCFF5E18F9CB971B8,0x115249538bbe15ca, 0xB78CFE55EDAC1D38, 0xC0298EDEB6284CEE]
    print([ hex(x) for x in sbox_from_qwords(qwrds)])