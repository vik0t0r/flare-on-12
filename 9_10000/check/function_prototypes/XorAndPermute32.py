from typing import Iterable

# permutation from the function: output[i] = input[perm[i]]
p = [
    3, 28, 2, 13, 4, 6, 29, 14,
   30,  9,21, 24,26,25,19, 31,
   12, 15, 7, 27, 0,20,  5, 18,
   16, 17, 1, 23,22, 8, 11, 10
]
# inverse so that input[j] = output[inv[j]]

def forward(block32: bytes, perm: list[int],secret_dword: int) -> bytes:
    inv = [0] * 32
    for i, s in enumerate(perm):
        inv[s] = i

    """Apply the transform from f47161844330565383359."""
    assert len(block32) == 32
    b = bytearray(block32)
    # XOR only low 4 bytes (little-endian dword)
    sd = secret_dword & 0xFFFFFFFF
    b[0] ^= (sd >> 0) & 0xFF
    b[1] ^= (sd >> 8) & 0xFF
    b[2] ^= (sd >> 16) & 0xFF
    b[3] ^= (sd >> 24) & 0xFF
    # permutation: out[i] = b[perm[i]]
    out = bytes(b[perm[i]] for i in range(32))
    return out

def inverse(block32: bytes, perm: list[int], secret_dword: int) -> bytes:
    inv = [0] * 32
    for i, s in enumerate(perm):
        inv[s] = i

    """Invert the transform (needs the same secret dword)."""
    assert len(block32) == 32
    y = block32
    # undo permutation: get the pre-permute bytes
    pre = bytearray(32)
    for src in range(32):
        pre[src] = y[inv[src]]  # because y[dest] = pre[src] with dest = inv[src]
    # undo the initial XOR on the first dword
    sd = int(secret_dword) & 0xFFFFFFFF
    pre[0] ^= (sd >> 0) & 0xFF
    pre[1] ^= (sd >> 8) & 0xFF
    pre[2] ^= (sd >> 16) & 0xFF
    pre[3] ^= (sd >> 24) & 0xFF
    return bytes(pre)


import struct

def reconstruct_perm_from_literals(imm0, imm1, imm2, imm3):
    """
    Rebuilds the 32-element permutation array (local_38[0..31])
    from the four 64-bit immediates used in f47161844330565383359().

    The immediates correspond to:
        mov rax, imm0
        mov rdx, imm1
        mov [rbp-0x38], rax
        mov [rbp-0x30], rdx
        mov rax, imm2
        mov rdx, imm3
        mov [rbp-0x28], rax
        mov [rbp-0x20], rdx

    Args:
        imm0..imm3 (int): 64-bit integer constants from the disassembly

    Returns:
        list[int]: 32-byte permutation values (0..31)
    """

    # Allocate enough space to simulate the stack writes (from -0x38 to -0x20+8)
    buf = bytearray(0x38 - 0x20 + 8)

    # Write exactly as in the assembly
    buf[0x00:0x00+8] = struct.pack('<Q', imm0)  # [rbp-0x38]
    buf[0x08:0x08+8] = struct.pack('<Q', imm1)  # [rbp-0x30]
    buf[0x10:0x10+8] = struct.pack('<Q', imm2)  # [rbp-0x28]
    buf[0x18:0x18+8] = struct.pack('<Q', imm3)  # [rbp-0x20]

    # Return the 32 bytes as ints (0..255)
    perm = list(buf[:32])
    return perm


# Example immediates from disassembly:
imm0 = 0x0E1D06040D021C03
imm1 = 0x1F13191A1815091E
imm2 = 0x120514001B070F0C
imm3 = 0x010B081617110A10  # note: 0x0a0117111617080b -> correct endian reversal
