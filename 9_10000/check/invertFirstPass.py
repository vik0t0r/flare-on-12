from math import gcd
from functools import reduce
import struct
# ----- Field & exponent -----
p = 0xC358465F7BDF20E7
E = 0x0C8FDEED1A916723



# ----- Seeds in the exact order used by the XOR step -----
SEED_ODD = [
    0xf0439c953e508141, 0xccf55707f26afb58, 0xe399b9946ef554d8, 0x3df4978e8608a158,
    0x41f820adb50fe584, 0xd054eab41ef471e6, 0xdac0b403859f0d36, 0x8604d8443c87d817,
    0x22c7ff4f1a94d9b0, 0x8d18dd4b61d91a22, 0xdf6543dcbbd068a2, 0x2f0460be50815613,
    0x189cdf2dfce7f467, 0xbecc2f16170bb78e, 0x458a0a86b0b1dc39, 0x043af8f2581582a8,
]

# ----- Target matrix T built from even indices 0,2,...,30 -----
T_even_vals = [
    0x4f1674c0ecb9d399, 0x08265943f6b2f159, 0x5e2f8a7bf7966e00, 0x8a9f87fce81497b1,
    0x271c2349c49f222e, 0x0a68a8de1469d48af, 0x5563e01c1f99f9a3, 0x43df1612af2ff03c,
    0x8230cde551bb9e06, 0x0b1f743dfb2eeaac1, 0x0049f491faa1c6ae, 0x3557e47b54c0aa5f,
    0x0de2fd2baa222622, 0x7ff4cd966cba617f, 0x8e25aabef512c8a3, 0x89e0cb6d6804b69d,
]

def invert_first_pass(p, E, SEED_ODD, T_even_vals, quiet=False):

    def lcm(a, b): return a // gcd(a, b) * b
    # A valid universal exponent for GL(4, p): p^{ceil(log_p 4)} * lcm(p^1-1,...,p^4-1)
    lam = (p ** 1) * reduce(lcm, (pow(p, k) - 1 for k in range(1, 5)))
    D = pow(E, -1, lam)  # inverse exponent


    def as_mat16(vals): return [vals[i*4:(i+1)*4] for i in range(4)]
    T = as_mat16([v % p for v in T_even_vals])

    # ----- Mat algebra mod p -----
    def mat_mul(A, B):
        C = [[0]*4 for _ in range(4)]
        for i in range(4):
            Ai = A[i]
            for k in range(4):
                aik = Ai[k]
                if aik == 0: continue
                Bk = B[k]
                for j in range(4):
                    C[i][j] = (C[i][j] + aik * Bk[j]) % p
        return C

    def mat_pow(A, e):
        R = [[1 if i==j else 0 for j in range(4)] for i in range(4)]
        B = [row[:] for row in A]
        while e:
            if e & 1: R = mat_mul(R, B)
            B = mat_mul(B, B)
            e >>= 1
        return R

    # ----- Invert exponent: B = T^D -----
    B = mat_pow(T, D)
    B_flat = [B[r][c] for r in range(4) for c in range(4)]

    # ----- Recover x0..x3 via XOR consistency -----
    xs = [None, None, None, None]
    ok = True
    for i, b in enumerate(B_flat):
        x = (b & ((1<<64)-1)) ^ (SEED_ODD[i] & ((1<<64)-1))
        j = i % 4
        if xs[j] is None: xs[j] = x
        elif xs[j] != x:
            ok = False
            print(f"[!] Inconsistency for x{j}: pos {i} gives {hex(x)}, earlier {hex(xs[j])}")
            break

    # ----- Re-simulate the front gate & full check to verify -----
    def front_gate(xs):
        # reproduces the 16 XORs and "< p" gate
        for i in range(16):
            v = (SEED_ODD[i] ^ (xs[i % 4] & ((1<<64)-1))) & ((1<<64)-1)
            if not (v < p):
                return False
        return True

    def build_B_from_x(xs):
        vals = [ (SEED_ODD[i] ^ (xs[i % 4] & ((1<<64)-1))) % p for i in range(16) ]
        return as_mat16(vals)

    def eq_matrix(A, B):
        for i in range(4):
            for j in range(4):
                if (A[i][j] - B[i][j]) % p != 0:
                    return False
        return True

    if ok and front_gate(xs):
        B_check = build_B_from_x(xs)
        T_check = mat_pow(B_check, E)
        ok = eq_matrix(T_check, T)
    else:
        ok = False

    if not quiet:
        print("Recovered input words:")
        for i, v in enumerate(xs):
            print(f"  x{i} = 0x{v:016x}")
        print(f"\nEnd-to-end verification: {'OK' if ok else 'FAILED'}")

    data = struct.pack('<4Q', *xs)  # < = little endian, Q = unsigned long long (8 bytes each)
    return data

if __name__ == "__main__":
    print(invert_first_pass(p, E, SEED_ODD,T_even_vals))