# do not care: python 3.11
from z3 import *

# --- inputs -------------------------------------------------------------
TARGET = 0xbc42d5779fec401                     # your hex target
coeffs = [ 0x000000000279342F,  # 1
           0x000000000C678DB8,  # 2
           0x00000000087D0F40,  # 3
           0x000000000CC48D40,  # 4
           0x000000000C60A7F3,  # 5
           0x000000000716C0D7,  # 6
           0x00000000032C5F65,  # 7
           0x000000000B49D7AF,  # 8
           0x0000000001B186D3,  # 9
           0x000000000545D8D5,  # 10
           0x0000000006B2F406,  # 11
           0x00000000009A868C,  # 12
           0x0000000007024229,  # 13
           0x00000000048BDAAE,  # 14
           0x0000000005F8F14F,  # 15
           0x0000000009D5D059,  # 16
           0x000000000DC0222F,  # 17
           0x0000000003D1D2B6,  # 18
           0x000000000D63209A,  # 19
           0x000000000B3C02CB,  # 20
           0x0000000006FB781E,  # 21
           0x000000000F2D7EEE,  # 22
           0x000000000CA922EA,  # 23
           0x000000000ADF00DF,  # 24
           0x0000000004775803 # 25
           ]                                   # length 25, i0..i24 (ints)
assert len(coeffs) == 25



# If each variable has its own 10-element set, instead do:
allowed_sets = [
    #0          1          2           3         4          5          6          7          8          9
    [0xA63E6DA, 0x6235F14, 0x4F0F5AB, 0xBD10E80, 0xFB4A7F3, 0xB740F27, 0x9B0DADD, 0xB170C53, 0x3422980, 0xCDA7324], #1
    [0x8FAC789, 0x5106A9F, 0x806E2B,  0xA67E94E, 0xD9F51E3, 0x9B4C649, 0x89DC612, 0x901BEC3, 0x22F382F, 0xBC76073], #2
    [0xCF45253, 0x8B3BD97, 0x6D50E66, 0xE616E02, 0x198C32D, 0xD583BE1, 0xC413BD8, 0xCFB3809, 0x5D28307, 0xF6ADAFB], #3
    [0x628936B, 0x23E2D01, 0xD01FFCE, 0x795C914, 0xB797345, 0x78EE0E7, 0x5CB9470, 0x6DBCA2D, 0xE047CFF, 0x79C93BA], #4
    [0x4BF8AE6, 0x7EE433, 0xDF3F269,  0x62CA6C7, 0xA105E36, 0x5CFA0D4, 0x40C5320, 0x572A11C, 0xC4504C2, 0x5DD5C6E], #5
    [0xE1B958F, 0xA310799, 0x44876BF, 0xF88AFAC, 0x2BFFB66, 0xED595F7, 0xDBE9118, 0xE2243B8, 0x5F7409B, 0xF8F981E],  # 6
    [0x214FADE, 0xDD47B84, 0xA9D07EA, 0x38222F8, 0x6B97E2A, 0x278D07C, 0x161D455, 0x21BD10C, 0x99A8493, 0x332D557],  # 7
    [0xDD2F3E3, 0x9E86159, 0x8B60AED, 0xF4011CB, 0x323A884, 0xF392774, 0xD75F218, 0xE860DAA, 0x7074035, 0x9F88F8],  # 8
    [0x1CC5E1D, 0xD8BA5AD, 0x9A80C12, 0x33982F9, 0x71D2A38, 0x2DC808E, 0x1193716, 0x27F811A, 0xAAA8F39, 0x442DD7D],  # 9
    [0xB00A705, 0x716356B, 0x537984C, 0xC6DC0D2, 0xFA53A2F, 0xBBAB8DD, 0xAA3A4F6, 0xB079147, 0x4351E93, 0xDCD491F],  # 10
    [0x45CBF9A, 0x1C1860, 0xB8C31DC,  0x5C9D5BB, 0x9013986, 0x4C08538, 0x3A98991, 0x46385A0, 0xD3AEE7F, 0x6D32230],  # 11
    [0xDB8A633, 0x9CE5419, 0x74342C3, 0xF25FA0C, 0x30985AC, 0xF1F103C, 0xD5BA758, 0xE6BF975, 0x59475D7, 0xF2CA4D2],  # 12
    [0x1B231E5, 0xD718955, 0x835406C, 0x31F5FB8, 0x702F6FB, 0x2C25FB7, 0xFF0BDE, 0x2655E2B, 0x937D95F,  0x2D0031C],  # 13
    [0x5ABAC97, 0x1C13181, 0xE89F9B4, 0x718C0F4, 0xA500881, 0x665AAAF, 0x54EA2F0, 0x5B27560, 0xD877273, 0x71FAB36],  # 14
    [0x3F32139, 0xFB29771, 0x9C9E1DB, 0x5604724, 0x8978A6F, 0x456F4D8, 0x33FF801, 0x3F9FAD0, 0xB78A97F, 0x510F13B],  # 15
    [0xFD8DD7F, 0xBEE5ACD, 0x80ABD8C, 0x145EB58, 0x5298318, 0x13F11F0, 0xF7BDD8C, 0x8BEA39, 0x90D3AD9,  0x2A56105],  # 16
    [0xEE6A2C0, 0xAA6350E, 0x973DBDD, 0x53E6B5, 0x4378DE5,  0xFF6F952, 0xE338ACB, 0xF99F85E, 0x7C4F47D, 0x15D353A],  # 17
    [0x7CBA2DB, 0x3E1304D, 0xF515B59, 0x938C620, 0xC70394D, 0x885BAFB, 0x76EA324, 0x7D28C35, 0x1001141, 0xA985BFD],  # 18
    [0x1771A45, 0xD36638C, 0xB57C613, 0x2E43A78, 0x61B813B, 0x1DAEDF4, 0xC3F1CD, 0x17DEC14, 0xA554138,  0x3ED96C5],  # 19
    [0xA344022, 0x649D21E, 0x10D98C6, 0xBA16C0D, 0xF8505CD, 0xB9AB23F, 0x9D74759, 0xAE76964, 0x2101227, 0xBA846C3],  # 20
    [0x942420D, 0x501BBBD, 0x276B293, 0xAAF62D0, 0xE930A20, 0xA526C9F, 0x88F3936, 0x9F56B03, 0xC7E8B7,  0xA603004],  # 21
    [0xCEC7950, 0x901F8C8, 0x31952CD, 0xE599B3E, 0x190D7C8, 0xDA64460, 0xC8F782B, 0xCF32F2A, 0x4C82BD5, 0xE604111],  # 22
    [0x697C6C8, 0x25729B2, 0xF1FC1FF, 0x804E2E5, 0xB3C5630, 0x6FBAC8A, 0x5E4A84F, 0x69EAF16, 0xE1D78AC, 0x7B5AF49],  # 23
    [0xCF33DB0, 0x908BC88, 0x7D6583D, 0xE60579B, 0x243EE54, 0xE5969A4, 0xC963C2F, 0xDA657FA, 0x6278604, 0xFBFDAA8],  # 24
    [0x75815E, 0xC34FA83, 0x85153D0,  0x1E2AB7F, 0x5C643BE, 0x185AA6C, 0xFC246D0, 0x128A844, 0x953AC3B, 0x2EBFFFF]  # 25
]
assert all(len(S)==10 for S in allowed_sets)
# ------------------------------------------------------------------------

# Build Z3 model
x = [Int(f"x{j}") for j in range(25)]
s = Solver()

# Domain constraints: x_j ∈ S_j
for j, S in enumerate(allowed_sets):
    s.add(Or([x[j] == v for v in S]))

# Main linear equation
s.add(Sum([coeffs[j] * x[j] for j in range(25)]) == TARGET)

# Optional: easy tightening — global min/max bound to help the solver (cheap but useful)
mins = [min(S) for S in allowed_sets]
maxs = [max(S) for S in allowed_sets]
lo = Sum([coeffs[j] * (mins[j] if coeffs[j] >= 0 else maxs[j]) for j in range(25)])
hi = Sum([coeffs[j] * (maxs[j] if coeffs[j] >= 0 else mins[j]) for j in range(25)])
# TARGET must be within [lo, hi]
s.add(lo <= TARGET, TARGET <= hi)

# Optional: modular consistency constraints (tightens search a lot; keep 1–3 primes)
for p in [23, 29, 31]:
    s.add(Sum([(coeffs[j] * x[j]) % p for j in range(25)]) % p == (TARGET % p))

# Solve
count = 0
if s.check() == sat:
    m = s.model()
    sol = [m[v].as_long() for v in x]
    print("SAT")
    for j, val in enumerate(sol):
        print(f"x{j} = {val} = {allowed_sets[j].index(val)}")
    lhs = sum(coeffs[j]*sol[j] for j in range(25))
    print("Check sum =", lhs)
    count += 1
    print(count)

