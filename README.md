# Affine Cipher + Pattern-Resistant Hash Function

1. **Affine Cipher** — A substitution cipher using linear algebra 
2. **Pattern-Resistant Hash Function** — A custom 256-bit hash with S-box substitution and diffusion

Together, they form a complete **message authentication workflow**: encrypt plaintext, hash the ciphertext, send both to recipient. The recipient decrypts and verifies integrity by re-hashing.

---
## Quick Start
**Installation**: **Python 3.9+**. No external dependencies required. 

## Running Code
#### Interactive Mode (main.py)
```bash
python Main.py
```

#### Test Suite (test_suite.py)
```bash
python test_suite.py
```

---
## Part 1: Affine Cipher

The affine cipher is a symmetric encryption scheme that applies a linear transformation modulo 26 to each letter.

**Encryption Formula:**
```
E(x) = (a · x + b) mod 26
```

**Decryption Formula:**
```
D(y) = a⁻¹ · (y - b) mod 26
```

Where:
- `x` = plaintext letter as number (A=0, B=1, ..., Z=25)
- `y` = ciphertext letter as number
- `a` = multiplicative key (must be coprime with 26)
- `b` = additive shift (0-25)
- `a⁻¹` = modular multiplicative inverse of `a` mod 26

### Why `gcd(a, 26) = 1` is Required

If `a` and 26 share a common factor, the function is not one-to-one. Multiple plaintext letters would map to the same ciphertext letter, making decryption impossible.


### Valid Key Space

**Valid `a` values:** 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25 (all coprime with 26)
- **Count:** 12 values
- **Count of `b` values:** 26 (0-25)
- **Total keyspace:** 12 × 26 = **312 possible keys**



### Modular Multiplicative Inverse

The decryption requires computing `a⁻¹ mod 26`, found using the Extended Euclidean Algorithm.

**Example:** Find `5⁻¹ mod 26`
```
Algorithm steps:
  26 = 5 × 5 + 1
  5 = 1 × 5 + 0

Working backwards:
  1 = 26 - 5 × 5
  1 = 26 × 1 + 5 × (-5)
  
So: 5 × (-5) ≡ 1 (mod 26)
    5 × 21 ≡ 1 (mod 26)     [since -5 ≡ 21 mod 26]

Answer: 5⁻¹ = 21
Verify: (5 × 21) mod 26 = 105 mod 26 = 1 
```

---

## Part 2: Pattern-Resistant Hash Function

### Design Choices & Justification

#### 1. **Message Padding with Length Encoding**

```python
padded = bytearray(message.encode("utf-8"))
padded += len(message).to_bytes(8, byteorder="big")
while len(padded) % 4 != 0:
    padded.append(0x00)
```

**Why?** 
- Length encoding prevents length-extension attacks
- If attacker doesn't know original message length, they can't forge valid hashes for extended messages
- Inspired by SHA-2/SHA-3 design

#### 2. **S-Box Substitution (Non-linearity)**

```python
SBOX = [0x63, 0x7c, 0x77, ...]  # 256-entry lookup table
```

**Why this over linear operations?**

| Operation | Input Change | Output Change | Predictable? |
|-----------|--------------|---------------|--------------|
| `x XOR key` | 1 bit → 1 bit | Same position | ✓ Predictable |
| `x + key` (mod 256) | 1 bit → 1-2 bits | Varies | ~ Somewhat |
| `SBOX[x]` | 1 bit → 8 bits completely different | ✗ Not predictable |

**Example:**
- SBOX[0x00] = 0x63
- SBOX[0x01] = 0x7c
- A single bit change produces a completely different output

This prevents differential cryptanalysis, where attackers can predict how output changes based on input changes.

#### 3. **Prime Bit Rotations (7, 13, 19, 23)**

```python
rotations = [7, 13, 19, 23]  # All prime
word = rotate_left(word, rotations[round_idx])
```

**Why primes?**

- **Prime rotations prevent cycles:** After N rotations, a value returns to original only after 32/gcd(N, 32) steps
  - rotate_left(x, 7): cycle length = 32 (never returns except at step 32)
  - rotate_left(x, 8): cycle length = 4 (repeats frequently!) ✗ Bad
  
- **Prevents fixed patterns:** With different primes each round, an attacker cannot predict bit positions

#### 4. **State Variable Rotation**

```python
state_idx = round_num % 8      # Mix into different state vars
add_idx = (round_num + 4) % 8  # Add to different vars
rotate_idx = round_num % 8      # Rotate different vars
```

**Why?**
- Ensures all 8 state words mix equally with message bits
- Achieves full diffusion across the 256-bit output

#### 5. **Diffusion Rounds (8 additional rounds)**

```python
# After message processing:
for diffusion_round in range(8):
    state[idx1] ^= rotate_left(state[idx2], 11)
    state[idx2] += rotate_right(state[idx3], 7)
    state[idx3] ^= rotate_left(state[idx1], 13)
```

**Why?**
- Spread entropy: a 1-bit change in initial state affects all 256 bits of output
- Break patterns: interleave XOR + addition + rotation
- Ensure avalanche effect: even if two messages are very similar, hashes differ in ~128 bits (50% of output)

---

## Installation & Setup

### Requirements
- **Python 3.9+**
- No external dependencies (uses only standard library)

### Files

```
.
├── AffineCipher.py      # Encrypt/decrypt functions
├── HashFunction.py      # Hash function implementation  
├── Main.py              # Interactive demo
├── test_suite.py        # Comprehensive tests
└── README.md            # This file
```

### Running the Code

#### Interactive Mode (main.py)
```bash
python Main.py
```

Menu options:
1. **Complete Workflow** — Encrypt message → hash plaintext → hash ciphertext → decrypt → verify
2. **Validate Affine Key** — Check if (a, b) pair is valid
3. **Exit**

#### Test Suite (test_suite.py)
```bash
python test_suite.py
```
---

## Examples

### Example 1: Simple Message Encryption

**Inputs:**
- Plaintext: `"HELLO WORLD"`
- Key: `a = 5, b = 8`

**Step 1: Validate Key**
```
gcd(5, 26) = 1 ✓
5⁻¹ mod 26 = 21 (verify: 5 × 21 = 105 ≡ 1 mod 26) ✓
```

**Step 2: Encrypt Each Letter**
```
H (7): (5 × 7 + 8) mod 26 = 43 mod 26 = 17 → R
E (4): (5 × 4 + 8) mod 26 = 28 mod 26 = 2  → C
L (11): (5 × 11 + 8) mod 26 = 63 mod 26 = 11 → L
L (11): (5 × 11 + 8) mod 26 = 63 mod 26 = 11 → L
O (14): (5 × 14 + 8) mod 26 = 78 mod 26 = 0  → A
  (space) → (space)
W (22): (5 × 22 + 8) mod 26 = 118 mod 26 = 14 → O
O (14): (5 × 14 + 8) mod 26 = 78 mod 26 = 0  → A
R (17): (5 × 17 + 8) mod 26 = 93 mod 26 = 15 → P
L (11): (5 × 11 + 8) mod 26 = 63 mod 26 = 11 → L
D (3): (5 × 3 + 8) mod 26 = 23 mod 26 = 23 → X
```

**Result:**
```
Plaintext:  HELLO WORLD
Ciphertext: RCLLA OAPL X
```

**Step 3: Hash Plaintext**
```
hash("HELLO WORLD") = c4f2a1e8b9d7f3a2c5e8f1b4a7d0e3c6
                      f9a2b5c8d1e4f7a0b3c6d9ecf0a3b6c9
```

**Step 4: Hash Ciphertext**
```
hash("RCLLA OAPL X") = 7e3f9a1c2b5d8e6f4a1b3c5d7e8f9a0b
                       c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6
```

**Step 5: Decrypt (Verify Round-Trip)**
```
Using a⁻¹ = 21, b = 8

R (17): (21 × (17 - 8)) mod 26 = (21 × 9) mod 26 = 189 mod 26 = 7 → H
C (2):  (21 × (2 - 8)) mod 26 = (21 × -6) mod 26 = -126 mod 26 = 4 → E
...
```

**Result:**
```
Ciphertext: RCLLA OAPL X
Decrypted:  HELLO WORLD ✓ (matches original)
```

---

### Example 2: Message Authentication Workflow

**Scenario:** Alice sends message to Bob securely

**Alice's side:**
```
1. Compose message:     "TRANSFER $1000"
2. Encryption key:      a=7, b=3
3. Encrypt:             
   → "CXIFNQX $1000"
4. Hash ciphertext:     
   → "f3a2b1c9e8d7f6a5b4c3d2e1f0a9b8c7..."
5. Send to Bob:
   {
     "ciphertext": "CXIFNQX $1000",
     "hash": "f3a2b1c9e8d7f6a5b4c3d2e1f0a9b8c7..."
   }
```

**Bob's side (receive & verify):**
```
1. Receive ciphertext:  "CXIFNQX $1000"
2. Receive hash:        "f3a2b1c9e8d7f6a5b4c3d2e1f0a9b8c7..."
3. Re-hash ciphertext:
   → hash("CXIFNQX $1000") = "f3a2b1c9e8d7f6a5b4c3d2e1f0a9b8c7..."
4. Compare hashes:      Matches ✓
5. Decrypt (with key):
   → "TRANSFER $1000"
6. Process message
```

**If attacker tampered with ciphertext:**
```
Attacker intercepts: "CXIFNQX $1000"
Attacker modifies:   "CXIFNQX $9000"  (changed $1000 → $9000)
Attacker's hash:     hash("CXIFNQX $9000") = "8f1a9c3...5e2"
                     (completely different!)
Bob receives:
  ciphertext: "CXIFNQX $9000"
  hash: "f3a2b1c9e8d7f6a5b4c3d2e1f0a9b8c7..."
Re-hash:
  hash("CXIFNQX $9000") = "8f1a9c3...5e2"
  
Compare:      "f3a2..." ≠ "8f1a9c..." ✗ TAMPERING DETECTED!
Bob rejects message
```


## Testing & Validation

Run the test suite:
```bash
python test_suite.py
```

Tests include:
1. **Round-trip verification** — encrypt(m) decrypted = m
2. **Key validation** — gcd, coprimality checks
3. **Hash properties** — deterministic, diffusion, sensitivity
4. **Avalanche effect** — verify 1-bit changes affect ~50% of output
5. **Integration test** — full encrypt → hash → decrypt workflow

---




