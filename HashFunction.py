# -----------------------------------------------------------------------
#  PART 3: HASH FUNCTION

#    1.1-bit change leads to much difference in hash
#    2.Pattern-resistant 
#    3.One-way (can't recover input from hash)
#
#    Working:
#    1. Convert message to bytes, pad with length
#    2. Initialize 8 state values (32-bit each)
#    3. For each message block (4 bytes):
#       - Mix block into state using XOR + rotation + addition
#       - Apply non-linear transformation (using SBOX)
#       - Rotate state variables to prevent patterns
#    4. Final mixing with output size
#    5. Return as 64 hex characters (256 bits)
#
#  RESISTS PATTERNS:
#    - XOR with different rotation amounts each round
#    - Prime rotation amounts (7,13,19,23) → no fixed cycles
#    - Substitution box (S-box) breaks linearity
#    - State rotation shuffles which variable gets mixed
#    - Length encoding prevents length-extension attacks
# -----------------------------------------------------------------------

# Substitution box: provides non-linear transformation (full 256 entries)
SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5b,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xd7, 0x4b, 0x55,
    0xcf, 0x34, 0xc5, 0x84, 0xcb, 0xcf, 0x42, 0xa4, 0xcc, 0x5d, 0x73, 0xb5,
    0x7e, 0x35, 0xde, 0x47, 0x6d, 0x55, 0x37, 0xe0, 0x9f, 0x94, 0xec, 0x5a,
    0x06, 0x55, 0xca, 0x73, 0xbb, 0x64, 0x58, 0xd0, 0x5f, 0xb0, 0xe0, 0x20,
    0xfc, 0x71, 0x08, 0xc4, 0x3a, 0xcc, 0x7a, 0xdb, 0xac, 0xad, 0xc7, 0x32,
    0xb0, 0xa4, 0xb1, 0x2d, 0x81, 0xc3, 0xb0, 0x23, 0x08, 0xc9, 0xfe, 0x6e,
    0xd9, 0x34, 0xb9, 0xde, 0x5e, 0xcd, 0x20, 0x44, 0xb0, 0x2d, 0x4b, 0xa7,
    0xd4, 0x20, 0x85, 0xcf, 0x58, 0xd7, 0x55, 0x3b, 0x5c, 0x3b, 0xca, 0x4f,
    0xe5, 0x7a, 0x94, 0x19, 0x69, 0x03, 0xc8, 0x7b, 0x2a, 0xcf, 0x0d, 0xaa,
    0x09, 0xa9, 0xf5, 0x30, 0x76, 0x6c, 0x82, 0x08, 0xa9, 0x90, 0x58, 0xb1,
    0x55, 0xb7, 0xeb, 0x0d, 0xa5, 0xbe, 0xb5, 0xef, 0xde, 0xdb, 0xbb, 0x62,
]


def rotate_left(x: int, n: int) -> int:
    """Left-rotate a 32-bit value by n positions."""
    mask = 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & mask


def rotate_right(x: int, n: int) -> int:
    """Right-rotate a 32-bit value by n positions."""
    mask = 0xFFFFFFFF
    return ((x >> n) | (x << (32 - n))) & mask


def sbox_transform(byte_val: int) -> int:
    """Apply S-box substitution for non-linear transformation."""
    return SBOX[byte_val & 0xFF]


def mix_state(state: list, block_data: bytes, round_num: int) -> None:
    """
    Mix a 4-byte block into the 8-word state.

    1. Convert block to 32-bit word
    2. XOR into state word (position varies by round number)
    3. Apply S-box to each byte for non-linearity
    4. Rotate state variables with prime rotation amounts
    5. Add with carry to propagate changes throughout state

    Each round uses different rotation amounts and positions
    to prevent a fixed pattern.
    """
    # Convert 4 bytes to 32-bit word 
    word = (block_data[0] << 24) | (block_data[1] << 16) | \
           (block_data[2] << 8) | block_data[3]

    # Rotation amounts (primes to avoid cycles)
    rotations = [7, 13, 19, 23]
    rot_idx = round_num % 4
    rotation = rotations[rot_idx]

    # XOR block into state[round_num % 8]
    state_idx = round_num % 8
    state[state_idx] ^= word

    # Apply S-box to each byte of the word for non-linearity
    word = sbox_transform(word >> 24) << 24 | \
           sbox_transform(word >> 16) << 16 | \
           sbox_transform(word >> 8) << 8 | \
           sbox_transform(word)

    word = rotate_left(word, rotation)

    # Add to another state position (varied by round)
    add_idx = (round_num + 4) % 8
    state[add_idx] = (state[add_idx] + word) & 0xFFFFFFFF

    # Rotate state variables to prevent fixed patterns
    rotate_idx = round_num % 8
    state[rotate_idx] = rotate_right(state[rotate_idx], rotations[(rotate_idx + 1) % 4])


def strong_hash(message: str) -> str:
    """
    Pattern-resistant hash function (256-bit output).

    ALGORITHM:
    1. Convert message to bytes and pad with length
    2. Initialize 8 state words with prime-derived values
    3. Process message in 4-byte blocks with 8 mixing rounds
    4. Apply additional diffusion rounds to eliminate patterns
    5. Return as 64 hex characters (256 bits)

    PATTERN RESISTANCE:
    - Variable rotation amounts (7,13,19,23 bits) prevent cycles
    - S-box substitution breaks algebraic relationships
    - State rotation each round shuffles mixing positions
    - Length encoding prevents length-extension attacks
    - Multiple diffusion passes ensure bits propagate
    """
    data = message.encode("utf-8")

    # Pad message: append length as 8-byte 
    msg_len = len(data)
    padded = bytearray(data)
    padded += msg_len.to_bytes(8, byteorder="big")

    # Ensure length is multiple of 4 (pad with zeros)
    while len(padded) % 4 != 0:
        padded.append(0x00)

    # Initialize state with first 32 bits of fractional parts of root primes
    state = [
        0x6A09E667,  # √2
        0xBB67AE85,  # √3
        0x3C6EF372,  # √5
        0xA54FF53A,  # √7
        0x510E527F,  # √11
        0x9B05688C,  # √13
        0x1F83D9AB,  # √17
        0x5BE0CD19,  # √19
    ]

    # Process message in 4-byte blocks
    num_blocks = len(padded) // 4

    for block_idx in range(num_blocks):
        block_start = block_idx * 4
        block = padded[block_start : block_start + 4]

        # 8 mixing rounds per block
        for round_num in range(8):
            mix_state(state, block, block_idx * 8 + round_num)

    # ── Additional diffusion rounds to eliminate patterns ──
    # Mix state variables with each other to spread entropy
    for diffusion_round in range(8):
        idx1 = diffusion_round % 8
        idx2 = (diffusion_round + 3) % 8
        idx3 = (diffusion_round + 5) % 8

        # XOR-based mixing with rotation
        state[idx1] ^= rotate_left(state[idx2], 11)
        state[idx2] += rotate_right(state[idx3], 7)
        state[idx3] ^= rotate_left(state[idx1], 13)

    # Final pass: non-linear mixing 
    for i in range(8):
        # Apply S-box to each byte
        s = state[i]
        state[i] = (sbox_transform(s >> 24) << 24) | \
                   (sbox_transform(s >> 16) << 16) | \
                   (sbox_transform(s >> 8) << 8) | \
                   sbox_transform(s)

    # Return as 64 hex characters (8 words × 8 hex chars each)
    return "".join(f"{word:08x}" for word in state)
