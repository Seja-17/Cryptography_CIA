
#  PART 1: GCD and Mod_inverse

def gcd(a: int, b: int) -> int:
    """
    We need gcd(a, 26) == 1 to ensure the encryption
    function is one-to-one. Without this,
    multiple plaintext letters map to the same ciphertext
    letter, making decryption impossible.
    """
    while b != 0:
        a, b = b, a % b
    return a


def mod_inverse(a: int, m: int) -> int | None:
    """
    Modular Multiplicative Inverse using Extended Euclidean Algorithm.

     To find: a⁻¹ 
    
    This number must satisfy:
      (a × a⁻¹) mod m = 1
    
    EXAMPLE:
      If a = 5 and m = 26
      Answer: a⁻¹ = 21
      Explaination: (5 × 21) mod 26 = 105 mod 26 = 1 

    We need a⁻¹ for decryption.

    THE VARIABLES:
    old_r, r:
      • They start as: old_r = a, r = m
      • Each iteration, they get smaller
      • We stop when r becomes 0
    
    old_s, s:
      • These TRACK THE ANSWER as we go
      • They start as: old_s = 1, s = 0
      • After loop ends: old_s = a⁻¹

EUCLIDEAN ALGORITHM
Keep dividing and taking remainders until remainder = 0
    
    """
    old_r, r = a, m
    old_s, s = 1, 0

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    """
     Check: if old_r != 1:
      • If old_r is NOT 1, then NO INVERSE EXISTS
      • This happens when a and m are NOT coprime
    """
    if old_r != 1: 
        return None
    # To get positive number 
    return old_s % m


# -------------------------------------------------------------
#  PART 2: AFFINE CIPHER
#  The affine cipher maps each letter using a linear function:
#    Encrypt: E(x) = (a·x + b) mod 26
#    Decrypt: D(y) = a⁻¹·(y − b) mod 26
#
#  Key 'a' must be coprime with 26 so that the modular inverse
#  exists, making decryption possible.
#
#  Valid 'a' values: 1,3,5,7,9,11,15,17,19,21,23,25 (12 total)
#  With 26 values for 'b', total keyspace = 12 × 26 = 312
# -------------------------------------------------------------

def validate_key(a: int, b: int) -> bool:
    """Check that (a, b) form a valid affine key pair."""
    if not (1 <= a <= 25 and 0 <= b <= 25):
        return False
    if gcd(a, 26) != 1:
        print(f"Invalid: gcd({a}, 26) = {gcd(a, 26)} ≠ 1")
        return False
    return True


def affine_encrypt(plaintext: str, a: int, b: int) -> str:
    """

    E(x) = (a · x + b) mod 26

    Steps per character:
      1. Convert letter to number (where A=0,B=1,...,Z=25)
      2. Apply the affine formula ((a * x + b) % 26 )
      3. Convert back to letter and preserve case and non-alphabetic characters
    """
    if not validate_key(a, b):
        raise ValueError(f"Invalid key: a={a}, b={b}")

    result = []
    for ch in plaintext:
        if ch.isalpha():
            x = ord(ch.upper()) - 65          # letter → number
            encrypted = (a * x + b) % 26      
            out = chr(encrypted + 65)
            result.append(out if ch.isupper() else out.lower())
        else:
            result.append(ch)                  # keep non-alphabetic as it is

    return "".join(result)


def affine_decrypt(ciphertext: str, a: int, b: int) -> str:
    """
    Decrypt using the Affine Cipher.
    D(y) = a⁻¹ · (y − b) mod 26
    """
    if not validate_key(a, b):
        raise ValueError(f"Invalid key: a={a}, b={b}")

    a_inv = mod_inverse(a, 26)
    result = []

    for ch in ciphertext:
        if ch.isalpha():
            y = ord(ch.upper()) - 65
            decrypted = (a_inv * (y - b)) % 26
            out = chr(decrypted + 65)
            result.append(out if ch.isupper() else out.lower())
        else:
            result.append(ch)

    return "".join(result)
