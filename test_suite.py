# test_suite.py
# Comprehensive Test Suite: Encrypt → Hash → Decrypt Round-Trip

import sys
from AffineCipher import (
    gcd, mod_inverse, validate_key, 
    affine_encrypt, affine_decrypt
)
from HashFunction import strong_hash


def test_gcd():
    """Test Greatest Common Divisor function"""
    print("\n" + "="*70)
    print("TEST 1: GCD (Greatest Common Divisor)")
    print("="*70)
    
    test_cases = [
        (5, 26, 1),      # Coprime
        (12, 26, 2),     # Not coprime
        (7, 26, 1),      # Coprime
        (2, 26, 2),      # Not coprime
        (15, 26, 1),     # Coprime
        (26, 26, 26),    # Same number
    ]
    
    passed = 0
    for a, b, expected in test_cases:
        result = gcd(a, b)
        status = "PASS" if result == expected else "FAIL"
        print(f"  gcd({a:2d}, {b:2d}) = {result:2d}  (expected {expected:2d})  {status}")
        if result == expected:
            passed += 1
    
    print(f"\n  Result: {passed}/{len(test_cases)} passed")
    return passed == len(test_cases)


def test_mod_inverse():
    """Test Modular Multiplicative Inverse"""
    print("\n" + "="*70)
    print("TEST 2: Modular Multiplicative Inverse")
    print("="*70)
    print("Finding a⁻¹ such that (a × a⁻¹) ≡ 1 (mod 26)\n")
    
    test_cases = [
        (1, 26, 1),      # 1⁻¹ = 1
        (5, 26, 21),     # 5⁻¹ = 21, verify: 5×21 = 105 ≡ 1 mod 26
        (3, 26, 9),      # 3⁻¹ = 9, verify: 3×9 = 27 ≡ 1 mod 26
        (7, 26, 15),     # 7⁻¹ = 15, verify: 7×15 = 105 ≡ 1 mod 26
        (11, 26, 19),    # 11⁻¹ = 19, verify: 11×19 = 209 ≡ 1 mod 26
        (2, 26, None),   # No inverse (even number, gcd(2,26)=2)
    ]
    
    passed = 0
    for a, m, expected in test_cases:
        result = mod_inverse(a, m)
        
        if result is None:
            status = "PASS" if expected is None else "FAIL"
            print(f"  mod_inverse({a:2d}, {m:2d}) = None  (expected None)  {status}")
        else:
            # Verify: (a * a_inv) % m should equal 1
            verification = (a * result) % m
            is_correct = verification == 1 and result == expected
            status = "PASS" if is_correct else "FAIL"
            print(f"  mod_inverse({a:2d}, {m:2d}) = {result:2d}  " +
                  f"Verify: ({a} × {result}) mod {m} = {verification}  {status}")
        
        if (result == expected) or (result is None and expected is None):
            passed += 1
    
    print(f"\n  Result: {passed}/{len(test_cases)} passed")
    return passed == len(test_cases)


def test_key_validation():
    """Test Affine Key Validation"""
    print("\n" + "="*70)
    print("TEST 3: Affine Key Validation")
    print("="*70)
    print("Valid a values (coprime with 26): 1,3,5,7,9,11,15,17,19,21,23,25\n")
    
    test_cases = [
        (1, 0, True),     # Valid
        (5, 8, True),     # Valid
        (7, 10, True),    # Valid
        (2, 5, False),    # Invalid: gcd(2,26)=2
        (4, 3, False),    # Invalid: gcd(4,26)=2
        (13, 5, False),   # Invalid: gcd(13,26)=13
        (25, 25, True),   # Valid
        (26, 0, False),   # Invalid: a out of range
    ]
    
    passed = 0
    for a, b, expected in test_cases:
        result = validate_key(a, b)
        status = "✓ PASS" if result == expected else "✗ FAIL"
        print(f"  validate_key({a:2d}, {b:2d}) = {result}  (expected {expected})  {status}")
        if result == expected:
            passed += 1
    
    print(f"\n  Result: {passed}/{len(test_cases)} passed")
    return passed == len(test_cases)


def test_encryption_decryption():
    """Test Affine Cipher Encryption/Decryption Round-Trip"""
    print("\n" + "="*70)
    print("TEST 4: Affine Cipher Encryption/Decryption Round-Trip")
    print("="*70)
    
    test_cases = [
        ("HELLO WORLD", 5, 8),
        ("the quick brown fox", 7, 3),
        ("ATTACKATDAWN", 9, 2),
        ("a", 5, 8),
        ("Z", 3, 10),
        ("AaBbCc123!!!", 11, 5),
    ]
    
    passed = 0
    print()
    for plaintext, a, b in test_cases:
        encrypted = affine_encrypt(plaintext, a, b)
        decrypted = affine_decrypt(encrypted, a, b)
        
        matches = decrypted == plaintext
        status = "PASS" if matches else "FAIL"
        
        print(f"  Key: ({a:2d}, {b:2d})")
        print(f"    Plaintext:   {plaintext:30s}")
        print(f"    Encrypted:   {encrypted:30s}")
        print(f"    Decrypted:   {decrypted:30s}")
        print(f"    Round-trip:  {status}")
        print()
        
        if matches:
            passed += 1
    
    print(f"  Result: {passed}/{len(test_cases)} passed")
    return passed == len(test_cases)


def test_hash_properties():
    """Test Hash Function Properties"""
    print("\n" + "="*70)
    print("TEST 5: Hash Function Properties")
    print("="*70)
    
    print("\n[5.1] DETERMINISTIC: Same input → same hash")
    print("─" * 70)
    
    test_input = "The quick brown fox jumps over the lazy dog"
    hash1 = strong_hash(test_input)
    hash2 = strong_hash(test_input)
    hash3 = strong_hash(test_input)
    
    deterministic = (hash1 == hash2 == hash3)
    status = "PASS" if deterministic else "FAIL"
    
    print(f"  Input: '{test_input}'")
    print(f"  Hash 1: {hash1}")
    print(f"  Hash 2: {hash2}")
    print(f"  Hash 3: {hash3}")
    print(f"  All equal: {status}\n")
    
    print("[5.2] DIFFERENT INPUT → DIFFERENT HASH")
    print("─" * 70)
    
    inputs = [
        "hello",
        "hallo",  # Changed 'e' to 'a'
        "Hello",  # Changed case
        "",       # Empty string
    ]
    
    hashes = [(inp, strong_hash(inp)) for inp in inputs]
    all_different = len(set(h for _, h in hashes)) == len(hashes)
    status = "PASS" if all_different else "FAIL"
    
    for inp, h in hashes:
        print(f"  hash('{inp:10s}') = {h}")
    print(f"  All different: {status}\n")
    
    print("[5.3] OUTPUT SIZE: 256 bits (64 hex characters)")
    print("─" * 70)
    
    test_strings = ["", "a", "Hello World", "x" * 1000]
    all_correct_size = True
    
    for s in test_strings:
        h = strong_hash(s)
        is_correct = len(h) == 64
        status = "✓" if is_correct else "✗"
        print(f"  hash('{s[:20]:20s}...') length = {len(h)}  {status}")
        all_correct_size = all_correct_size and is_correct
    
    size_test = all_correct_size
    print()
    
    return deterministic and all_different and size_test


def test_avalanche_effect():
    """Test Avalanche Effect (1-bit change → ~50% output change)"""
    print("\n" + "="*70)
    print("TEST 6: Avalanche Effect (Diffusion)")
    print("="*70)
    print("Change 1 character → should affect ~50% of output bits\n")
    
    test_pairs = [
        ("hello", "hallo"),
        ("Hello World", "Hallo World"),
        ("The quick brown fox", "The quack brown fox"),
        ("password", "passwore"),
    ]
    
    passed = 0
    for msg1, msg2 in test_pairs:
        hash1 = strong_hash(msg1)
        hash2 = strong_hash(msg2)
        
        # Convert to binary and count bit differences
        bits1 = bin(int(hash1, 16))[2:].zfill(256)
        bits2 = bin(int(hash2, 16))[2:].zfill(256)
        
        diff_bits = sum(b1 != b2 for b1, b2 in zip(bits1, bits2))
        percentage = (diff_bits / 256) * 100
        
        # Avalanche effect: expect 40-60% bits different
        is_good = 40 <= percentage <= 60
        status = "PASS" if is_good else "WARN"
        
        print(f"  '{msg1:25s}' vs '{msg2:25s}'")
        print(f"    Bit differences: {diff_bits:3d}/256 ({percentage:5.1f}%)  {status}")
        print()
        
        if is_good:
            passed += 1
    
    print(f"  Result: {passed}/{len(test_pairs)} passed (expect 40-60% bit difference)")
    return passed >= len(test_pairs) - 1  # Allow 1 borderline case


def test_collision_resistance():
    """Test Basic Collision Resistance (not exhaustive, but indicative)"""
    print("\n" + "="*70)
    print("TEST 7: Collision Resistance (Basic)")
    print("="*70)
    print("Sample 100 random messages → verify all hashes unique\n")
    
    messages = [
        f"message_{i}" for i in range(100)
    ] + [
        f"Message_{i}" for i in range(50)
    ] + [
        "test", "TEST", "Test", "teSt"
    ]
    
    hashes = [strong_hash(msg) for msg in messages]
    unique_hashes = len(set(hashes))
    total = len(hashes)
    
    collisions = total - unique_hashes
    status = "PASS" if collisions == 0 else "FAIL"
    
    print(f"  Tested: {total} messages")
    print(f"  Unique hashes: {unique_hashes}")
    print(f"  Collisions: {collisions}  {status}\n")
    
    return collisions == 0


def test_complete_workflow():
    """Test Complete Workflow: Encrypt → Hash → Decrypt"""
    print("\n" + "="*70)
    print("TEST 8: COMPLETE WORKFLOW (Encrypt → Hash → Decrypt)")
    print("="*70)
    
    test_cases = [
        ("Attack at dawn", 7, 3),
        ("SECRET MESSAGE", 5, 8),
        ("Transfer $1000", 11, 12),
    ]
    
    passed = 0
    print()
    
    for plaintext, a, b in test_cases:
        print(f"  {'─'*66}")
        print(f"  MESSAGE: {plaintext}")
        print(f"  KEY: a={a}, b={b}")
        print(f"  {'─'*66}")
        
        # Step 1: Hash plaintext
        plaintext_hash = strong_hash(plaintext)
        print(f"  1. Hash plaintext:     {plaintext_hash[:32]}...")
        
        # Step 2: Encrypt
        ciphertext = affine_encrypt(plaintext, a, b)
        print(f"  2. Encrypt:            {ciphertext}")
        
        # Step 3: Hash ciphertext
        ciphertext_hash = strong_hash(ciphertext)
        print(f"  3. Hash ciphertext:    {ciphertext_hash[:32]}...")
        
        # Step 4: Decrypt
        decrypted = affine_decrypt(ciphertext, a, b)
        print(f"  4. Decrypt:            {decrypted}")
        
        # Step 5: Hash decrypted
        decrypted_hash = strong_hash(decrypted)
        print(f"  5. Hash decrypted:     {decrypted_hash[:32]}...")
        
        # Verify round-trip
        pt_match = plaintext == decrypted
        hash_match = plaintext_hash == decrypted_hash
        
        print(f"\n  VERIFICATION:")
        print(f"    Plaintext == Decrypted?  {pt_match}  {'✓' if pt_match else '✗'}")
        print(f"    Hashes match?            {hash_match}  {'✓' if hash_match else '✗'}")
        print()
        
        if pt_match and hash_match:
            passed += 1
    
    print(f"  Result: {passed}/{len(test_cases)} passed")
    return passed == len(test_cases)


def test_tampering_detection():
    """Test that Hash-based Tampering Detection works"""
    print("\n" + "="*70)
    print("TEST 9: Tampering Detection (Hash Integrity)")
    print("="*70)
    print("Encrypt message → hash → simulate tampering → verify detection\n")
    
    original = "Send $5000 to Alice"
    a, b = 5, 8
    
    # Encrypt and hash
    ciphertext = affine_encrypt(original, a, b)
    original_hash = strong_hash(ciphertext)
    
    print(f"  Original message:      {original}")
    print(f"  Encrypted:             {ciphertext}")
    print(f"  Hash:                  {original_hash[:32]}...")
    print()
    
    # Simulate tampering
    tampered_ciphertexts = [
        ciphertext[:-1] + ("A" if ciphertext[-1] != "A" else "B"),  # Change last char
        ciphertext[:5] + "X" + ciphertext[6:],                      # Change middle
        ciphertext + "X",                                            # Append char
    ]
    
    tamper_detected = 0
    for tampered in tampered_ciphertexts:
        tampered_hash = strong_hash(tampered)
        detected = tampered_hash != original_hash
        status = "DETECTED" if detected else "MISSED"
        
        print(f"  Tampered (change): {tampered[:30]:30s}")
        print(f"    Hash:            {tampered_hash[:32]}...")
        print(f"    Match original?  {tampered_hash == original_hash}  {status}")
        print()
        
        if detected:
            tamper_detected += 1
    
    print(f"  Result: {tamper_detected}/{len(tampered_ciphertexts)} tampering attempts detected")
    return tamper_detected == len(tampered_ciphertexts)


def main():
    """Run all tests"""
    print("\n")
    print("COMPREHENSIVE TEST SUITE".center(70))
    print("Affine Cipher + Pattern-Resistant Hash Function".center(70))
    print("\n")
    
    tests = [
        ("GCD Function", test_gcd),
        ("Modular Inverse", test_mod_inverse),
        ("Key Validation", test_key_validation),
        ("Encryption/Decryption", test_encryption_decryption),
        ("Hash Properties", test_hash_properties),
        ("Avalanche Effect", test_avalanche_effect),
        ("Collision Resistance", test_collision_resistance),
        ("Complete Workflow", test_complete_workflow),
        ("Tampering Detection", test_tampering_detection),
    ]
    
    results = []
    for name, test_func in tests:
        try:
            result = test_func()
            results.append((name, result))
        except Exception as e:
            print(f"\n✗ ERROR in {name}: {e}")
            results.append((name, False))
    
    # Summary
    print("\n")
    print("TEST SUMMARY".center(70))
    print("\n")
    
    passed = sum(1 for _, r in results if r)
    total = len(results)
    
    for name, result in results:
        status = "PASS" if result else "FAIL"
        print(f"  {name:35s} {status}")
    
    print(f"\n  {'─'*70}")
    print(f"  TOTAL: {passed}/{total} test groups passed")
    print(f"  {'─'*70}\n")
    
    if passed == total:
        print("ALL TESTS PASSED!")
        return 0
    else:
        print(f"  ✗ {total - passed} test group(s) failed")
        return 1


if __name__ == "__main__":
    sys.exit(main())