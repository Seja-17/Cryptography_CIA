from AffineCipher import affine_encrypt, affine_decrypt, validate_key, mod_inverse, gcd
from HashFunction import strong_hash


if __name__ == "__main__":
    print("=" * 70)
    print("Affine Cipher + Pattern-Resistant Hash")
    print("=" * 70)

    # Example 
    a_key, b_key = 5, 8
    message = "Hello World"

    print(f"\n[AFFINE CIPHER]")
    print(f"  Key: a={a_key}, b={b_key}")
    print(f"  Mod inverse of {a_key}: {mod_inverse(a_key, 26)}")
    print(f"  Plaintext:  {message}")

    encrypted = affine_encrypt(message, a_key, b_key)
    print(f"  Encrypted:  {encrypted}")

    decrypted = affine_decrypt(encrypted, a_key, b_key)
    print(f"  Decrypted:  {decrypted}")
    print(f"  Round-trip:  {'✓ PASS' if decrypted == message else '✗ FAIL'}")

    # ── Hash Demo ──
    print(f"\n[HASH FUNCTION]")
    print(f"  hash('hello')  = {strong_hash('hello')}")
    print(f"  hash('Hello')  = {strong_hash('Hello')}")
    print(f"  hash('world')  = {strong_hash('world')}")
    print(f"  hash('')       = {strong_hash('')}")

    
    
    print(f"\n[INTEGRATION: Integrity Check]")
    secret = "Attack at dawn"
    ct = affine_encrypt(secret, 7, 3)
    digest = strong_hash(ct)
    print(f"  Plaintext:  {secret}")
    print(f"  Ciphertext: {ct}")
    print(f"  Hash(CT):   {digest}")
    print(f"\n  → Message authentication workflow:")
    print(f"    1. Encrypt message with affine cipher")
    print(f"    2. Hash the ciphertext")
    print(f"    3. Send ciphertext + hash to recipient")
    print(f"    4. Recipient hashes received ciphertext")
    print(f"    5. If hashes match → no tampering detected")

   
    print(f"\n{'=' * 70}")
    print(" INTERACTIVE MODE — Complete Encrypt → Hash → Decrypt Workflow")
    print(f"{'=' * 70}")

    while True:
        print(f"\n[MENU]")
        print(f"  1. Complete Workflow (Encrypt -> Hash -> Decrypt)")
        print(f"  2. Validate Affine Key")
        print(f"  3. Exit")
        print(f"\n{'─' * 70}")

        choice = input("Enter choice (1-3): ").strip()

        if choice == "1":
            # Complete workflow: Encrypt → Hash → Decrypt
            print(f"\n{'=' * 70}")
            print(" COMPLETE WORKFLOW: ENCRYPT → HASH → DECRYPT")
            print(f"{'=' * 70}")
            
            try:
                # Get input
                plaintext = input("\n  Enter your message: ").strip()
                a = int(input("  Enter key 'a' (valid: 1,3,5,7,9,11,15,17,19,21,23,25): "))
                b = int(input("  Enter key 'b' (0-25): "))

                if not validate_key(a, b):
                    print(f"\n Invalid key!")
                    continue

                # ── STEP 1: ENCRYPT ──
                ciphertext = affine_encrypt(plaintext, a, b)

                # ── STEP 2: HASH PLAINTEXT ──
                plaintext_hash = strong_hash(plaintext)

                # ── STEP 3: HASH CIPHERTEXT ──
                ciphertext_hash = strong_hash(ciphertext)

                # ── STEP 4: DECRYPT ──
                decrypted = affine_decrypt(ciphertext, a, b)

                # ── STEP 5: HASH DECRYPTED ──
                decrypted_hash = strong_hash(decrypted)

                # ── Display all results ──
                print(f"\n{'=' * 70}")
                print("RESULTS")
                print(f"{'=' * 70}")

                print(f"\n[INPUT]")
                print(f"  Plaintext:              {plaintext}")
                print(f"  Encryption Key (a,b):  ({a}, {b})")

                print(f"\n[STEP 1: ENCRYPT]")
                print(f"  Plaintext:              {plaintext}")
                print(f"  (encrypt with key {a},{b})")
                print(f"  Ciphertext:             {ciphertext}")
                print(f"  Modular inverse a⁻¹:   {mod_inverse(a, 26)}")

                print(f"\n[STEP 2: HASH PLAINTEXT]")
                print(f"  Input:                  {plaintext}")
                print(f"  Hash:                   {plaintext_hash}")
                print(f"  Length:                 {len(plaintext_hash)} hex (256 bits)")

                print(f"\n[STEP 3: HASH CIPHERTEXT]")
                print(f"  Input:                  {ciphertext}")
                print(f"  Hash:                   {ciphertext_hash}")
                print(f"  Length:                 {len(ciphertext_hash)} hex (256 bits)")

                print(f"\n[STEP 4: DECRYPT]")
                print(f"  Ciphertext:             {ciphertext}")
                print(f"  (decrypt with key {a},{b})")
                print(f"  Decrypted:              {decrypted}")
                print(f"  Matches original?       {'✓ YES' if decrypted == plaintext else '✗ NO'}")

                print(f"\n[STEP 5: HASH DECRYPTED]")
                print(f"  Input:                  {decrypted}")
                print(f"  Hash:                   {decrypted_hash}")
                print(f"  Length:                 {len(decrypted_hash)} hex (256 bits)")

                #Verification
                print(f"\n{'=' * 70}")
                print(" VERIFICATION")
                print(f"{'=' * 70}")

                print(f"\n  Plaintext hash matches decrypted hash?")
                match = plaintext_hash == decrypted_hash
                print(f"    Hash(plaintext):      {plaintext_hash[:32]}...")
                print(f"    Hash(decrypted):      {decrypted_hash[:32]}...")
                print(f"    Result:               {'MATCH' if match else 'MISMATCH'}")

                print(f"\n  Ciphertext hash integrity check:")
                print(f"    Ciphertext:           {ciphertext}")
                print(f"    Hash(ciphertext):     {ciphertext_hash}")
                print(f"    Use this hash to detect tampering!")

               
                #Summary
                print(f"\n{'=' * 70}")
                print(" SUMMARY TABLE")
                print(f"{'=' * 70}\n")
                
                print(f"  {'Description':<30} {'Value':<40}")
                print(f"  {'-' * 70}")
                print(f"  {'Original Message':<30} {plaintext:<40}")
                print(f"  {'Encryption Key (a,b)':<30} {f'({a}, {b})':<40}")
                print(f"  {'-' * 70}")
                print(f"  {'Encrypted Message':<30} {ciphertext:<40}")
                print(f"  {'Hash(Plaintext)':<30} {plaintext_hash:<40}")
                print(f"  {'Hash(Ciphertext)':<30} {ciphertext_hash:<40}")
                print(f"  {'-' * 70}")
                print(f"  {'Decrypted Message':<30} {decrypted:<40}")
                print(f"  {'Hash(Decrypted)':<30} {decrypted_hash:<40}")
                print(f"  {'-' * 70}")
                print(f"  {'Round-trip Verified':<30} {'SUCCESS' if decrypted == plaintext else 'FAILED':<40}")
                print(f"  {'Hashes Match':<30} {'YES' if plaintext_hash == decrypted_hash else 'NO':<40}")

            except ValueError as e:
                print(f"\n  Error: {e}")

    

        elif choice == "2":
            # Validate key
            print(f"\n[VALIDATE AFFINE KEY]")
            try:
                a = int(input("  Enter key 'a': "))
                b = int(input("  Enter key 'b': "))

                gcd_val = gcd(a, 26)
                is_valid = validate_key(a, b)

                print(f"\n  Key validation result:")
                print(f"  Key (a,b):          ({a}, {b})")
                print(f"  gcd(a, 26):         {gcd_val}")
                print(f"  Valid:              {'YES' if is_valid else 'NO'}")

                if gcd_val == 1:
                    a_inv = mod_inverse(a, 26)
                    print(f"  Modular inverse:    {a_inv}")
                    print(f"  Verification:       {a} × {a_inv} ≡ 1 (mod 26) ✓")
                else:
                    print(f"  gcd({a}, 26) ≠ 1 (not coprime)")
                    print(f"  Valid 'a' values:   1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25")
            except ValueError as e:
                print(f"  Error: {e}")

        elif choice == "3":
            print(f"\n{'=' * 70}")
            print("Exiting...")
            print(f"{'=' * 70}\n")
            break

        else:
            print(f"  Invalid choice! Please enter 1-3.")


