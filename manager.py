"""
Random Password Generator - Project 3
DecodeLabs Python Programming Industrial Training Kit

Goal: Ask the user for a desired password length and generate a
cryptographically secure, random password using letters, digits,
and (optionally) symbols.

Key skills demonstrated:
- Importing modules (secrets, string)
- String manipulation using the efficient ''.join() pattern
- Input validation
- Password entropy calculation (E = L * log2(R))

Note: secrets.choice() is used instead of random.choice(). The random
module relies on the Mersenne Twister, a deterministic PRNG that is
unsuitable for anything security-related. secrets pulls from the OS's
cryptographically secure entropy source.
"""

import secrets
import string
import math


MIN_LENGTH = 8
RECOMMENDED_LENGTH = 10  # NIST SP 800-63-4 guidance for high-security contexts
MAX_LENGTH = 10


def get_password_length():
    """INPUT phase: capture and validate the target integer length."""
    while True:
        raw_value = input(f"Enter desired password length ({MIN_LENGTH}-{MAX_LENGTH}): ").strip()
        try:
            length = int(raw_value)
        except ValueError:
            print(f"⚠️  '{raw_value}' isn't a valid whole number. Try again.\n")
            continue

        if length < MIN_LENGTH:
            print(f"⚠️  Length must be at least {MIN_LENGTH} characters. Try again.\n")
            continue
        if length > MAX_LENGTH:
            print(f"⚠️  Length must be no more than {MAX_LENGTH} characters. Try again.\n")
            continue

        if length < RECOMMENDED_LENGTH:
            print(f"ℹ️  Tip: NIST recommends {RECOMMENDED_LENGTH}+ characters for high-security accounts.\n")

        return length


def include_symbols():
    """Ask whether to include punctuation symbols in the character pool."""
    choice = input("Include symbols like @ # $ %? (y/n): ").strip().lower()
    return choice.startswith("y")


def generate_password(length, use_symbols=False):
    """
    PROCESS phase: build the character pool and run the selection algorithm.
    Guarantees at least one letter, one digit, and (if requested) one symbol.
    """
    pool = string.ascii_letters + string.digits
    if use_symbols:
        pool += string.punctuation

    required_chars = [
        secrets.choice(string.ascii_letters),
        secrets.choice(string.digits),
    ]
    if use_symbols:
        required_chars.append(secrets.choice(string.punctuation))

    remaining_length = length - len(required_chars)
    random_chars = [secrets.choice(pool) for _ in range(remaining_length)]

    all_chars = required_chars + random_chars

    # Fisher-Yates shuffle (using secrets, not random) so the guaranteed
    # characters aren't always sitting at the front of the password
    for i in range(len(all_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        all_chars[i], all_chars[j] = all_chars[j], all_chars[i]

    # Efficient O(N) join instead of an O(N^2) += accumulator loop
    password = "".join(all_chars)
    return password, len(pool)


def calculate_entropy(length, pool_size):
    """E = L * log2(R) — bits of entropy, per the training deck's formula."""
    return length * math.log2(pool_size)


def display_result(password, entropy_bits):
    print("=" * 50)
    print(f"Generated Password : {password}")
    print(f"Entropy            : {entropy_bits:.1f} bits")
    if entropy_bits >= 80:
        print("Strength           : Excellent")
    elif entropy_bits >= 60:
        print("Strength           : Good")
    else:
        print("Strength           : Weak — consider a longer password")
    print("=" * 50)


def main():
    print("=" * 50)
    print("   DECODELABS PASSWORD GENERATOR")
    print("=" * 50)

    length = get_password_length()
    use_symbols = include_symbols()
    password, pool_size = generate_password(length, use_symbols)
    entropy_bits = calculate_entropy(length, pool_size)
    display_result(password, entropy_bits)


if __name__ == "__main__":
    main()