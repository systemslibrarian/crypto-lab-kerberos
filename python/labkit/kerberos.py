"""The Kerberos steps this game needs: from password to key, and one encrypted message.

RFC 3961 and RFC 3962 describe them (encryption type 18, aes256-cts-hmac-sha1-96). For this
classroom game only. tests/test_kit.py compares the results with MIT Kerberos and OpenSSL.
"""

import functools
import hashlib
import hmac
import math
import secrets

from labkit.aes import AES256

ROUNDS = 4096  # RFC 3962 section 4: the number of PBKDF2 rounds when the KDC names no other
BLOCK = 16
CHECK_BYTES = 12


@functools.lru_cache(maxsize=64)
def n_fold(data, size):
    """RFC 3961 section 5.1: spread `data` evenly over `size` bytes."""
    bits = 8 * len(data)
    number = int.from_bytes(data, "big")
    copies = b""
    for index in range(math.lcm(len(data), size) // len(data)):
        turn = 13 * index % bits  # Every new copy is turned 13 bits further to the right.
        copies += ((number >> turn | number << bits - turn) & (1 << bits) - 1).to_bytes(len(data), "big")
    total = sum(int.from_bytes(copies[i:i + size], "big") for i in range(0, len(copies), size))
    top = 1 << 8 * size
    while total >= top:  # Whatever runs over at the left is added again at the right.
        total = total % top + total // top
    return total.to_bytes(size, "big")


def derive_key(key, constant):
    """RFC 3961 section 5.1: a new key from an old one and a public constant."""
    aes = AES256(key)
    first = aes.encrypt(n_fold(constant, BLOCK))
    return first + aes.encrypt(first)


def string_to_key(password, salt, rounds=ROUNDS):
    """RFC 3962 section 4: PBKDF2 with HMAC-SHA1, then one derive step."""
    seed = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt.encode("utf-8"), rounds, 32)
    return derive_key(seed, b"kerberos")


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _cbc_cts_encrypt(key, clear):
    """CBC with ciphertext stealing (RFC 3962 section 5): the result is as long as the input."""
    aes, blocks, previous = AES256(key), [], bytes(BLOCK)
    padded = clear + bytes(-len(clear) % BLOCK)
    for start in range(0, len(padded), BLOCK):
        previous = aes.encrypt(_xor(padded[start:start + BLOCK], previous))
        blocks.append(previous)
    if len(blocks) == 1:
        return blocks[0]
    # The last block goes in front of the one before it, and that one is cut to fit.
    *head, second_last, last = blocks
    return (b"".join(head) + last + second_last)[:len(clear)]


def _cbc_cts_decrypt(key, cipher):
    aes = AES256(key)
    if len(cipher) == BLOCK:
        return aes.decrypt(cipher)
    tail = len(cipher) % BLOCK or BLOCK
    head, last, cut = cipher[:-BLOCK - tail], cipher[-BLOCK - tail:-tail], cipher[-tail:]
    second_last = cut + aes.decrypt(last)[tail:]
    clear, previous = b"", bytes(BLOCK)
    for block in [head[i:i + BLOCK] for i in range(0, len(head), BLOCK)] + [second_last, last]:
        clear += _xor(aes.decrypt(block), previous)
        previous = block
    return clear[:len(cipher)]


def _two_keys(key, usage):
    """RFC 3961 section 5.3: one key to encrypt and one for the check value."""
    number = usage.to_bytes(4, "big")
    return derive_key(key, number + b"\xaa"), derive_key(key, number + b"\x55")


def _check_value(check_key, clear):
    return hmac.new(check_key, clear, hashlib.sha1).digest()[:CHECK_BYTES]


def encrypt(key, usage, plaintext):
    """A 16-byte random start and the plaintext, encrypted, followed by a 12-byte check value."""
    message_key, check_key = _two_keys(key, usage)
    clear = secrets.token_bytes(BLOCK) + plaintext
    return _cbc_cts_encrypt(message_key, clear) + _check_value(check_key, clear)


def decrypt(key, usage, ciphertext):
    """The plaintext, or None when the check value does not match the key."""
    message_key, check_key = _two_keys(key, usage)
    clear = _cbc_cts_decrypt(message_key, ciphertext[:-CHECK_BYTES])
    if not hmac.compare_digest(_check_value(check_key, clear), ciphertext[-CHECK_BYTES:]):
        return None
    return clear[BLOCK:]
