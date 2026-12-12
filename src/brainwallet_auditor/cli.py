"""Brainwallet Auditor CLI.

A brainwallet key is SHA256(passphrase). That means
anyone can grind passphrases offline at billions per
second and check the address. This tool shows what
your passphrase derives and how weak it is. It is a
warning label, not a wallet.
"""
import argparse
import getpass
import hashlib
import math
import sys

from brainwallet_auditor._secp import (hash160,
                                       p2pkh_address,
                                       pubkey_bytes)
from brainwallet_auditor.segwit import (_convertbits,
                                        bech32_encode)

COMMON = {
    "password", "123456", "123456789", "qwerty",
    "letmein", "bitcoin", "satoshi", "correct horse",
    "hunter2", "iloveyou", "admin", "welcome",
    "monkey", "dragon", "football", "sunshine",
    "master", "shadow", "superman", "trustno1",
}


def estimate_bits(passphrase: str) -> float:
    words = passphrase.split()
    if len(words) >= 3 and all(w.isalpha()
                               for w in words):
        # diceware-style: ~12.9 bits/word if truly random,
        # far less for a remembered quote; use 8.
        return len(words) * 8
    charset = 0
    if any(c.islower() for c in passphrase):
        charset += 26
    if any(c.isupper() for c in passphrase):
        charset += 26
    if any(c.isdigit() for c in passphrase):
        charset += 10
    if any(not c.isalnum() for c in passphrase):
        charset += 33
    if charset == 0:
        return 0
    return len(passphrase) * math.log2(charset) * 0.6


def audit(passphrase: str) -> dict:
    secret = int.from_bytes(
        hashlib.sha256(passphrase.encode()).digest(),
        "big")
    program = hash160(pubkey_bytes(secret))
    segwit = bech32_encode("bc", [0] + _convertbits(
        program, 8, 5))
    bits = estimate_bits(passphrase)
    return {
        "legacy_address": p2pkh_address(secret),
        "segwit_address": segwit,
        "estimated_bits": round(bits, 1),
        "common_password": passphrase.lower() in COMMON,
        "verdict": (
            "CRITICAL: common password, assume drained"
            if passphrase.lower() in COMMON else
            "CRITICAL: grindable in hours"
            if bits < 40 else
            "WEAK: grindable by a motivated attacker"
            if bits < 70 else
            "still a brainwallet: no salt, no KDF, "
            "offline grinding forever"),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="brainwallet-auditor")
    parser.parse_args(argv)
    passphrase = getpass.getpass(
        "Passphrase (hidden): ")
    result = audit(passphrase)
    for key, value in result.items():
        print(f"{key:18} {value}")
    print("if funds sit at either address, move them "
          "to a real wallet now", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
