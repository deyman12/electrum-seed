"""Electrum Seed CLI.

Electrum phrases carry a version prefix in their
HMAC: 01 standard, 100 SegWit. The same words in a
BIP39 wallet derive a completely different seed -
this tool keeps them straight.
"""
import argparse
import getpass
import sys

from electrum_seed.bip import ckd_priv, seed_from_mnemonic
from electrum_seed.crypto import address_of, hash160, \
    pubkey_bytes
from electrum_seed.electrum import (electrum_seed,
                                    generate_electrum_mnemonic,
                                    seed_version)
from electrum_seed.segwit import _convertbits, bech32_encode

HARDENED = 0x80000000
VERSIONS = {"01": "standard (legacy)",
            "100": "segwit",
            "101": "2FA", "102": "2FA segwit"}


def _master(seed: bytes):
    import hashlib
    import hmac as hmac_mod
    digest = hmac_mod.new(b"Bitcoin seed", seed,
                          hashlib.sha512).digest()
    return int.from_bytes(digest[:32], "big"), digest[32:]


def first_address(phrase: str, passphrase: str = ""):
    version = seed_version(phrase)
    seed = electrum_seed(phrase, passphrase)
    k, c = _master(seed)
    if version == "100":
        # m/0'/0/0 P2WPKH
        k, c = ckd_priv(k, c, HARDENED)
        k, c = ckd_priv(k, c, 0)
        k, c = ckd_priv(k, c, 0)
        program = hash160(pubkey_bytes(k))
        data = [0] + _convertbits(program, 8, 5)
        return bech32_encode("bc", data)
    # m/0/0 legacy
    k, c = ckd_priv(k, c, 0)
    k, c = ckd_priv(k, c, 0)
    return address_of(k)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="electrum-seed")
    sub = parser.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--version", choices=["01", "100"],
                   default="100")
    sub.add_parser("check")
    args = parser.parse_args(argv)
    if args.cmd == "generate":
        phrase, tries = generate_electrum_mnemonic(
            args.version)
        print(phrase)
        print(f"version {args.version} "
              f"({VERSIONS[args.version]}), ground in "
              f"{tries} tries", file=sys.stderr)
        print(f"first address: {first_address(phrase)}",
              file=sys.stderr)
        return 0
    phrase = getpass.getpass("Phrase (hidden): ")
    version = seed_version(phrase)
    if version is None:
        print("not a valid Electrum seed phrase "
              "(it may be BIP39 instead)",
              file=sys.stderr)
        return 1
    print(f"valid Electrum seed, version {version} "
          f"({VERSIONS.get(version, 'unknown')})")
    print(f"first address: {first_address(phrase)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
