"""Electrum seeds: same words, different wallet.

Electrum mnemonics look like BIP39 phrases but are not:
validity is decided by a version prefix ground into the
phrase itself -

    HMAC-SHA512(key="Seed version", msg=mnemonic)
    hex digest starts with:
        "01"   standard wallet
        "100"  segwit wallet
        "101"  two-factor
        "102"  two-factor segwit

- and the seed stretches with PBKDF2 salt "electrum"
where BIP39 uses "mnemonic". Consequences this module
demonstrates:

1. A random BIP39 phrase almost never validates as an
   Electrum seed (the prefix is a proof-of-work checksum:
   ~256 tries for "01", ~4096 for "100").
2. The same phrase fed to both systems yields different
   seeds and different wallets - restoring an Electrum
   phrase into a BIP39 wallet (or the reverse) silently
   opens an empty wallet. This is a real support-ticket
   classic, and the recovery lesson is to identify the
   seed system before concluding the funds are gone.
"""
import hashlib
import hmac as hmac_mod
import secrets
import unicodedata

from electrum_seed.bip import WORDS, seed_from_mnemonic

VERSIONS = {"01": "standard", "100": "segwit",
            "101": "two-factor", "102": "two-factor segwit"}


def _normalize(mnemonic: str) -> str:
    return unicodedata.normalize("NFKD", mnemonic)


def seed_version(mnemonic: str):
    digest = hmac_mod.new(b"Seed version",
                          _normalize(mnemonic).encode(),
                          hashlib.sha512).hexdigest()
    for prefix, name in VERSIONS.items():
        if digest.startswith(prefix):
            return prefix
    return None


def electrum_seed(mnemonic: str, passphrase: str = "") -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha512", _normalize(mnemonic).encode(),
        _normalize("electrum" + passphrase).encode(),
        2048, dklen=64)


def generate_electrum_mnemonic(version: str = "100",
                               num_words: int = 12,
                               rand=secrets.choice):
    """Grind random phrases until the version prefix
    matches. Returns (mnemonic, tries)."""
    tries = 0
    while True:
        tries += 1
        phrase = " ".join(rand(WORDS) for _ in range(num_words))
        digest = hmac_mod.new(b"Seed version",
                              phrase.encode(),
                              hashlib.sha512).hexdigest()
        if digest.startswith(version):
            return phrase, tries


def electrum_demo() -> dict:
    phrase, tries = generate_electrum_mnemonic("100")
    bip39_phrase = ("abandon abandon abandon abandon abandon "
                    "abandon abandon abandon abandon abandon "
                    "abandon about")
    e_seed = electrum_seed(phrase)
    b_seed = seed_from_mnemonic(phrase.split())
    # how often does a random BIP39-style phrase validate?
    rng = secrets.SystemRandom()
    valid = sum(
        1 for _ in range(2000)
        if seed_version(" ".join(rng.choice(WORDS)
                                 for _ in range(12))))
    return {
        "mnemonic": phrase,
        "version": seed_version(phrase),
        "grind_tries": tries,
        "canonical_bip39_phrase_electrum_version":
            seed_version(bip39_phrase),
        "same_phrase_different_seed": e_seed != b_seed,
        "random_phrases_valid_of_2000": valid,
    }
