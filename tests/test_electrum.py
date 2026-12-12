import sys
sys.path.insert(0, "src")
from electrum_seed.cli import first_address
from electrum_seed.electrum import (
    generate_electrum_mnemonic, seed_version)

BIP39 = ("abandon abandon abandon abandon abandon "
         "abandon abandon abandon abandon abandon "
         "abandon about")


def test_generate_segwit():
    phrase, _ = generate_electrum_mnemonic("100")
    assert seed_version(phrase) == "100"
    assert first_address(phrase).startswith("bc1q")


def test_generate_legacy():
    phrase, _ = generate_electrum_mnemonic("01")
    assert seed_version(phrase) == "01"
    assert first_address(phrase).startswith("1")


def test_bip39_phrase_rejected():
    assert seed_version(BIP39) is None


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
