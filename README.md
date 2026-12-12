# Electrum Seed

Generate and validate Electrum seed phrases and derive the first address. Electrum seeds are not BIP39: the version prefix (01 legacy, 100 SegWit) lives in the phrase HMAC, and the same words derive a different wallet in each system.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/electrum-seed.git
```

## Usage

```bash
electrum-seed generate
electrum-seed generate --version 01
electrum-seed check
```

## Notes

- Generation grinds phrases until the version prefix matches, exactly like Electrum itself.
- A canonical BIP39 phrase does not validate as an Electrum seed, and vice versa. If your phrase fails here, try a BIP39 tool before panicking.

## License

MIT
