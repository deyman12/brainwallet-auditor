# Brainwallet Auditor

See what your brainwallet passphrase derives (legacy and SegWit addresses) and how grindable it is. A brainwallet key is just SHA256(passphrase): no salt, no KDF, and attackers have been draining them since 2015.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/brainwallet-auditor.git
```

## Usage

```bash
brainwallet-auditor
```

## Notes

- Entropy estimates are heuristics and deliberately pessimistic; human-chosen phrases are weaker than they look.
- This audits your own passphrase so you can move funds off it. It does not search anyone else's.

## License

MIT
