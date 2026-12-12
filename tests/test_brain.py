import hashlib
import sys
sys.path.insert(0, "src")
from brainwallet_auditor._secp import p2pkh_address
from brainwallet_auditor.cli import audit


def test_known_derivation():
    result = audit("correct horse battery staple")
    secret = int.from_bytes(hashlib.sha256(
        b"correct horse battery staple").digest(), "big")
    assert result["legacy_address"] == \
        p2pkh_address(secret)
    assert result["segwit_address"].startswith("bc1q")


def test_common_password_flagged():
    assert audit("password")["common_password"]
    assert "CRITICAL" in audit("password")["verdict"]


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
