import pytest

from btcbasics.address import addresses_from_wif
from btcbasics.wif import WIFKey, decode_wif, encode_wif

# Published uncompressed WIF vector (bitcoin.it Wallet import format).
PRIVKEY = bytes.fromhex("0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d")
WIF_UNCOMPRESSED = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"

# Same 32-byte key, encoded with the compressed flag.
PRIVKEY_C = bytes.fromhex("1e99423a4ed27608a15a2616a2b0e9e52ced330ac530edcc32c8ffc6a526aedd")


def test_published_uncompressed_wif():
    assert encode_wif(PRIVKEY, compressed=False) == WIF_UNCOMPRESSED
    got = decode_wif(WIF_UNCOMPRESSED)
    assert got == WIFKey(private_key=PRIVKEY, compressed=False, testnet=False)


def test_compressed_and_testnet_roundtrip():
    wif = encode_wif(PRIVKEY_C, compressed=True)
    got = decode_wif(wif)
    assert got.private_key == PRIVKEY_C
    assert got.compressed is True
    assert got.testnet is False
    assert wif.startswith("K") or wif.startswith("L")

    testnet = encode_wif(PRIVKEY_C, compressed=True, testnet=True)
    got = decode_wif(testnet)
    assert got.private_key == PRIVKEY_C
    assert got.compressed is True
    assert got.testnet is True
    assert testnet.startswith("c")


def test_decode_wif_strips_whitespace():
    assert decode_wif("  " + WIF_UNCOMPRESSED + "\n").private_key == PRIVKEY


def test_encode_wif_rejects_wrong_length():
    with pytest.raises(ValueError, match="32 bytes"):
        encode_wif(b"\x00" * 31)


def test_decode_wif_rejects_address():
    with pytest.raises(ValueError, match="not a WIF version byte"):
        decode_wif("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")


def test_decode_wif_rejects_bad_compressed_flag():
    from btcbasics.base58 import b58encode_check

    bogus = b58encode_check(b"\x80" + PRIVKEY + b"\x02")
    with pytest.raises(ValueError, match="compressed flag"):
        decode_wif(bogus)


# Published addresses for the bitcoin.it WIF vectors.
WIF_UNCOMPRESSED_P2PKH = "1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S"
WIF_COMPRESSED = "KxFC1jmwwCoACiCAWZ3eXa96mBM6tb3TYzGmf6YwgdGWZgawvrtJ"
WIF_COMPRESSED_P2PKH = "1J7mdg5rbQyUHENYdx39WVWK7fsLpEoXZy"
WIF_COMPRESSED_P2WPKH = "bc1qh0q7g23e6pdye3sh2ttfvwmld8gfhvnmmfxuck"
WIF_TESTNET = "cNcBUemoNGVRN9fRtxrmtteAPQeWZ399d2REmX1TBjvWpRfNMy91"
WIF_TESTNET_P2PKH = "mxdivjAqQSQj4LrAMX1XLQidyfU3pCWeS7"
WIF_TESTNET_P2WPKH = "tb1qh0q7g23e6pdye3sh2ttfvwmld8gfhvnm30a0r9"
WIF_UNCOMPRESSED_PUB = bytes.fromhex(
    "04d0de0aaeaefad02b8bdc8a01a1b8b11c696bd3d66a2c5f10780d95b7df42645c"
    "d85228a6fb29940e858e7e55842ae2bd115d1ed7cc0e82d934e929c97648cb0a"
)


def test_addresses_from_uncompressed_wif():
    got = addresses_from_wif(WIF_UNCOMPRESSED)
    assert got.p2pkh == WIF_UNCOMPRESSED_P2PKH
    assert got.p2wpkh is None
    assert got.compressed is False
    assert got.testnet is False
    assert got.public_key == WIF_UNCOMPRESSED_PUB


def test_addresses_from_compressed_wif():
    got = addresses_from_wif(WIF_COMPRESSED)
    assert got.p2pkh == WIF_COMPRESSED_P2PKH
    assert got.p2wpkh == WIF_COMPRESSED_P2WPKH
    assert got.compressed is True
    assert got.testnet is False


def test_addresses_from_testnet_wif():
    got = addresses_from_wif(WIF_TESTNET)
    assert got.p2pkh == WIF_TESTNET_P2PKH
    assert got.p2wpkh == WIF_TESTNET_P2WPKH
    assert got.testnet is True
    assert got.compressed is True


def test_addresses_from_wif_rejects_a_payment_address():
    with pytest.raises(ValueError, match="not a WIF version byte"):
        addresses_from_wif(WIF_UNCOMPRESSED_P2PKH)


def test_encode_wif_rejects_out_of_range_key():
    from btcbasics.bip32 import SECP256K1_N

    with pytest.raises(ValueError, match="1..n-1"):
        encode_wif(b"\x00" * 32)
    n_bytes = SECP256K1_N.to_bytes(32, "big")
    with pytest.raises(ValueError, match="1..n-1"):
        encode_wif(n_bytes)


def test_decode_wif_rejects_out_of_range_key():
    from btcbasics.base58 import b58encode_check
    from btcbasics.bip32 import SECP256K1_N

    zero = b58encode_check(b"\x80" + b"\x00" * 32 + b"\x01")
    with pytest.raises(ValueError, match="1..n-1"):
        decode_wif(zero)
    n_wif = b58encode_check(b"\x80" + SECP256K1_N.to_bytes(32, "big"))
    with pytest.raises(ValueError, match="1..n-1"):
        decode_wif(n_wif)
