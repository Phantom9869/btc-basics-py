"""BIP 32 extended key serialization and child-key derivation.

This module encodes and decodes the 78-byte Base58Check payload, derives
a master private key from a seed, and walks a derivation path using
secp256k1 point arithmetic.
"""

import hmac
import hashlib
from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple, Union

from .base58 import b58decode_check, b58encode_check
from .hashes import BytesLike, _as_bytes, hash160

# secp256k1 field prime and group order (SEC 2, 2.4.1).
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

MAINNET_XPRV = 0x0488ADE4
MAINNET_XPUB = 0x0488B21E
TESTNET_XPRV = 0x04358394
TESTNET_XPUB = 0x043587CF

# version byte -> (network, is_private, prefix)
_VERSIONS: Dict[int, Tuple[str, bool, str]] = {
    MAINNET_XPRV: ("mainnet", True, "xprv"),
    MAINNET_XPUB: ("mainnet", False, "xpub"),
    TESTNET_XPRV: ("testnet", True, "tprv"),
    TESTNET_XPUB: ("testnet", False, "tpub"),
}
_VERSION_BY_NET_PRIV = {
    ("mainnet", True): MAINNET_XPRV,
    ("mainnet", False): MAINNET_XPUB,
    ("testnet", True): TESTNET_XPRV,
    ("testnet", False): TESTNET_XPUB,
}

HARDENED = 0x80000000
_PAYLOAD_LEN = 78


class ExtendedKey(NamedTuple):
    network: str
    private: bool
    depth: int
    fingerprint: bytes
    child: int
    chain_code: bytes
    key: bytes

    @property
    def prefix(self) -> str:
        return "xprv" if self.private and self.network == "mainnet" else (
            "xpub" if not self.private and self.network == "mainnet" else (
                "tprv" if self.private else "tpub"
            )
        )

    @property
    def hardened(self) -> bool:
        return self.child >= HARDENED

    @property
    def child_index(self) -> int:
        """The child number with the hardened bit cleared."""
        return self.child & ~HARDENED

    @property
    def identifier(self) -> bytes:
        """First 4 bytes of HASH160(compressed pubkey).

        BIP 32 stamps this value into each child as the parent fingerprint.
        The ``fingerprint`` field on this key is the parent's identifier.
        """
        return hash160(_public_bytes(self))[:4]


def _is_on_curve(pubkey: bytes) -> bool:
    if len(pubkey) != 33 or pubkey[0] not in (0x02, 0x03):
        return False
    x = int.from_bytes(pubkey[1:], "big")
    if x >= SECP256K1_P:
        return False
    y2 = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    # Quadratic residue test (including y == 0, which is on the curve).
    return pow(y2, (SECP256K1_P - 1) // 2, SECP256K1_P) in (0, 1)


def _validate_key_material(private: bool, key: bytes) -> None:
    if private:
        if len(key) != 32:
            raise ValueError("private key must be 32 bytes")
        secret = int.from_bytes(key, "big")
        if not 1 <= secret < SECP256K1_N:
            raise ValueError("private key is not in the range 1..n-1")
        return
    if len(key) != 33 or key[0] not in (0x02, 0x03):
        raise ValueError("public key must be a 33-byte compressed SEC point")
    if not _is_on_curve(key):
        raise ValueError("public key is not a valid secp256k1 point")


def _validate_depth(depth: int, fingerprint: bytes, child: int) -> None:
    if not 0 <= depth <= 255:
        raise ValueError("depth must fit in one byte")
    if len(fingerprint) != 4:
        raise ValueError("parent fingerprint must be 4 bytes")
    if not 0 <= child <= 0xFFFFFFFF:
        raise ValueError("child number must fit in 4 bytes")
    if depth == 0:
        if fingerprint != b"\x00\x00\x00\x00":
            raise ValueError("master key parent fingerprint must be zero")
        if child != 0:
            raise ValueError("master key child number must be zero")


def decode_extended_key(s: str) -> ExtendedKey:
    """Decode an xprv/xpub/tprv/tpub string and check its structure."""
    if not isinstance(s, str):
        raise TypeError(f"decode_extended_key() expected str, got {type(s).__name__}")
    payload = b58decode_check(s)
    if len(payload) != _PAYLOAD_LEN:
        raise ValueError(f"extended key payload must be {_PAYLOAD_LEN} bytes, got {len(payload)}")
    version = int.from_bytes(payload[0:4], "big")
    if version not in _VERSIONS:
        raise ValueError(f"unknown extended key version: 0x{version:08x}")
    network, private, _prefix = _VERSIONS[version]
    depth = payload[4]
    fingerprint = payload[5:9]
    child = int.from_bytes(payload[9:13], "big")
    chain_code = payload[13:45]
    key_data = payload[45:78]
    if private:
        if key_data[0] != 0x00:
            raise ValueError("private extended key must use a 0x00 key prefix")
        key = key_data[1:]
    else:
        if key_data[0] not in (0x02, 0x03):
            raise ValueError("public extended key must use a 0x02 or 0x03 prefix")
        key = key_data
    _validate_depth(depth, fingerprint, child)
    _validate_key_material(private, key)
    return ExtendedKey(
        network=network,
        private=private,
        depth=depth,
        fingerprint=fingerprint,
        child=child,
        chain_code=chain_code,
        key=key,
    )


def encode_extended_key(key: ExtendedKey) -> str:
    """Serialize an extended key to a BIP 32 Base58Check string."""
    if not isinstance(key, ExtendedKey):
        raise TypeError(
            f"encode_extended_key() expected ExtendedKey, got {type(key).__name__}"
        )
    if key.network not in ("mainnet", "testnet"):
        raise ValueError("network must be 'mainnet' or 'testnet'")
    _validate_depth(key.depth, key.fingerprint, key.child)
    _validate_key_material(key.private, key.key)
    if len(key.chain_code) != 32:
        raise ValueError("chain code must be 32 bytes")
    version = _VERSION_BY_NET_PRIV[(key.network, key.private)]
    key_data = (b"\x00" + key.key) if key.private else key.key
    payload = (
        version.to_bytes(4, "big")
        + bytes([key.depth])
        + key.fingerprint
        + key.child.to_bytes(4, "big")
        + key.chain_code
        + key_data
    )
    return b58encode_check(payload)


def master_from_seed(seed: BytesLike, *, testnet: bool = False) -> ExtendedKey:
    """Derive the BIP 32 master private key from a seed (HMAC-SHA512).

    The seed is typically a 64-byte BIP 39 seed. BIP 32 recommends 16 to
    64 bytes. No elliptic-curve math is required for the master key.
    """
    seed = _as_bytes(seed, "master_from_seed")
    if not 16 <= len(seed) <= 64:
        raise ValueError("seed must be 16 to 64 bytes")
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    secret, chain_code = digest[:32], digest[32:]
    _validate_key_material(True, secret)
    return ExtendedKey(
        network="testnet" if testnet else "mainnet",
        private=True,
        depth=0,
        fingerprint=b"\x00\x00\x00\x00",
        child=0,
        chain_code=chain_code,
        key=secret,
    )


# secp256k1 generator (SEC 2, 2.4.1).
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_G = (_GX, _GY)

# A point is (x, y), or None for the point at infinity.
Point = Optional[Tuple[int, int]]


def _point_add(p: Point, q: Point) -> Point:
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2:
        if (y1 + y2) % SECP256K1_P == 0:
            return None
        slope = (3 * x1 * x1) * pow(2 * y1, SECP256K1_P - 2, SECP256K1_P) % SECP256K1_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, SECP256K1_P - 2, SECP256K1_P) % SECP256K1_P
    x3 = (slope * slope - x1 - x2) % SECP256K1_P
    y3 = (slope * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def _point_mul(k: int, point: Point) -> Point:
    if point is None:
        return None
    k = k % SECP256K1_N
    if k == 0:
        return None
    result: Point = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _compress(point: Tuple[int, int]) -> bytes:
    x, y = point
    return bytes([0x02 + (y & 1)]) + x.to_bytes(32, "big")


def _decompress(pubkey: bytes) -> Tuple[int, int]:
    if len(pubkey) != 33 or pubkey[0] not in (0x02, 0x03):
        raise ValueError("public key must be a 33-byte compressed SEC point")
    x = int.from_bytes(pubkey[1:], "big")
    if x >= SECP256K1_P:
        raise ValueError("public key is not a valid secp256k1 point")
    y2 = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    y = pow(y2, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if (y * y) % SECP256K1_P != y2:
        raise ValueError("public key is not a valid secp256k1 point")
    if (y & 1) != (pubkey[0] & 1):
        y = SECP256K1_P - y
    return (x, y)


def _uncompressed(point: Tuple[int, int]) -> bytes:
    x, y = point
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def private_to_public(secret: BytesLike, *, compressed: bool = True) -> bytes:
    """Return the secp256k1 public key for a 32-byte secret.

    Compressed keys are the 33-byte SEC form used by BIP 32. Pass
    ``compressed=False`` for the 65-byte uncompressed form used by
    legacy WIF keys.
    """
    key = _as_bytes(secret, "private_to_public")
    _validate_key_material(True, key)
    point = _point_mul(int.from_bytes(key, "big"), _G)
    if point is None:
        raise ValueError("private key is not in the range 1..n-1")
    return _compress(point) if compressed else _uncompressed(point)


def _public_bytes(key: ExtendedKey) -> bytes:
    return key.key if not key.private else private_to_public(key.key)


def neuter(key: ExtendedKey) -> ExtendedKey:
    """Return the public form of an extended key, leaving the path intact.

    A public key is returned unchanged.
    """
    if not isinstance(key, ExtendedKey):
        raise TypeError(f"neuter() expected ExtendedKey, got {type(key).__name__}")
    if not key.private:
        return key
    return key._replace(private=False, key=private_to_public(key.key))


def parse_path(path: str) -> List[int]:
    """Parse a BIP 32 path such as ``m/44'/0'/0'/0/0`` into child indexes.

    A trailing ``'``, ``h`` or ``H`` marks a hardened index. ``m``, ``M``
    or an empty string is the master key (no children).
    """
    if not isinstance(path, str):
        raise TypeError(f"parse_path() expected str, got {type(path).__name__}")
    text = path.strip()
    if text in ("", "m", "M"):
        return []
    if text.startswith("m/") or text.startswith("M/"):
        text = text[2:]
    if not text:
        return []
    indexes: List[int] = []
    for part in text.split("/"):
        if not part:
            raise ValueError("derivation path has an empty segment")
        hardened = part[-1] in "'hH"
        number = part[:-1] if hardened else part
        if not number.isdigit():
            raise ValueError(f"invalid derivation path segment: {part!r}")
        index = int(number)
        if index >= HARDENED:
            raise ValueError("child index must be less than 2^31")
        if hardened:
            index |= HARDENED
        indexes.append(index)
    return indexes


def derive_child(key: ExtendedKey, index: int) -> ExtendedKey:
    """Derive one child of ``key`` at ``index`` (set the high bit for hardened)."""
    if not isinstance(key, ExtendedKey):
        raise TypeError(
            f"derive_child() expected ExtendedKey, got {type(key).__name__}"
        )
    if not isinstance(index, int) or isinstance(index, bool):
        raise TypeError("child index must be an int")
    if not 0 <= index <= 0xFFFFFFFF:
        raise ValueError("child index must fit in 4 bytes")
    if key.depth >= 255:
        raise ValueError("extended key depth cannot exceed 255")
    hardened = index >= HARDENED
    if hardened and not key.private:
        raise ValueError("cannot derive a hardened child from a public key")
    parent_pub = _public_bytes(key)
    if hardened:
        data = b"\x00" + key.key + index.to_bytes(4, "big")
    else:
        data = parent_pub + index.to_bytes(4, "big")
    digest = hmac.new(key.chain_code, data, hashlib.sha512).digest()
    left, chain_code = digest[:32], digest[32:]
    left_int = int.from_bytes(left, "big")
    if left_int >= SECP256K1_N:
        raise ValueError("derived key is invalid; try the next index")
    if key.private:
        child_int = (left_int + int.from_bytes(key.key, "big")) % SECP256K1_N
        if child_int == 0:
            raise ValueError("derived key is invalid; try the next index")
        child_material = child_int.to_bytes(32, "big")
        private = True
    else:
        child_point = _point_add(_point_mul(left_int, _G), _decompress(key.key))
        if child_point is None:
            raise ValueError("derived key is invalid; try the next index")
        child_material = _compress(child_point)
        private = False
    return ExtendedKey(
        network=key.network,
        private=private,
        depth=key.depth + 1,
        fingerprint=hash160(parent_pub)[:4],
        child=index,
        chain_code=chain_code,
        key=child_material,
    )


def derive_path(key: ExtendedKey, path: Union[str, Iterable[int]]) -> ExtendedKey:
    """Derive a child along ``path`` (``m/0'/1`` or a list of indexes)."""
    if isinstance(path, str):
        indexes = parse_path(path)
    else:
        try:
            indexes = list(path)
        except TypeError as exc:
            raise TypeError("path must be a string or an iterable of indexes") from exc
    child = key
    for index in indexes:
        child = derive_child(child, index)
    return child
