"""Parse and serialize raw Bitcoin transactions, including SegWit."""

from typing import List, NamedTuple, Optional, Tuple

from .hashes import BytesLike, _as_bytes, sha256d
from .txid import hash_from_txid, txid_from_hash
from .varint import decode_compact_size, encode_compact_size

COINBASE_PREV = "00" * 32
COINBASE_INDEX = 0xFFFFFFFF
# BIP 65 / consensus: nLockTime below this is a block height, at or above it
# is a Unix timestamp.
LOCKTIME_THRESHOLD = 500_000_000
SEQUENCE_FINAL = 0xFFFFFFFF
# BIP 125: an input with a sequence at or below this value opts the
# transaction in to replacement by fee.
SEQUENCE_RBF_MAX = 0xFFFFFFFD


def _read_u32(data: bytes) -> Tuple[int, bytes]:
    if len(data) < 4:
        raise ValueError("truncated transaction")
    return int.from_bytes(data[:4], "little"), data[4:]


def _read_u64(data: bytes) -> Tuple[int, bytes]:
    if len(data) < 8:
        raise ValueError("truncated transaction")
    return int.from_bytes(data[:8], "little"), data[8:]


def _read_bytes(data: bytes) -> Tuple[bytes, bytes]:
    length, rest = decode_compact_size(data)
    if len(rest) < length:
        raise ValueError("truncated transaction")
    return rest[:length], rest[length:]


class TxIn(NamedTuple):
    prev_txid: str
    prev_index: int
    script_sig: bytes
    sequence: int
    witness: Tuple[bytes, ...] = ()


class TxOut(NamedTuple):
    value: int
    script_pubkey: bytes


class Transaction(NamedTuple):
    version: int
    inputs: Tuple[TxIn, ...]
    outputs: Tuple[TxOut, ...]
    locktime: int
    segwit: bool

    @property
    def locktime_enforced(self) -> bool:
        """False when every input is final (sequence 0xFFFFFFFF).

        A locktime only restricts when a transaction can be mined if at
        least one input has a sequence below 0xFFFFFFFF.
        """
        return any(vin.sequence != SEQUENCE_FINAL for vin in self.inputs)

    @property
    def signals_rbf(self) -> bool:
        """True when the transaction opts in to replace-by-fee (BIP 125).

        BIP 125 treats a transaction as replaceable when at least one input
        has a sequence number of 0xFFFFFFFD or lower. Sequences of
        0xFFFFFFFE and 0xFFFFFFFF do not signal replacement.
        """
        return any(vin.sequence <= SEQUENCE_RBF_MAX for vin in self.inputs)

    def describe_locktime(self) -> str:
        """Describe nLockTime in words: a block height or a UTC time.

        Values below 500,000,000 are block heights; larger values are Unix
        timestamps. The locktime is only enforced if some input is not final.
        """
        value = self.locktime
        if value == 0:
            text = "0 (none)"
        elif value < LOCKTIME_THRESHOLD:
            text = f"{value} (block height {value})"
        else:
            from datetime import datetime, timezone

            try:
                stamp = datetime.fromtimestamp(value, timezone.utc)
                text = f"{value} (Unix time {stamp:%Y-%m-%d %H:%M:%S} UTC)"
            except (OverflowError, OSError, ValueError):
                text = f"{value} (Unix time out of range)"
        if value != 0 and not self.locktime_enforced:
            text += ", not enforced because every input is final"
        return text

    @property
    def is_coinbase(self) -> bool:
        return (
            len(self.inputs) == 1
            and self.inputs[0].prev_txid == COINBASE_PREV
            and self.inputs[0].prev_index == COINBASE_INDEX
        )

    @property
    def total_output(self) -> int:
        """Sum of all output values, in satoshis."""
        return sum(vout.value for vout in self.outputs)

    def coinbase_height(self) -> Optional[int]:
        """Block height written at the start of a coinbase scriptSig (BIP 34).

        Since BIP 34, the coinbase scriptSig must begin with the height of
        the block, pushed as a minimally encoded script number. Returns None
        for transactions that are not coinbase, and for coinbases whose
        scriptSig does not start with such a push, such as blocks from
        before BIP 34 (the genesis coinbase starts with the nBits value,
        which is too large to be a block height).
        Heights 1 to 16 may be written as OP_1 through OP_16.
        """
        if not self.is_coinbase:
            return None
        script = bytes(self.inputs[0].script_sig)
        if not script:
            return None
        op = script[0]
        if 0x51 <= op <= 0x60:  # OP_1 .. OP_16
            return op - 0x50
        if not 1 <= op <= 5 or len(script) < 1 + op:
            return None
        data = script[1 : 1 + op]
        # Minimal encoding: the last byte must add information, so it cannot
        # be 0x00 or 0x80 unless the byte before it has its high bit set.
        if data[-1] in (0x00, 0x80) and (len(data) == 1 or not data[-2] & 0x80):
            return None
        negative = bool(data[-1] & 0x80)
        value = int.from_bytes(bytes([data[-1] & 0x7F]) + data[:-1][::-1], "big")
        if negative or value == 0:
            return None
        # Early coinbases, starting with the genesis block, begin with the
        # 4-byte nBits value (0x1d00ffff for genesis). nBits always has an
        # exponent of at least 0x1d, so it is at least 486,604,799, while a
        # block height stays far below that. Treat such a push as not a height.
        if value >= 486_604_799:
            return None
        return value

    def serialize(self, *, witness: Optional[bool] = None) -> bytes:
        """Serialize the transaction.

        When witness is True (the default for a SegWit transaction), the
        marker, flag and witness stacks are included. txid hashes the
        non-witness serialization; wtxid hashes the full one.
        """
        include_witness = self.segwit if witness is None else witness
        if include_witness and not self.segwit:
            include_witness = False
        parts: List[bytes] = [self.version.to_bytes(4, "little", signed=True)]
        if include_witness:
            parts.append(b"\x00\x01")
        parts.append(encode_compact_size(len(self.inputs)))
        for vin in self.inputs:
            parts.append(hash_from_txid(vin.prev_txid))
            if not 0 <= vin.prev_index <= 0xFFFFFFFF:
                raise ValueError("previous output index must fit in 4 bytes")
            if not 0 <= vin.sequence <= 0xFFFFFFFF:
                raise ValueError("sequence must fit in 4 bytes")
            parts.append(vin.prev_index.to_bytes(4, "little"))
            script = bytes(vin.script_sig)
            parts.append(encode_compact_size(len(script)))
            parts.append(script)
            parts.append(vin.sequence.to_bytes(4, "little"))
        parts.append(encode_compact_size(len(self.outputs)))
        for vout in self.outputs:
            if isinstance(vout.value, bool) or not isinstance(vout.value, int):
                raise TypeError("output value must be an int")
            if not 0 <= vout.value <= 0xFFFFFFFFFFFFFFFF:
                raise ValueError("output value must fit in 8 bytes")
            script = bytes(vout.script_pubkey)
            parts.append(vout.value.to_bytes(8, "little"))
            parts.append(encode_compact_size(len(script)))
            parts.append(script)
        if include_witness:
            for vin in self.inputs:
                parts.append(encode_compact_size(len(vin.witness)))
                for item in vin.witness:
                    item_b = bytes(item)
                    parts.append(encode_compact_size(len(item_b)))
                    parts.append(item_b)
        if not 0 <= self.locktime <= 0xFFFFFFFF:
            raise ValueError("locktime must fit in 4 bytes")
        parts.append(self.locktime.to_bytes(4, "little"))
        return b"".join(parts)

    def txid(self) -> str:
        return txid_from_hash(sha256d(self.serialize(witness=False)))

    def wtxid(self) -> str:
        return txid_from_hash(sha256d(self.serialize(witness=True)))

    def size(self) -> int:
        return len(self.serialize(witness=True))

    def base_size(self) -> int:
        return len(self.serialize(witness=False))

    def weight(self) -> int:
        # BIP 141: base bytes weigh 4, witness bytes (incl. marker/flag) weigh 1.
        return 3 * self.base_size() + self.size()

    def vsize(self) -> int:
        return (self.weight() + 3) // 4


class ScriptInfo(NamedTuple):
    type: str
    address: Optional[str]
    data: Optional[bytes] = None


def _pubkey_ok(key: bytes) -> bool:
    if len(key) == 33:
        return key[0] in (0x02, 0x03)
    if len(key) == 65:
        return key[0] in (0x04, 0x06, 0x07)
    return False


def _bare_multisig(script: bytes) -> bool:
    """True for OP_m <pubkey>... OP_n OP_CHECKMULTISIG with 1 <= m <= n <= 3."""
    if len(script) < 4 or script[-1] != 0xAE:
        return False
    m, n = script[0], script[-2]
    if not (0x51 <= m <= 0x53 and 0x51 <= n <= 0x53 and m <= n):
        return False
    pos, count = 1, 0
    while pos < len(script) - 2:
        size = script[pos]
        if size not in (33, 65) or not _pubkey_ok(script[pos + 1 : pos + 1 + size]):
            return False
        pos += 1 + size
        count += 1
    return pos == len(script) - 2 and count == n - 0x50


def _op_return_data(script: bytes) -> Optional[bytes]:
    """Return the pushed bytes of an OP_RETURN output when it is one data push."""
    rest = script[1:]
    if not rest:
        return b""
    op = rest[0]
    if op == 0:
        return b""
    if 1 <= op <= 75 and len(rest) == 1 + op:
        return rest[1:]
    if op == 0x4C and len(rest) >= 2 and len(rest) == 2 + rest[1]:
        return rest[2:]
    if op == 0x4D and len(rest) >= 3:
        size = int.from_bytes(rest[1:3], "little")
        if len(rest) == 3 + size:
            return rest[3:]
    return None


def classify_script_pubkey(script: BytesLike, *, testnet: bool = False) -> ScriptInfo:
    """Identify the standard output type of a scriptPubKey.

    Recognizes P2PK, P2PKH, P2SH, bare multisig, OP_RETURN (nulldata) and
    SegWit witness programs (P2WPKH, P2WSH, P2TR and later versions).
    ``address`` is the mainnet address that pays to the script, or the
    testnet one with ``testnet=True``. It is None for P2PK, multisig,
    OP_RETURN and nonstandard scripts, which have no address form. For an
    OP_RETURN output, ``data`` holds the pushed bytes when the script is a
    single data push.
    """
    from .address import encode_segwit_address, p2pkh_address, p2sh_address

    s = _as_bytes(script, "classify_script_pubkey")
    n = len(s)
    if (n == 35 and s[0] == 33 and s[-1] == 0xAC and _pubkey_ok(s[1:34])) or (
        n == 67 and s[0] == 65 and s[-1] == 0xAC and _pubkey_ok(s[1:66])
    ):
        return ScriptInfo("p2pk", None)
    if n == 25 and s[:3] == b"\x76\xa9\x14" and s[-2:] == b"\x88\xac":
        return ScriptInfo("p2pkh", p2pkh_address(s[3:23], testnet=testnet))
    if n == 23 and s[:2] == b"\xa9\x14" and s[-1] == 0x87:
        return ScriptInfo("p2sh", p2sh_address(s[2:22], testnet=testnet))
    if n >= 1 and s[0] == 0x6A:
        return ScriptInfo("nulldata", None, _op_return_data(s))
    if _bare_multisig(s):
        return ScriptInfo("multisig", None)
    if 4 <= n <= 42:
        opcode, length = s[0], s[1]
        version = -1
        if length == n - 2 and 2 <= length <= 40:
            if opcode == 0x00:
                version = 0
            elif 0x51 <= opcode <= 0x60:
                version = opcode - 0x50
        if version == 0 and length in (20, 32):
            kind = "p2wpkh" if length == 20 else "p2wsh"
            return ScriptInfo(kind, encode_segwit_address(s[2:], version=0, testnet=testnet))
        if version == 1 and length == 32:
            return ScriptInfo("p2tr", encode_segwit_address(s[2:], version=1, testnet=testnet))
        if version >= 1:
            return ScriptInfo(
                f"witness_v{version}",
                encode_segwit_address(s[2:], version=version, testnet=testnet),
            )
    return ScriptInfo("nonstandard", None)

def parse_transaction(data: BytesLike) -> Transaction:
    """Parse a raw Bitcoin transaction, with or without a witness."""
    rest = _as_bytes(data, "parse_transaction")
    if len(rest) < 10:
        raise ValueError("truncated transaction")
    version, rest = _read_u32(rest)
    # Version is a signed int32 on the wire; re-interpret.
    if version >= 0x80000000:
        version -= 0x100000000

    segwit = False
    if rest and rest[0] == 0x00:
        if len(rest) < 2:
            raise ValueError("truncated transaction")
        flag = rest[1]
        if flag == 0:
            raise ValueError("transaction has no inputs")
        if flag != 1:
            raise ValueError("unsupported SegWit flag")
        segwit = True
        rest = rest[2:]

    n_in, rest = decode_compact_size(rest)
    if n_in == 0:
        raise ValueError("transaction has no inputs")
    inputs: List[TxIn] = []
    for _ in range(n_in):
        if len(rest) < 36:
            raise ValueError("truncated transaction")
        prev_hash, rest = rest[:32], rest[32:]
        prev_index, rest = _read_u32(rest)
        script, rest = _read_bytes(rest)
        sequence, rest = _read_u32(rest)
        inputs.append(
            TxIn(
                prev_txid=txid_from_hash(prev_hash),
                prev_index=prev_index,
                script_sig=script,
                sequence=sequence,
            )
        )

    n_out, rest = decode_compact_size(rest)
    outputs: List[TxOut] = []
    for _ in range(n_out):
        value, rest = _read_u64(rest)
        script, rest = _read_bytes(rest)
        outputs.append(TxOut(value=value, script_pubkey=script))

    if segwit:
        filled: List[TxIn] = []
        for vin in inputs:
            n_items, rest = decode_compact_size(rest)
            items = []
            for _ in range(n_items):
                item, rest = _read_bytes(rest)
                items.append(item)
            filled.append(vin._replace(witness=tuple(items)))
        inputs = filled

    locktime, rest = _read_u32(rest)
    if rest:
        raise ValueError("trailing data after transaction")
    return Transaction(
        version=version,
        inputs=tuple(inputs),
        outputs=tuple(outputs),
        locktime=locktime,
        segwit=segwit,
    )
