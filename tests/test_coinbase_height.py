import json

from btcbasics import __main__ as cli
from btcbasics import parse_transaction
from btcbasics.tx import Transaction, TxIn, TxOut

from test_tx import GENESIS_TX, SEGWIT_TX

COINBASE_PREV = "00" * 32


def coinbase(script_sig, outputs=(TxOut(5_000_000_000, b"\x51"),), segwit=False):
    witness = (b"\x00" * 32,) if segwit else ()
    vin = TxIn(COINBASE_PREV, 0xFFFFFFFF, bytes(script_sig), 0xFFFFFFFF, witness)
    return Transaction(1, (vin,), tuple(outputs), 0, segwit)


def push(data):
    return bytes([len(data)]) + bytes(data)


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_bip34_height_227836():
    # First block required to include its height: 227836 = 0x0379fc.
    tx = coinbase(push(bytes.fromhex("fc7903")) + b"\x04extra")
    assert tx.coinbase_height() == 227836


def test_recent_three_byte_height():
    # 800000 = 0x0c3500
    assert coinbase(push(bytes.fromhex("00350c"))).coinbase_height() == 800000


def test_four_byte_height():
    # 16777216 = 0x01000000
    assert coinbase(push(bytes.fromhex("00000001"))).coinbase_height() == 16777216


def test_height_with_high_bit_set_uses_sign_padding():
    # 128 is encoded as 0x80 0x00 so it is not read as negative.
    assert coinbase(push(bytes.fromhex("8000"))).coinbase_height() == 128


def test_small_heights_as_op_n():
    assert coinbase(b"\x51").coinbase_height() == 1
    assert coinbase(b"\x60" + b"more").coinbase_height() == 16


def test_segwit_coinbase_height():
    tx = coinbase(push(bytes.fromhex("fc7903")), segwit=True)
    assert tx.is_coinbase
    assert tx.coinbase_height() == 227836


def test_genesis_coinbase_has_no_bip34_height():
    tx = parse_transaction(GENESIS_TX)
    assert tx.is_coinbase
    assert tx.coinbase_height() is None


def test_non_coinbase_has_no_height():
    tx = parse_transaction(SEGWIT_TX)
    assert not tx.is_coinbase
    assert tx.coinbase_height() is None


def test_non_minimal_height_is_rejected():
    # 1 written with a needless extra 0x00 byte.
    assert coinbase(push(b"\x01\x00")).coinbase_height() is None
    # 0 written as a single zero byte.
    assert coinbase(push(b"\x00")).coinbase_height() is None


def test_negative_height_is_rejected():
    assert coinbase(push(b"\x81")).coinbase_height() is None


def test_truncated_push_is_rejected():
    assert coinbase(b"\x03\xfc\x79").coinbase_height() is None
    assert coinbase(b"").coinbase_height() is None


def test_non_push_opcode_is_not_a_height():
    # OP_0, OP_1NEGATE and OP_DUP are not height pushes.
    for op in (b"\x00", b"\x4f", b"\x76"):
        assert coinbase(op + b"\x01\x02").coinbase_height() is None


def test_total_output_genesis():
    assert parse_transaction(GENESIS_TX).total_output == 5_000_000_000


def test_total_output_sums_all_outputs():
    tx = coinbase(b"\x51", outputs=(TxOut(1000, b"\x51"), TxOut(2500, b"\x51"), TxOut(0, b"\x6a")))
    assert tx.total_output == 3500


def test_total_output_of_parsed_segwit_transaction():
    tx = parse_transaction(SEGWIT_TX)
    assert tx.total_output == sum(o.value for o in tx.outputs)
    assert tx.total_output > 0


def test_cli_prints_total_out(capsys):
    code, out, _ = run(capsys, "tx", GENESIS_TX.hex())
    assert code == 0
    assert "total out: 5000000000" in out
    assert "coinbase height" not in out


def test_cli_prints_coinbase_height(capsys):
    tx = coinbase(push(bytes.fromhex("fc7903")) + b"/pool/")
    code, out, _ = run(capsys, "tx", tx.serialize().hex())
    assert code == 0
    assert "coinbase height: 227836" in out


def test_cli_json_fields(capsys):
    tx = coinbase(push(bytes.fromhex("fc7903")))
    code, out, _ = run(capsys, "--json", "tx", tx.serialize().hex())
    data = json.loads(out)
    assert code == 0
    assert data["coinbase_height"] == 227836
    assert data["total_out"] == 5_000_000_000


def test_cli_json_genesis_height_is_null(capsys):
    code, out, _ = run(capsys, "--json", "tx", GENESIS_TX.hex())
    data = json.loads(out)
    assert data["coinbase_height"] is None
    assert data["total_out"] == 5_000_000_000


def test_cli_json_non_coinbase_height_is_null(capsys):
    code, out, _ = run(capsys, "--json", "tx", SEGWIT_TX.hex())
    data = json.loads(out)
    assert data["coinbase_height"] is None
    assert "coinbase height" not in run(capsys, "tx", SEGWIT_TX.hex())[1]
