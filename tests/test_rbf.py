import json

from btcbasics import __main__ as cli
from btcbasics import parse_transaction
from btcbasics.tx import Transaction, TxIn, TxOut

# First confirmed SegWit transaction (block 481,824). Its single input has
# sequence 0xFFFFFFFF, so it does not opt in to replacement.
SEGWIT_TX = (
    "010000000001015836964079411659db5a4cfddd70e3f0de0261268f86c998a6"
    "9a143f47c6c83800000000171600149445e8b825f1a17d5e091948545c906540"
    "96db68ffffffff02d8be04000000000017a91422c17a06117b40516f98268048"
    "00003562e834c98700000000000000004d6a4b424950313431205c6f2f204865"
    "6c6c6f20536567576974203a2d29206b656570206974207374726f6e6721204c"
    "4c415020426974636f696e20747769747465722e636f6d2f6b6873396e650248"
    "3045022100aaa281e0611ba0b5a2cd055f77e5594709d611ad1233e7096394f6"
    "4ffe16f5b202207e2dcc9ef3a54c24471799ab99f6615847b21be2a6b4e02859"
    "18fd025597c5740121021ec0613f21c4e81c4b300426e5e5d30fa651f41e9993"
    "223adbe74dbe603c74fb00000000"
)


def make(*sequences, segwit=False):
    inputs = tuple(TxIn("11" * 32, 0, b"", seq) for seq in sequences)
    return Transaction(2, inputs, (TxOut(1000, b"\x51"),), 0, segwit)


def raw(*sequences, segwit=False):
    return make(*sequences, segwit=segwit).serialize().hex()


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_sequence_zero_signals_rbf():
    assert make(0).signals_rbf


def test_bip125_boundary_fffffffd_signals_rbf():
    assert make(0xFFFFFFFD).signals_rbf


def test_sequence_fffffffe_does_not_signal_rbf():
    assert not make(0xFFFFFFFE).signals_rbf


def test_final_sequence_does_not_signal_rbf():
    assert not make(0xFFFFFFFF).signals_rbf


def test_any_signalling_input_is_enough():
    assert make(0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD).signals_rbf


def test_no_input_signalling_is_not_rbf():
    assert not make(0xFFFFFFFF, 0xFFFFFFFE).signals_rbf


def test_relative_locktime_sequence_signals_rbf():
    # A BIP 68 relative locktime uses a sequence below 0x80000000, which
    # is also below the BIP 125 limit.
    assert make(0x00000005).signals_rbf


def test_parsed_segwit_transaction_without_signal():
    tx = parse_transaction(bytes.fromhex(SEGWIT_TX))
    assert tx.segwit
    assert not tx.signals_rbf


def test_parsed_segwit_transaction_round_trip_with_signal():
    tx = parse_transaction(bytes.fromhex(raw(0xFFFFFFFD, segwit=True)))
    assert tx.segwit
    assert tx.signals_rbf


def test_cli_prints_rbf_yes(capsys):
    code, out, err = run(capsys, "tx", raw(0xFFFFFFFD))
    assert code == 0
    assert err == ""
    assert "\nrbf: yes\n" in out


def test_cli_prints_rbf_no(capsys):
    code, out, err = run(capsys, "tx", raw(0xFFFFFFFE))
    assert code == 0
    assert "\nrbf: no\n" in out
    code, out, err = run(capsys, "tx", SEGWIT_TX)
    assert code == 0
    assert "\nrbf: no\n" in out


def test_cli_json_includes_rbf(capsys):
    code, out, err = run(capsys, "tx", raw(0x00000001), "--json")
    assert code == 0
    assert json.loads(out)["rbf"] is True
    code, out, err = run(capsys, "tx", raw(0xFFFFFFFF), "--json")
    assert code == 0
    assert json.loads(out)["rbf"] is False
