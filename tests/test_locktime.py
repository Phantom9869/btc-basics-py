
import json

import pytest

from btcbasics import __main__ as cli
from btcbasics.tx import Transaction, TxIn, TxOut, parse_transaction


def make(locktime, sequences=(0xFFFFFFFE,)):
    inputs = tuple(TxIn("11" * 32, 0, b"", seq) for seq in sequences)
    return Transaction(2, inputs, (TxOut(1000, b"\x51"),), locktime, False)


def raw(locktime, sequences=(0xFFFFFFFE,)):
    return make(locktime, sequences).serialize().hex()


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_zero_locktime_is_none():
    assert make(0).describe_locktime() == "0 (none)"
    assert make(0, (0xFFFFFFFF,)).describe_locktime() == "0 (none)"


def test_locktime_below_threshold_is_a_block_height():
    assert make(800000).describe_locktime() == "800000 (block height 800000)"


def test_threshold_boundary():
    assert "block height 499999999" in make(499_999_999).describe_locktime()
    assert "Unix time 1985-11-05 00:53:20 UTC" in make(500_000_000).describe_locktime()


def test_locktime_at_or_above_threshold_is_a_unix_time():
    assert make(1_700_000_000).describe_locktime() == (
        "1700000000 (Unix time 2023-11-14 22:13:20 UTC)"
    )


def test_largest_locktime_does_not_crash():
    text = make(0xFFFFFFFF).describe_locktime()
    assert text.startswith("4294967295 (Unix time ")


def test_unenforced_locktime_is_noted_when_every_input_is_final():
    tx = make(800000, (0xFFFFFFFF, 0xFFFFFFFF))
    assert tx.locktime_enforced is False
    assert tx.describe_locktime().endswith(", not enforced because every input is final")


def test_locktime_is_enforced_when_one_input_is_not_final():
    tx = make(800000, (0xFFFFFFFF, 0xFFFFFFFE))
    assert tx.locktime_enforced is True
    assert "not enforced" not in tx.describe_locktime()


def test_parsed_transaction_describes_its_locktime():
    tx = parse_transaction(bytes.fromhex(raw(1_700_000_000)))
    assert tx.locktime == 1_700_000_000
    assert "2023-11-14" in tx.describe_locktime()


def test_cli_tx_shows_locktime_meaning(capsys):
    code, out, _ = run(capsys, "tx", raw(800000))
    assert code == 0
    assert "locktime: 800000 (block height 800000)" in out


def test_cli_tx_json_keeps_numeric_locktime_and_adds_enforced(capsys):
    code, out, _ = run(capsys, "--json", "tx", raw(800000, (0xFFFFFFFF,)))
    assert code == 0
    data = json.loads(out)
    assert data["locktime"] == 800000
    assert data["locktime_enforced"] is False


def test_cli_tx_json_reports_enforced(capsys):
    code, out, _ = run(capsys, "tx", raw(800000), "--json")
    assert code == 0
    assert json.loads(out)["locktime_enforced"] is True
