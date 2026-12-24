import json

import pytest

from btcbasics import __main__ as cli
from btcbasics import classify_script_pubkey
from btcbasics.address import (
    p2pkh_address,
    p2sh_address,
    p2tr_address,
    p2wpkh_address,
    p2wsh_address,
)
from btcbasics.tx import Transaction, TxIn, TxOut, parse_transaction

H20 = bytes(range(20))
H32 = bytes(range(32))
PUB33 = b"\x02" + bytes(range(32))
PUB65 = b"\x04" + bytes(range(64))


def test_p2pk_uncompressed_and_compressed():
    assert classify_script_pubkey(b"\x41" + PUB65 + b"\xac").type == "p2pk"
    assert classify_script_pubkey(b"\x21" + PUB33 + b"\xac").type == "p2pk"
    assert classify_script_pubkey(b"\x41" + PUB65 + b"\xac").address is None


def test_p2pk_with_bad_pubkey_prefix_is_nonstandard():
    bad = b"\x05" + bytes(range(32))
    assert classify_script_pubkey(b"\x21" + bad + b"\xac").type == "nonstandard"


def test_p2pkh():
    info = classify_script_pubkey(b"\x76\xa9\x14" + H20 + b"\x88\xac")
    assert info.type == "p2pkh"
    assert info.address == p2pkh_address(H20)


def test_p2sh():
    info = classify_script_pubkey(b"\xa9\x14" + H20 + b"\x87")
    assert info.type == "p2sh"
    assert info.address == p2sh_address(H20)


def test_p2wpkh_and_p2wsh():
    a = classify_script_pubkey(b"\x00\x14" + H20)
    assert (a.type, a.address) == ("p2wpkh", p2wpkh_address(H20))
    b = classify_script_pubkey(b"\x00\x20" + H32)
    assert (b.type, b.address) == ("p2wsh", p2wsh_address(H32))


def test_p2tr():
    info = classify_script_pubkey(b"\x51\x20" + H32)
    assert (info.type, info.address) == ("p2tr", p2tr_address(H32))


def test_future_witness_versions():
    v2 = classify_script_pubkey(b"\x52\x20" + H32)
    assert v2.type == "witness_v2"
    assert v2.address.startswith("bc1z")
    v16 = classify_script_pubkey(b"\x60\x02\xaa\xbb")
    assert v16.type == "witness_v16"
    assert v16.address is not None


def test_witness_version_0_with_odd_length_is_nonstandard():
    assert classify_script_pubkey(b"\x00\x10" + bytes(16)).type == "nonstandard"


def test_testnet_addresses():
    info = classify_script_pubkey(b"\x00\x14" + H20, testnet=True)
    assert info.address == p2wpkh_address(H20, testnet=True)
    assert info.address.startswith("tb1")
    assert classify_script_pubkey(b"\x76\xa9\x14" + H20 + b"\x88\xac", testnet=True).address.startswith(("m", "n"))


def test_op_return_data():
    info = classify_script_pubkey(b"\x6a\x05hello")
    assert info.type == "nulldata"
    assert info.data == b"hello"
    assert info.address is None
    assert classify_script_pubkey(b"\x6a").data == b""
    long = bytes(100)
    info = classify_script_pubkey(b"\x6a\x4c\x64" + long)
    assert info.data == long


def test_op_return_with_several_pushes_has_no_single_data():
    info = classify_script_pubkey(b"\x6a\x01a\x01b")
    assert info.type == "nulldata"
    assert info.data is None


def test_bare_multisig():
    one_of_two = b"\x51\x21" + PUB33 + b"\x21" + PUB33 + b"\x52\xae"
    assert classify_script_pubkey(one_of_two).type == "multisig"
    two_of_three = b"\x52" + (b"\x41" + PUB65) * 3 + b"\x53\xae"
    assert classify_script_pubkey(two_of_three).type == "multisig"


def test_multisig_with_wrong_key_count_is_nonstandard():
    # Says 3 keys but only lists 2.
    script = b"\x51\x21" + PUB33 + b"\x21" + PUB33 + b"\x53\xae"
    assert classify_script_pubkey(script).type == "nonstandard"
    # m greater than n.
    script = b"\x53\x21" + PUB33 + b"\x51\xae"
    assert classify_script_pubkey(script).type == "nonstandard"


@pytest.mark.parametrize("script", [b"", b"\x51", b"\x76\xa9\x14" + H20, b"\x6b"])
def test_other_scripts_are_nonstandard(script):
    info = classify_script_pubkey(script)
    assert info.type == "nonstandard"
    assert info.address is None


def test_accepts_hex_free_bytes_like_and_rejects_text():
    assert classify_script_pubkey(bytearray(b"\x51\x20" + H32)).type == "p2tr"
    with pytest.raises(TypeError):
        classify_script_pubkey("5120")


def raw_with_outputs(scripts):
    tx = Transaction(
        2,
        (TxIn("11" * 32, 0, b"", 0xFFFFFFFF),),
        tuple(TxOut(1000 * (i + 1), s) for i, s in enumerate(scripts)),
        0,
        False,
    )
    return tx.serialize().hex()


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_tx_shows_output_types_and_addresses(capsys):
    raw = raw_with_outputs([
        b"\x76\xa9\x14" + H20 + b"\x88\xac",
        b"\x00\x14" + H20,
        b"\x51\x20" + H32,
        b"\x6a\x05hello",
        b"\x41" + PUB65 + b"\xac",
    ])
    code, out, _ = run(capsys, "tx", raw)
    assert code == 0
    lines = out.splitlines()
    assert f"  0: 1000 (p2pkh {p2pkh_address(H20)})" in lines
    assert f"  1: 2000 (p2wpkh {p2wpkh_address(H20)})" in lines
    assert f"  2: 3000 (p2tr {p2tr_address(H32)})" in lines
    assert "  3: 4000 (nulldata 68656c6c6f)" in lines
    assert "  4: 5000 (p2pk)" in lines


def test_cli_tx_json_includes_type_address_and_data(capsys):
    raw = raw_with_outputs([b"\xa9\x14" + H20 + b"\x87", b"\x6a\x02hi", b"\x6a\x01a\x01b"])
    code, out, _ = run(capsys, "--json", "tx", raw)
    assert code == 0
    outputs = json.loads(out)["outputs"]
    assert outputs[0]["type"] == "p2sh"
    assert outputs[0]["address"] == p2sh_address(H20)
    assert "data" not in outputs[0]
    assert outputs[1] == {
        "value": 2000,
        "scriptpubkey": "6a026869",
        "type": "nulldata",
        "address": None,
        "data": "6869",
    }
    assert outputs[2]["data"] is None


def test_known_transactions_are_classified():
    import tests.test_tx as known

    genesis = parse_transaction(known.GENESIS_TX)
    assert classify_script_pubkey(genesis.outputs[0].script_pubkey).type == "p2pk"
    segwit = parse_transaction(known.SEGWIT_TX)
    first = classify_script_pubkey(segwit.outputs[0].script_pubkey)
    assert first.type == "p2sh"
    assert first.address == "34rng4QwB5pHUbGDJw1JxjLwgEU8TQuEqv"
    second = classify_script_pubkey(segwit.outputs[1].script_pubkey)
    assert second.type == "nulldata"
    assert second.data.startswith(b"BIP141")
