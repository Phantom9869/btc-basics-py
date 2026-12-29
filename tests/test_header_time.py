import json

import pytest

from btcbasics import parse_block_header
from btcbasics.__main__ import main
from btcbasics.block import BlockHeader

GENESIS_HEADER = (
    "0100000000000000000000000000000000000000000000000000000000000000"
    "000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa"
    "4b1e5e4a29ab5f49ffff001d1dac2b7c"
)


def _with_timestamp(value: int) -> BlockHeader:
    header = parse_block_header(bytes.fromhex(GENESIS_HEADER))
    return header._replace(timestamp=value)


def _hex_with_timestamp(value: int) -> str:
    return _with_timestamp(value).serialize().hex()


def test_genesis_timestamp_is_shown_in_utc():
    header = parse_block_header(bytes.fromhex(GENESIS_HEADER))
    assert header.timestamp_utc() == "2009-01-03 18:15:05 UTC"
    assert header.describe_timestamp() == "1231006505 (2009-01-03 18:15:05 UTC)"


@pytest.mark.parametrize(
    "value, expected",
    [
        (0, "1970-01-01 00:00:00 UTC"),
        (1231469665, "2009-01-09 02:54:25 UTC"),
        (1700000000, "2023-11-14 22:13:20 UTC"),
        (0xFFFFFFFF, "2106-02-07 06:28:15 UTC"),
    ],
)
def test_timestamp_utc_known_values(value, expected):
    assert _with_timestamp(value).timestamp_utc() == expected


def test_timestamp_is_utc_not_local(monkeypatch):
    import time

    monkeypatch.setenv("TZ", "Asia/Kolkata")
    if hasattr(time, "tzset"):
        time.tzset()
    try:
        assert _with_timestamp(1231006505).timestamp_utc() == "2009-01-03 18:15:05 UTC"
    finally:
        monkeypatch.undo()
        if hasattr(time, "tzset"):
            time.tzset()


def test_cli_header_prints_utc_time(capsys):
    assert main(["header", GENESIS_HEADER]) == 0
    out = capsys.readouterr().out
    assert "timestamp: 1231006505 (2009-01-03 18:15:05 UTC)" in out


def test_cli_header_json_includes_timestamp_utc(capsys):
    assert main(["--json", "header", GENESIS_HEADER]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["timestamp"] == 1231006505
    assert data["timestamp_utc"] == "2009-01-03 18:15:05 UTC"


def test_cli_header_json_other_timestamp(capsys):
    assert main(["header", _hex_with_timestamp(1700000000), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["timestamp"] == 1700000000
    assert data["timestamp_utc"] == "2023-11-14 22:13:20 UTC"


def test_cli_header_latest_timestamp(capsys):
    assert main(["header", _hex_with_timestamp(0xFFFFFFFF)]) == 0
    assert "timestamp: 4294967295 (2106-02-07 06:28:15 UTC)" in capsys.readouterr().out


def test_out_of_range_timestamp_is_reported_not_raised(monkeypatch):
    header = _with_timestamp(1231006505)

    def boom(*args, **kwargs):
        raise OSError("timestamp out of range")

    monkeypatch.setattr("datetime.datetime", type("D", (), {"fromtimestamp": staticmethod(boom)}))
    assert header.timestamp_utc() is None
    assert header.describe_timestamp() == "1231006505 (UTC time out of range)"
