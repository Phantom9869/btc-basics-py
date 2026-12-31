import argparse
import json
import sys

from .bip32 import decode_extended_key, derive_path, encode_extended_key, master_from_seed, neuter, private_to_public
from .block import bits_to_target, parse_block_header, target_to_bits, target_to_difficulty
from .bip39 import entropy_to_mnemonic, mnemonic_to_entropy, mnemonic_to_seed
from .amount import btc_to_sats, format_btc, sats_to_btc
from .address import address_to_scriptpubkey, addresses_from_wif, decode_segwit_address, identify_address, p2pkh_address, p2sh_address, p2tr_address, p2wpkh_address, p2wsh_address, scriptpubkey_to_address, segwit_script_type
from .base58 import b58decode_check, b58encode_check
from .hashes import hash160, sha256, sha256d
from .merkle import merkle_root
from .message import signed_message_hash
from .txid import txid_from_hash
from .tx import classify_script_pubkey, parse_transaction
from .varint import decode_compact_size, encode_compact_size
from .wif import MAINNET_WIF, TESTNET_WIF, decode_wif, encode_wif

VERSIONS = {
    0x00: "mainnet P2PKH",
    0x05: "mainnet P2SH",
    0x6F: "testnet P2PKH",
    0xC4: "testnet P2SH",
}


def parse_hex(text):
    # Allow the 0x prefix already accepted by --version, and ignore
    # surrounding whitespace from pasted values.
    raw = text.strip()
    if raw[:2].lower() == "0x":
        raw = raw[2:]
    try:
        return bytes.fromhex(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not valid hex: {text}")


def parse_int(text):
    raw = text.strip()
    try:
        return int(raw, 0)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a valid integer: {text}")


def _emit(args, text=None, data=None):
    if getattr(args, "json", False):
        print(json.dumps(data))
    elif text is not None:
        print(text)
    else:
        for key, value in data.items():
            if isinstance(value, bool):
                value = "yes" if value else "no"
            print(f"{key.replace('_', ' ')}: {value}")


def cmd_hash(args):
    if args.text:
        data = args.data.encode("utf-8")
    else:
        try:
            data = parse_hex(args.data)
        except argparse.ArgumentTypeError as exc:
            print(f"invalid: {exc}", file=sys.stderr)
            return 1
    funcs = {"sha256": sha256, "sha256d": sha256d, "hash160": hash160}
    digest = funcs[args.algo](data).hex()
    _emit(args, text=digest, data={"algo": args.algo, "digest": digest})


def cmd_encode(args):
    payload = args.payload
    if args.version is not None:
        if not 0 <= args.version <= 0xFF:
            print("version must fit in one byte", file=sys.stderr)
            return 1
        payload = bytes([args.version]) + payload
    encoded = b58encode_check(payload)
    _emit(args, text=encoded, data={"encoded": encoded})


def _segwit_type(info) -> str:
    name = segwit_script_type(info.version, info.program)
    if name == "witness":
        return f"witness v{info.version}"
    return name.upper()


def _looks_like_segwit(addr: str) -> bool:
    prefix = addr.strip()[:3].lower()
    return prefix in ("bc1", "tb1")


def cmd_decode(args):
    if _looks_like_segwit(args.address):
        try:
            info = decode_segwit_address(args.address)
        except (TypeError, ValueError) as e:
            print(f"invalid: {e}", file=sys.stderr)
            return 1
        network = "testnet" if info.hrp == "tb" else "mainnet"
        typ = f"{network} {_segwit_type(info)}"
        _emit(
            args,
            text=f"hrp: {info.hrp} ({typ})\nwitness version: {info.version}\nprogram: {info.program.hex()}",
            data={
                "type": typ,
                "hrp": info.hrp,
                "witness_version": info.version,
                "program": info.program.hex(),
            },
        )
        return 0

    try:
        payload = b58decode_check(args.address)
    except ValueError as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1

    if not payload:
        print("invalid: empty payload", file=sys.stderr)
        return 1

    version, body = payload[0], payload[1:]
    if version in (MAINNET_WIF, TESTNET_WIF):
        try:
            key = decode_wif(args.address)
        except ValueError as e:
            kind = "testnet WIF" if version == TESTNET_WIF else "mainnet WIF"
            print(f"version: 0x{version:02x} ({kind})")
            print(f"payload: {body.hex()}")
            print(f"invalid: {e}", file=sys.stderr)
            return 1
        kind = "testnet WIF" if key.testnet else "mainnet WIF"
        _emit(
            args,
            text=(
                f"version: 0x{version:02x} ({kind})\n"
                f"private key: {key.private_key.hex()}\n"
                f"compressed: {'yes' if key.compressed else 'no'}"
            ),
            data={
                "type": kind,
                "version": version,
                "private_key": key.private_key.hex(),
                "compressed": key.compressed,
            },
        )
        return 0

    kind = VERSIONS.get(version, "unknown")
    _emit(
        args,
        text=f"version: 0x{version:02x} ({kind})\npayload: {body.hex()}",
        data={"type": kind, "version": version, "payload": body.hex()},
    )
    if kind != "unknown" and len(body) != 20:
        print(f"warning: expected 20 byte hash, got {len(body)}", file=sys.stderr)
        return 1
    return 0


def cmd_address(args):
    builders = {
        "p2pkh": p2pkh_address,
        "p2sh": p2sh_address,
        "p2wpkh": p2wpkh_address,
        "p2wsh": p2wsh_address,
        "p2tr": p2tr_address,
    }
    try:
        addr = builders[args.kind](args.data, testnet=args.testnet)
    except ValueError as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    _emit(args, text=addr, data={"address": addr, "type": args.kind, "testnet": args.testnet})
    return 0


def cmd_wif_encode(args):
    try:
        wif = encode_wif(args.private_key, compressed=not args.uncompressed, testnet=args.testnet)
    except ValueError as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    _emit(
        args,
        text=wif,
        data={
            "wif": wif,
            "compressed": not args.uncompressed,
            "testnet": args.testnet,
        },
    )
    return 0


def cmd_wif_decode(args):
    try:
        key = decode_wif(args.wif)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    _emit(
        args,
        text=(
            f"private key: {key.private_key.hex()}\n"
            f"compressed: {'yes' if key.compressed else 'no'}\n"
            f"testnet: {'yes' if key.testnet else 'no'}"
        ),
        data={
            "private_key": key.private_key.hex(),
            "compressed": key.compressed,
            "testnet": key.testnet,
        },
    )
    return 0



def cmd_wif_address(args):
    try:
        addrs = addresses_from_wif(args.wif)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    if args.type == "p2wpkh" and addrs.p2wpkh is None:
        print("invalid: P2WPKH requires a compressed WIF key", file=sys.stderr)
        return 1
    network = "testnet" if addrs.testnet else "mainnet"
    if args.type:
        kind = args.type
        text = addrs.p2pkh if kind == "p2pkh" else addrs.p2wpkh
        data = {
            "type": kind,
            "address": text,
            "network": network,
            "compressed": addrs.compressed,
            "public_key": addrs.public_key.hex(),
        }
    elif addrs.p2wpkh is None:
        text = f"p2pkh: {addrs.p2pkh}"
        data = {
            "p2pkh": addrs.p2pkh,
            "network": network,
            "compressed": addrs.compressed,
            "public_key": addrs.public_key.hex(),
        }
    else:
        text = f"p2pkh: {addrs.p2pkh}\np2wpkh: {addrs.p2wpkh}"
        data = {
            "p2pkh": addrs.p2pkh,
            "p2wpkh": addrs.p2wpkh,
            "network": network,
            "compressed": addrs.compressed,
            "public_key": addrs.public_key.hex(),
        }
    _emit(args, text=text, data=data)
    return 0


def _address_info_data(info):
    data = {"valid": info.valid, "type": info.type}
    if info.network is not None:
        data["network"] = info.network
    if info.type == "wif" and info.payload is not None:
        data["private_key"] = info.payload.hex()
        if info.compressed is not None:
            data["compressed"] = info.compressed
    elif info.type in ("p2wpkh", "p2wsh", "p2tr", "witness") and info.payload is not None:
        data["witness_version"] = info.version
        data["program"] = info.payload.hex()
    elif info.payload is not None:
        data["payload"] = info.payload.hex()
        if info.version is not None:
            data["version"] = info.version
    if info.error:
        data["error"] = info.error
    return data


def _address_info_text(info):
    typ = info.type
    if typ == "witness" and info.version is not None:
        typ = f"witness v{info.version}"
    lines = [
        f"valid: {'yes' if info.valid else 'no'}",
        f"type: {typ}",
    ]
    if info.network:
        lines.append(f"network: {info.network}")
    if info.type == "wif" and info.payload is not None:
        lines.append(f"private key: {info.payload.hex()}")
        if info.compressed is not None:
            lines.append(f"compressed: {'yes' if info.compressed else 'no'}")
    elif info.type in ("p2wpkh", "p2wsh", "p2tr", "witness") and info.payload is not None:
        lines.append(f"witness version: {info.version}")
        lines.append(f"program: {info.payload.hex()}")
    elif info.payload is not None:
        if info.version is not None:
            lines.append(f"version: 0x{info.version:02x}")
        lines.append(f"payload: {info.payload.hex()}")
    if info.error:
        lines.append(f"error: {info.error}")
    return "\n".join(lines)


def cmd_validate(args):
    info = identify_address(args.address)
    _emit(args, text=_address_info_text(info), data=_address_info_data(info))
    return 0 if info.valid else 1


def cmd_scriptpubkey(args):
    if args.address and args.script is not None:
        print("give an address or --from-script, not both", file=sys.stderr)
        return 1
    if args.address is None and args.script is None:
        print("an address or --from-script is required", file=sys.stderr)
        return 1
    if args.script is not None:
        try:
            addr = scriptpubkey_to_address(args.script, testnet=args.testnet)
        except ValueError as e:
            print(f"invalid: {e}", file=sys.stderr)
            return 1
        _emit(args, text=addr, data={"address": addr, "testnet": args.testnet})
        return 0
    try:
        script = address_to_scriptpubkey(args.address)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    _emit(args, text=script.hex(), data={"scriptpubkey": script.hex()})
    return 0


def cmd_varint_encode(args):
    try:
        encoded = encode_compact_size(args.value).hex()
    except ValueError as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    _emit(args, text=encoded, data={"value": args.value, "encoded": encoded})


def cmd_varint_decode(args):
    try:
        value, rest = decode_compact_size(args.data)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    if rest:
        print("invalid: trailing data after compact size", file=sys.stderr)
        return 1
    _emit(args, text=str(value), data={"value": value, "encoded": args.data.hex()})


def cmd_message_hash(args):
    digest = signed_message_hash(args.message).hex()
    _emit(args, text=digest, data={"message": args.message, "hash": digest})


def cmd_txid(args):
    try:
        output = txid_from_hash(args.value)
    except ValueError as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    _emit(args, text=output, data={"input": args.value.hex(), "reversed": output})


def cmd_seed(args):
    try:
        entropy = mnemonic_to_entropy(args.mnemonic)
        seed = mnemonic_to_seed(args.mnemonic, args.passphrase)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    digest = seed.hex()
    _emit(
        args,
        text=digest,
        data={"seed": digest, "entropy": entropy.hex(), "words": len(args.mnemonic.strip().split())},
    )



def cmd_mnemonic(args):
    try:
        entropy = parse_hex(args.entropy)
        mnemonic = entropy_to_mnemonic(entropy)
    except (argparse.ArgumentTypeError, TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    words = len(mnemonic.split())
    _emit(
        args,
        text=mnemonic,
        data={"mnemonic": mnemonic, "entropy": entropy.hex(), "words": words},
    )


def _xkey_data(key):
    data = {
        "type": f"{key.network} {key.prefix}",
        "depth": key.depth,
        "fingerprint": key.fingerprint.hex(),
        "identifier": key.identifier.hex(),
        "child": key.child,
        "hardened": key.hardened,
        "chain_code": key.chain_code.hex(),
        "encoded": encode_extended_key(key),
    }
    if key.private:
        data["private_key"] = key.key.hex()
    else:
        data["public_key"] = key.key.hex()
    return data


def _xkey_text(key):
    child = f"{key.child_index}h" if key.hardened else str(key.child)
    lines = [
        f"type: {key.network} {key.prefix}",
        f"depth: {key.depth}",
        f"fingerprint: {key.fingerprint.hex()}",
        f"identifier: {key.identifier.hex()}",
        f"child: {child}",
        f"chain code: {key.chain_code.hex()}",
    ]
    if key.private:
        lines.append(f"private key: {key.key.hex()}")
    else:
        lines.append(f"public key: {key.key.hex()}")
    return "\n".join(lines)


def cmd_xkey_decode(args):
    try:
        key = decode_extended_key(args.key)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    _emit(args, text=_xkey_text(key), data=_xkey_data(key))


def cmd_xkey_master(args):
    try:
        key = master_from_seed(args.seed, testnet=args.testnet)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    encoded = encode_extended_key(key)
    _emit(args, text=encoded, data=_xkey_data(key))


def cmd_xkey_derive(args):
    try:
        key = derive_path(decode_extended_key(args.key), args.path)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    encoded = encode_extended_key(key)
    _emit(args, text=encoded, data=_xkey_data(key))


def cmd_xkey_pub(args):
    try:
        key = neuter(decode_extended_key(args.key))
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    encoded = encode_extended_key(key)
    _emit(args, text=encoded, data=_xkey_data(key))


def cmd_xkey_wif(args):
    try:
        key = decode_extended_key(args.key)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    if not key.private:
        print("invalid: an xpub or tpub has no private key to export as WIF", file=sys.stderr)
        return 1
    # BIP 32 keys are compressed, so the WIF carries the compressed flag.
    wif = encode_wif(key.key, compressed=True, testnet=key.network == "testnet")
    _emit(
        args,
        text=wif,
        data={
            "wif": wif,
            "compressed": True,
            "testnet": key.network == "testnet",
            "network": key.network,
        },
    )
    return 0


def _xkey_pubkey(key):
    return key.key if not key.private else private_to_public(key.key)


def cmd_xkey_address(args):
    try:
        key = decode_extended_key(args.key)
        pubkey = _xkey_pubkey(key)
        testnet = key.network == "testnet"
        addresses = {
            "p2pkh": p2pkh_address(pubkey, testnet=testnet),
            "p2wpkh": p2wpkh_address(pubkey, testnet=testnet),
        }
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    if args.type:
        kind = args.type
        text = addresses[kind]
        data = {
            "type": kind,
            "address": text,
            "network": key.network,
            "public_key": pubkey.hex(),
        }
    else:
        text = f"p2pkh: {addresses['p2pkh']}\np2wpkh: {addresses['p2wpkh']}"
        data = {
            "p2pkh": addresses["p2pkh"],
            "p2wpkh": addresses["p2wpkh"],
            "network": key.network,
            "public_key": pubkey.hex(),
        }
    _emit(args, text=text, data=data)


def cmd_header(args):
    try:
        header = parse_block_header(args.data)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    digest = header.block_hash()
    target = f"{header.target():064x}"
    difficulty = _format_difficulty(header.difficulty())
    meets = header.meets_target()
    _emit(
        args,
        text=(
            f"version: {header.version}\n"
            f"previous: {header.prev_block_hash()}\n"
            f"merkle root: {header.merkle_root_hash()}\n"
            f"timestamp: {header.describe_timestamp()}\n"
            f"bits: 0x{header.bits:08x}\n"
            f"nonce: {header.nonce}\n"
            f"hash: {digest}\n"
            f"target: {target}\n"
            f"difficulty: {difficulty}\n"
            f"meets target: {'yes' if meets else 'no'}"
        ),
        data={
            "version": header.version,
            "previous": header.prev_block_hash(),
            "merkle_root": header.merkle_root_hash(),
            "timestamp": header.timestamp,
            "timestamp_utc": header.timestamp_utc(),
            "bits": header.bits,
            "nonce": header.nonce,
            "hash": digest,
            "target": target,
            "difficulty": difficulty,
            "meets_target": meets,
        },
    )



def cmd_tx(args):
    try:
        tx = parse_transaction(args.data)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    infos = [classify_script_pubkey(vout.script_pubkey) for vout in tx.outputs]
    outputs = []
    for vout, info in zip(tx.outputs, infos):
        item = {
            "value": vout.value,
            "scriptpubkey": vout.script_pubkey.hex(),
            "type": info.type,
            "address": info.address,
        }
        if info.type == "nulldata":
            item["data"] = None if info.data is None else info.data.hex()
        outputs.append(item)
    inputs = []
    for vin in tx.inputs:
        item = {
            "txid": vin.prev_txid,
            "vout": vin.prev_index,
            "sequence": vin.sequence,
            "script_sig": vin.script_sig.hex(),
        }
        if vin.witness:
            item["witness"] = [part.hex() for part in vin.witness]
        inputs.append(item)
    lines = [
        f"version: {tx.version}",
        f"segwit: {'yes' if tx.segwit else 'no'}",
        f"coinbase: {'yes' if tx.is_coinbase else 'no'}",
        f"inputs: {len(tx.inputs)}",
        f"outputs: {len(tx.outputs)}",
    ]
    for i, (vout, info) in enumerate(zip(tx.outputs, infos)):
        desc = info.type
        if info.address is not None:
            desc += f" {info.address}"
        elif info.type == "nulldata" and info.data:
            desc += f" {info.data.hex()}"
        lines.append(f"  {i}: {vout.value} ({desc})")
    height = tx.coinbase_height()
    if height is not None:
        lines.append(f"coinbase height: {height}")
    lines.append(f"total out: {tx.total_output}")
    lines.extend(
        [
            f"locktime: {tx.describe_locktime()}",
            f"rbf: {'yes' if tx.signals_rbf else 'no'}",
            f"txid: {tx.txid()}",
            f"wtxid: {tx.wtxid()}",
            f"size: {tx.size()}",
            f"weight: {tx.weight()}",
            f"vsize: {tx.vsize()}",
        ]
    )
    _emit(
        args,
        text="\n".join(lines),
        data={
            "version": tx.version,
            "segwit": tx.segwit,
            "coinbase": tx.is_coinbase,
            "coinbase_height": height,
            "total_out": tx.total_output,
            "locktime": tx.locktime,
            "locktime_enforced": tx.locktime_enforced,
            "rbf": tx.signals_rbf,
            "txid": tx.txid(),
            "wtxid": tx.wtxid(),
            "size": tx.size(),
            "weight": tx.weight(),
            "vsize": tx.vsize(),
            "inputs": inputs,
            "outputs": outputs,
        },
    )



def cmd_amount(args):
    try:
        if args.from_sats:
            raw = args.amount.strip()
            if not raw.isdigit() or (raw.startswith("0") and raw != "0"):
                raise ValueError("satoshi amounts must be a decimal integer")
            sats = int(raw, 10)
            btc = format_btc(sats)
            text = btc
        else:
            sats = btc_to_sats(args.amount)
            btc = format_btc(sats)
            text = str(sats)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    _emit(args, text=text, data={"btc": btc, "satoshis": sats})




def _format_difficulty(value):
    text = format(value, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text


def cmd_bits(args):
    try:
        raw = args.bits.strip()
        if raw[:2].lower() == "0x":
            raw = raw[2:]
        if args.encode:
            if not 1 <= len(raw) <= 64 or any(c not in "0123456789abcdefABCDEF" for c in raw):
                raise ValueError("target must be 1 to 64 hex digits, e.g. 00000000ffff...")
            target = int(raw, 16)
            if target == 0:
                raise ValueError("target must be positive")
            bits = target_to_bits(target)
            # Compact form keeps only the top three bytes; the decode below
            # shows the target those bits actually stand for.
        else:
            if len(raw) != 8 or any(c not in "0123456789abcdefABCDEF" for c in raw):
                raise ValueError("nBits must be exactly 4 bytes of hex, e.g. 1d00ffff")
            bits = int(raw, 16)
        target = bits_to_target(bits)
        difficulty = target_to_difficulty(target)
    except (TypeError, ValueError, ArithmeticError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    target_hex = f"{target:064x}"
    diff_text = _format_difficulty(difficulty)
    _emit(
        args,
        text=(
            f"bits: 0x{bits:08x}\n"
            f"target: {target_hex}\n"
            f"difficulty: {diff_text}"
        ),
        data={"bits": f"0x{bits:08x}", "target": target_hex, "difficulty": diff_text},
    )

def cmd_merkle(args):
    try:
        root = merkle_root(args.txids)
    except (TypeError, ValueError) as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    _emit(
        args,
        text=root,
        data={"txids": [txid.strip() for txid in args.txids], "merkle_root": root, "transactions": len(args.txids)},
    )


def main(argv=None):
    shared = argparse.ArgumentParser(add_help=False)
    # default=SUPPRESS so a --json before the subcommand is not
    # overwritten by the same flag's False default on the subparser.
    shared.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                        help="print machine-readable JSON instead of text")
    parser = argparse.ArgumentParser(prog="btcbasics", parents=[shared])
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("hash", parents=[shared], help="hash hex input, or UTF-8 text with --text")
    p.add_argument("algo", choices=["sha256", "sha256d", "hash160"])
    p.add_argument("data", help="hex bytes, or UTF-8 text with --text")
    p.add_argument("--text", action="store_true",
                   help="treat DATA as UTF-8 text instead of hex")
    p.set_defaults(func=cmd_hash)

    p = sub.add_parser("encode", parents=[shared], help="base58check encode a hex payload")
    p.add_argument("payload", type=parse_hex)
    p.add_argument("--version", type=lambda v: int(v, 0),
                   help="version byte to prepend, e.g. 0x00")
    p.set_defaults(func=cmd_encode)

    p = sub.add_parser("decode", parents=[shared], help="decode and validate a Base58Check or SegWit v0-v16 address")
    p.add_argument("address")
    p.set_defaults(func=cmd_decode)

    p = sub.add_parser("address", parents=[shared], help="build a P2PKH, P2SH, SegWit v0 or Taproot address")
    p.add_argument("kind", choices=["p2pkh", "p2sh", "p2wpkh", "p2wsh", "p2tr"])
    p.add_argument("data", type=parse_hex,
                   help="HASH160, script hash, x-only pubkey, or for p2pkh/p2wpkh a public key")
    p.add_argument("--testnet", action="store_true")
    p.set_defaults(func=cmd_address)

    p = sub.add_parser("scriptpubkey", parents=[shared], help="convert between an address and its scriptPubKey")
    p.add_argument("address", nargs="?", help="payment address to encode as a scriptPubKey")
    p.add_argument("--from-script", type=parse_hex, dest="script",
                   help="scriptPubKey hex to decode into an address")
    p.add_argument("--testnet", action="store_true",
                   help="with --from-script, build a testnet address")
    p.set_defaults(func=cmd_scriptpubkey)

    p = sub.add_parser("validate", parents=[shared], help="identify an address or WIF key and check it")
    p.add_argument("address")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("wif", parents=[shared], help="encode, decode, or build an address from a Wallet Import Format key")
    wif_sub = p.add_subparsers(dest="wif_command", required=True)
    pe = wif_sub.add_parser("encode", parents=[shared], help="encode a 32-byte hex private key")
    pe.add_argument("private_key", type=parse_hex)
    pe.add_argument("--uncompressed", action="store_true",
                    help="omit the compressed-pubkey flag (WIF starts with 5)")
    pe.add_argument("--testnet", action="store_true")
    pe.set_defaults(func=cmd_wif_encode)
    pd = wif_sub.add_parser("decode", parents=[shared], help="decode a WIF string")
    pd.add_argument("wif")
    pd.set_defaults(func=cmd_wif_decode)
    pa = wif_sub.add_parser("address", parents=[shared], help="build a P2PKH or P2WPKH address from a WIF key")
    pa.add_argument("wif")
    pa.add_argument("--type", choices=["p2pkh", "p2wpkh"],
                    help="print only this address type")
    pa.set_defaults(func=cmd_wif_address)

    p = sub.add_parser("varint", parents=[shared], help="encode or decode a Bitcoin CompactSize varint")
    varint_sub = p.add_subparsers(dest="varint_command", required=True)
    pe = varint_sub.add_parser("encode", parents=[shared], help="encode an integer as a compact size")
    pe.add_argument("value", type=parse_int)
    pe.set_defaults(func=cmd_varint_encode)
    pd = varint_sub.add_parser("decode", parents=[shared], help="decode compact-size hex")
    pd.add_argument("data", type=parse_hex)
    pd.set_defaults(func=cmd_varint_decode)

    p = sub.add_parser("message-hash", parents=[shared],
                       help="hash a Bitcoin signed message (magic prefix + compact-size length)")
    p.add_argument("message", help="message text, encoded as UTF-8")
    p.set_defaults(func=cmd_message_hash)

    p = sub.add_parser("txid", parents=[shared],
                       help="reverse a 32-byte hex hash between internal and display (txid) order")
    p.add_argument("value", type=parse_hex, help="32-byte hash or txid as hex")
    p.set_defaults(func=cmd_txid)

    p = sub.add_parser("seed", parents=[shared],
                       help="derive a BIP 39 seed from an English mnemonic")
    p.add_argument("mnemonic", help="12 to 24 BIP 39 English words")
    p.add_argument("--passphrase", default="", help="optional BIP 39 passphrase")
    p.set_defaults(func=cmd_seed)

    p = sub.add_parser("mnemonic", parents=[shared],
                       help="turn hex entropy into a BIP 39 English mnemonic")
    p.add_argument("entropy", help="16, 20, 24, 28 or 32 bytes of entropy as hex")
    p.set_defaults(func=cmd_mnemonic)


    p = sub.add_parser("xkey", parents=[shared],
                       help="decode, derive, build an address, or export WIF from a BIP 32 extended key")
    xkey_sub = p.add_subparsers(dest="xkey_command", required=True)
    pd = xkey_sub.add_parser("decode", parents=[shared], help="decode an xprv, xpub, tprv or tpub")
    pd.add_argument("key", help="BIP 32 extended key")
    pd.set_defaults(func=cmd_xkey_decode)
    pm = xkey_sub.add_parser("master", parents=[shared], help="derive the master xprv from a seed")
    pm.add_argument("seed", type=parse_hex, help="BIP 32 or BIP 39 seed as hex")
    pm.add_argument("--testnet", action="store_true")
    pm.set_defaults(func=cmd_xkey_master)
    pder = xkey_sub.add_parser("derive", parents=[shared], help="derive a child along a path such as m/0'/1")
    pder.add_argument("key", help="parent xprv, xpub, tprv or tpub")
    pder.add_argument("path", help="derivation path, for example m/0H/1")
    pder.set_defaults(func=cmd_xkey_derive)
    ppub = xkey_sub.add_parser("pub", parents=[shared], help="return the xpub or tpub for an extended key")
    ppub.add_argument("key", help="xprv, xpub, tprv or tpub")
    ppub.set_defaults(func=cmd_xkey_pub)
    paddr = xkey_sub.add_parser("address", parents=[shared], help="build a P2PKH or P2WPKH address from an extended key")
    paddr.add_argument("key", help="xprv, xpub, tprv or tpub")
    paddr.add_argument("--type", choices=("p2pkh", "p2wpkh"),
                       help="print only this address type (default: both)")
    paddr.set_defaults(func=cmd_xkey_address)
    pwif = xkey_sub.add_parser("wif", parents=[shared], help="export a compressed WIF key from an xprv or tprv")
    pwif.add_argument("key", help="xprv or tprv")
    pwif.set_defaults(func=cmd_xkey_wif)


    p = sub.add_parser("header", parents=[shared],
                       help="parse an 80-byte block header and check its proof of work")
    p.add_argument("data", type=parse_hex, help="80-byte block header as hex")
    p.set_defaults(func=cmd_header)


    p = sub.add_parser("tx", parents=[shared],
                       help="parse a raw Bitcoin transaction and print its txid")
    p.add_argument("data", type=parse_hex, help="raw transaction as hex")
    p.set_defaults(func=cmd_tx)


    p = sub.add_parser("amount", parents=[shared],
                       help="convert between BTC and satoshis")
    p.add_argument("amount", help="BTC amount, or satoshis with --from-sats")
    p.add_argument("--from-sats", action="store_true",
                   help="treat the argument as satoshis and print BTC")
    p.set_defaults(func=cmd_amount)


    p = sub.add_parser("bits", parents=[shared],
                       help="decode a compact nBits value into its target and difficulty, or encode a target with --encode")
    p.add_argument("bits", help="4-byte compact target as hex, e.g. 1d00ffff; with --encode, a target of up to 64 hex digits")
    p.add_argument("--encode", action="store_true",
                   help="treat the argument as a 256-bit target and print its compact nBits")
    p.set_defaults(func=cmd_bits)

    p = sub.add_parser("merkle", parents=[shared],
                       help="compute a merkle root from one or more transaction ids")
    p.add_argument("txids", nargs="+", help="transaction ids in display byte order")
    p.set_defaults(func=cmd_merkle)

    args = parser.parse_args(argv)
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
