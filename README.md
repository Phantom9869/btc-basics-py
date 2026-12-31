# btc-basics-py

Small Python implementations of the hashing and encoding pieces behind
Bitcoin addresses: SHA-256d, HASH160, Base58Check, Bech32, Bech32m, Wallet
Import Format, CompactSize varints, signed-message hashing, txid byte
order, BIP 39 mnemonic-to-seed, BIP 32 extended keys, block headers, raw transactions, satoshi amounts, merkle roots, and P2PKH/P2SH/P2WPKH/P2WSH/P2TR address
construction. Written while going through Mastering Bitcoin. Standard
library only.

## Install

```
pip install -e .
```

That also installs a `btcbasics` command. `python -m btcbasics` works
without installing.

## Usage

```
python -m btcbasics hash sha256d 0x68656c6c6f
python -m btcbasics hash sha256 --text hello
python -m btcbasics address p2pkh 62e907b15cbf27d5425399ebf6f0fb50ebb88f18
python -m btcbasics address p2wpkh 751e76e8199196d454941c45d1b3a323f1433bd6
python -m btcbasics address p2tr 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
python -m btcbasics decode 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
python -m btcbasics decode bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
python -m btcbasics decode bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
python -m btcbasics wif encode 0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d --uncompressed
python -m btcbasics wif address 5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ
python -m btcbasics wif address KxFC1jmwwCoACiCAWZ3eXa96mBM6tb3TYzGmf6YwgdGWZgawvrtJ --type p2wpkh
python -m btcbasics encode 62e907b15cbf27d5425399ebf6f0fb50ebb88f18 --version 0x00
python -m btcbasics --json decode bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
python -m btcbasics validate bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
python -m btcbasics scriptpubkey bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
python -m btcbasics scriptpubkey --from-script 512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
python -m btcbasics varint encode 253
python -m btcbasics varint decode 0xfdfd00
python -m btcbasics message-hash "Hello World"
python -m btcbasics txid 3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a
python -m btcbasics seed "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" --passphrase TREZOR
python -m btcbasics mnemonic 00000000000000000000000000000000
python -m btcbasics xkey master 000102030405060708090a0b0c0d0e0f
python -m btcbasics xkey decode xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi
python -m btcbasics xkey derive xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi m/0H/1
python -m btcbasics xkey pub xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi
python -m btcbasics xkey address xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi
python -m btcbasics xkey address xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi --type p2wpkh
python -m btcbasics xkey wif xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi
python -m btcbasics header 0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c
python -m btcbasics tx 01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000
python -m btcbasics bits 1d00ffff
python -m btcbasics bits --encode 00000000ffff0000000000000000000000000000000000000000000000000000
python -m btcbasics amount 50
python -m btcbasics amount 5000000000 --from-sats
python -m btcbasics merkle 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b
python -m btcbasics merkle b1fea52486ce0c62bb442b530a3f0132b826c74e473d1f2c220bfa78111c5082 f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16
```

`hash` takes hex input by default; pass `--text` to hash a UTF-8 string instead, without converting it to hex first. Hex arguments accept a `0x` prefix and surrounding whitespace. `decode`
skips leading and trailing whitespace on the address or WIF string,
recognizes P2PKH, P2SH, WIF, native SegWit v0 and Taproot (P2TR) addresses, and checks
the checksum.

`validate` classifies any of those (plus unknown Base58 version bytes) as a
type and network, and exits 0 only when the string is valid. It is meant for
scripts that need to ask "what is this?" without picking a decode path.

`scriptpubkey` prints the scriptPubKey for a payment address.
`--from-script` goes the other way; add `--testnet` to build a testnet
address, since a scriptPubKey does not itself record the network.

`varint` encodes and decodes Bitcoin's CompactSize integers, the
variable-length length prefix used in transactions and inventory messages.
Decode rejects truncated or non-canonical encodings, the same way Bitcoin
Core does.

`message-hash` returns the SHA256d digest Bitcoin Core signs for a text
message: the magic header `Bitcoin Signed Message:\n`, each part prefixed
with a CompactSize length. The same helper accepts `bytes` in the library.

`txid` reverses a 32-byte hex value between the internal byte order used
in block headers and the display order used for txids and block hashes.
The example above is the genesis coinbase merkle root, and prints that
transaction's txid.

`seed` derives a 64-byte BIP 39 seed from an English mnemonic, with an
optional passphrase. The mnemonic is checked against the official English
wordlist (bundled, and verified by its published SHA-256) and its checksum
before PBKDF2-HMAC-SHA512 is applied.

`mnemonic` does the reverse: it turns 16 to 32 bytes of hex entropy into the
matching BIP 39 English mnemonic, adding the checksum bits.

`xkey decode` parses a BIP 32 `xprv`/`xpub`/`tprv`/`tpub` string into its
depth, parent fingerprint, identifier (the fingerprint this key stamps on
its children), child number, chain code and key. `xkey master`
derives the master private key from a seed with HMAC-SHA512, the same way
BIP 32 specifies. `xkey derive` walks a path such as `m/0'/1` or `m/0H/1` from an extended
key, including public-child derivation from an `xpub`. `xkey pub` prints
the matching `xpub` or `tpub`. `xkey address` builds the P2PKH and P2WPKH
payment addresses for the key's public point, using testnet prefixes when
the key is a `tprv` or `tpub`. Pass `--type p2pkh` or `--type p2wpkh` to
print only one of them. `xkey wif` exports the private key as compressed
WIF (testnet `tprv` uses a testnet WIF). An `xpub` or `tpub` is rejected,
because there is no private key to export. The official BIP 32 derivation vectors
are included in the tests.

`wif address` builds the P2PKH payment address for a WIF private key, using the uncompressed public key when the WIF has no compressed flag. Compressed keys also get a P2WPKH address; uncompressed keys do not, because BIP 141 requires compressed pubkeys. Testnet WIF (`c...`) uses testnet prefixes. Pass `--type p2pkh` or `--type p2wpkh` to print only one of them.

`header` parses an 80-byte block header, prints its fields, and checks the
proof of work: SHA256d of the header (in display byte order) must be less
than or equal to the target decoded from compact nBits. The timestamp is
shown both as the raw Unix time and as a UTC date and time, and `--json`
adds it as `timestamp_utc`. The genesis header
and block 170 are used as test vectors. Difficulty is the genesis target
divided by the header's target, so genesis has difficulty 1.

`bits` decodes a compact nBits value on its own, without a full header, and
prints the 256-bit target it stands for and the difficulty. Negative
encodings, a zero target, and values that are not exactly 4 bytes of hex
are rejected.
With `--encode`, `bits` goes the other way: it takes a target of up to 64
hex digits and prints the compact nBits for it. Compact form keeps only
the top three bytes, so the printed target is the one those bits decode
to, and a zero target is rejected.

`tx` parses a raw transaction, including SegWit marker, flag and witness
data. It prints the version, input and output counts, locktime, txid,
wtxid, size, weight and vsize. Each output is listed with its value in
satoshis and its type: P2PK, P2PKH, P2SH, P2WPKH, P2WSH, P2TR, a later
witness version, bare multisig, OP_RETURN (nulldata) or nonstandard. For
address-based types the mainnet address is shown too, and an OP_RETURN
output shows its pushed data as hex. `--json` adds `type` and `address`
(and `data` for OP_RETURN) to each output. The locktime is shown with its meaning:
a value below 500,000,000 is a block height, and a larger value is a Unix
time in UTC. A non-zero locktime is also marked as not enforced when every
input has sequence 0xFFFFFFFF, since the locktime is then ignored.
It also reports whether the transaction signals opt-in replace-by-fee
(BIP 125): `rbf: yes` when any input has a sequence of 0xFFFFFFFD or
lower, otherwise `rbf: no`. `--json` includes the same flag as `rbf`.
It also prints the total value of all outputs in satoshis (`total out`),
and `--json` includes it as `total_out`. For a coinbase transaction it
reads the block height that BIP 34 puts at the start of the coinbase
scriptSig and prints it as `coinbase height`, also added to `--json` as
`coinbase_height`. Coinbases from before BIP 34, such as the genesis
coinbase, have no such height, so the line is left out and the JSON field
is `null`.
The tests use the genesis coinbase and the
first confirmed SegWit transaction (block 481,824).

`amount` converts between BTC and satoshis. There are 100,000,000
satoshis in one BTC, and amounts must be in the range 0 through
21,000,000 BTC with at most eight decimal places. `--from-sats` goes
the other way.

`merkle` builds a Bitcoin merkle root from one or more transaction ids.
A single txid is its own root (as in the genesis block). An odd number
of hashes at any tree level is padded by duplicating the last hash.
The block 170 example above is the coinbase plus Satoshi's payment to
Hal Finney, and prints that block's merkle root.

`address p2pkh` takes a 20-byte HASH160 or a 33/65-byte public key.
`address p2sh` takes a 20-byte script hash. `address p2wpkh` takes a
20-byte HASH160 or a 33-byte compressed public key. `address p2wsh`
takes a 32-byte SHA-256 script hash. `address p2tr` takes a 32-byte
x-only public key. All of them accept `--testnet`.

`--json` prints a single JSON object instead of text, useful when calling
the CLI from a script. The flag can go before or after the subcommand.
Errors still go to stderr as text.

The same helpers are available as a library:

```
from btcbasics import address_to_scriptpubkey, btc_to_sats, encode_compact_size, identify_address, master_from_seed, merkle_root, mnemonic_to_seed, parse_block_header, parse_transaction, p2pkh_address, p2tr_address, p2wpkh_address, encode_wif, sha256d, signed_message_hash, txid_from_hash
```

The package ships a `py.typed` marker so type checkers can use the
annotations on those helpers.

## Tests

```
pip install pytest
pytest
```

Pushes and pull requests also run that suite on Python 3.9, 3.11 and 3.13
via GitHub Actions.

The tests use published vectors, including the genesis block header and hash, the
address it paid to, the genesis coinbase transaction, the first SegWit transaction, a well-known WIF key,
Bitcoin Core's CompactSize
canonical and non-canonical cases, the official BIP 39 English mnemonic
and xprv vectors, the official BIP 32 extended-key strings, the official BIP 173 Bech32 / SegWit v0 addresses, and the
official BIP 350 Bech32m and SegWit v1+ addresses.
