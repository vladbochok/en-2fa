# 2 FA tool

Set proper config in the .env file. Needs L1 connection and access to EN DB.

Then you can run a single batch like this:

```shell
cargo run -- --chain-address 0x32400084C286CF3E17e7B677ea9583e60a000324 --run-one-batch 506508 --dry-run 1
```

Or you can run it in the main mode like this:

```
cargo run
```

## One-time signing keys

The node approves each batch with a fresh key, and the validator contract never accepts that key
again. A key's public key is exposed only between its single signature and the approval that uses
it, so the 2FA keeps working even if ECDSA keys become derivable from public keys. Two secrets are
involved:

- `PK` sends the `approveHash` transactions and pays their gas. It is not a multisig member.
- `SIGNER_MNEMONIC` derives the pool of one-time keys: key `i` is
  `m/44'/60'/<SIGNER_FIRST_ACCOUNT + i>'/0/0`, for `SIGNER_POOL_SIZE` keys (65536 by default; deriving
  them takes about a second). Never send a transaction from its keys.

The pool is bound to the validator: the BIP-39 passphrase is `<L1_CHAIN_ID>:<VALIDATOR_ADDRESS>`,
with the address in lowercase hex, for example `1:0xdc26b08f0335b68721f64001c38b05d0bc9b539d`. The
same mnemonic gives unrelated keys for another validator or chain, so an approval on one never
exposes a key that is still unused on another. `cast wallet address --mnemonic-passphrase
<passphrase> --mnemonic-derivation-path <path>` derives the same addresses.

The multisig member is the Merkle root of the pool's addresses, an OpenZeppelin
`StandardMerkleTree.of(keys.map(k => [k]), ["address"])`. To join, print the root and have the
validator owner add it:

```shell
cargo run -- keys-root          # needs SIGNER_*, VALIDATOR_ADDRESS and L1_CHAIN_ID, no RPC
# owner: changeExecutionMultisigMember([<root>], [])
```

Each approval sends the root, the hash, the key's signature and its Merkle proof. The key signs the
EIP-712 digest of `Approval(bytes32 keysRoot, bytes32 hash)`, which the contract recomputes: a
signature can't be used for another member, and nobody can forge one from the key's public key,
which the approval exposes. The node uses the keys in order and finds the first unused one on
startup, so it needs no local state; run one node per pool. It warns when less than 10% of the pool
is left. To rotate, set `SIGNER_FIRST_ACCOUNT` to the old value plus
`SIGNER_POOL_SIZE`, print the new root, and have the owner swap the roots in one call:
`changeExecutionMultisigMember([<new root>], [<old root>])`. Then restart the node; it approves
pending batches again with the new pool.

Send approvals through a private RPC if you can: a key is exposed from the moment its signed
transaction is broadcast until it is mined. If one of the node's keys approves a hash the node did
not sign with it, the node stops: treat it as a possible key compromise and have the owner remove
the root. A restart does not get past this. On startup the node looks up the approval of its newest
used key, and signs nothing until that approval is shown to be its own: its hash must be one the
node computes for a batch, or have a quorum of approvals, as every executed batch's hash has.

## Docker

Prebuilt images are published to GitHub Container Registry on every push to `main`:

```shell
docker pull ghcr.io/vladbochok/en-2fa:latest
```

Available tags: `latest` (tip of `main`), `sha-<commit>` for an exact commit, and
`<version>` / `<major>.<minor>` when a `v*` tag is pushed.

Run it with your config (the image reads the same env vars as `.env`):

```shell
docker run --rm --env-file .env ghcr.io/vladbochok/en-2fa:latest
```

Extra CLI flags are appended after the image name, e.g.:

```shell
docker run --rm --env-file .env ghcr.io/vladbochok/en-2fa:latest \
  --chain-address 0x32400084C286CF3E17e7B677ea9583e60a000324 --run-one-batch 506508 --dry-run 1
```

Note: `DATABASE_URL` pointing at `127.0.0.1` refers to the container itself — use the
host's reachable address (or `--network host`) when the EN Postgres runs on the host.
