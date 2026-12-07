//! One-time signing keys for `EraMultisigValidator`.
//!
//! The node is a multisig member through the Merkle root of a pool of key addresses. Every approval
//! is signed by a fresh key from the pool, and the contract never accepts that key again: a key's
//! public key is exposed only between its single signature and the approval that uses it up.
//!
//! Key `i` is derived from a BIP-39 mnemonic at `m/44'/60'/<first_account + i>'/0/0`. Each key has
//! its own hardened account, so no extended public key reveals the others. The node binds its pool to
//! one validator through the BIP-39 passphrase, `<chain id>:<validator>` (see [`key_passphrase`]): a
//! mnemonic reused for another validator or chain gives unrelated keys, so an approval on one never
//! exposes a key that is still unused on the other. `cast wallet address --mnemonic-passphrase
//! --mnemonic-derivation-path` derives the same addresses. The tree is OpenZeppelin's
//! `StandardMerkleTree.of(keys.map(k => [k]), ["address"])`, which `approveHash` verifies.

use anyhow::{Context, Result, anyhow, ensure};
use coins_bip32::{
    BIP32_HARDEN,
    xkeys::{Parent, XPriv},
};
use coins_bip39::{English, Mnemonic};
use ethers::core::k256::ecdsa::SigningKey;
use ethers::signers::{LocalWallet, Signer};
use ethers::types::{Address, H256, Signature};
use ethers::utils::keccak256;

/// The BIP-39 passphrase that binds a pool to the validator at `validator` on L1 chain `chain_id`:
/// `<chain id>:<validator>`, the address in lowercase hex with `0x`.
pub fn key_passphrase(chain_id: u64, validator: Address) -> String {
    format!("{chain_id}:0x{}", hex::encode(validator.as_bytes()))
}

/// A pool of one-time keys and the Merkle tree committing to their addresses.
pub struct KeyPool {
    /// Extended key at `m/44'/60'`, the parent of every key's hardened account.
    coin_key: XPriv,
    first_account: u32,
    addresses: Vec<Address>,
    tree: KeyTree,
}

impl KeyPool {
    /// Derives `size` keys starting at hardened account `first_account`, with BIP-39 passphrase
    /// `passphrase`: the node passes [`key_passphrase`] of its validator.
    pub fn derive(phrase: &str, passphrase: &str, first_account: u32, size: u32) -> Result<Self> {
        ensure!(size > 0, "the key pool must hold at least one key");
        ensure!(
            first_account
                .checked_add(size)
                .is_some_and(|end| end <= BIP32_HARDEN),
            "key accounts {first_account}..{first_account}+{size} exceed the hardened index range"
        );

        // The mnemonic errors quote the phrase, so they are replaced rather than wrapped.
        let phrase = phrase.split_whitespace().collect::<Vec<_>>().join(" ");
        let mnemonic = Mnemonic::<English>::new_from_phrase(&phrase)
            .map_err(|_| anyhow!("the signer mnemonic is not a valid BIP-39 English phrase"))?;
        let coin_key = mnemonic
            .derive_key("m/44'/60'", Some(passphrase))
            .map_err(|_| anyhow!("failed to derive m/44'/60' from the signer mnemonic"))?;

        let mut pool = Self {
            coin_key,
            first_account,
            addresses: Vec::new(),
            tree: KeyTree::default(),
        };
        pool.addresses = pool.derive_addresses(size as usize)?;
        pool.tree = KeyTree::new(&pool.addresses)?;
        Ok(pool)
    }

    pub fn len(&self) -> usize {
        self.addresses.len()
    }

    /// The Merkle root that the validator owner registers as this node's membership.
    pub fn root(&self) -> H256 {
        self.tree.root()
    }

    pub fn address(&self, index: usize) -> Address {
        self.addresses[index]
    }

    pub fn derivation_path(&self, index: usize) -> String {
        format!("m/44'/60'/{}'/0/0", self.first_account as usize + index)
    }

    /// The proof that key `index` is in the pool, in the order `MerkleProof.verify` consumes it.
    pub fn proof(&self, index: usize) -> Vec<H256> {
        self.tree.proof(index)
    }

    /// Signs `hash` with key `index`. For an approval, `hash` is the approval digest the contract
    /// recomputes, never the execution hash itself. Signing is deterministic (RFC 6979), so signing the
    /// same hash again gives the same signature and exposes nothing new.
    pub fn sign(&self, index: usize, hash: H256) -> Result<Signature> {
        let wallet = LocalWallet::from(self.signing_key(index)?);
        ensure!(
            wallet.address() == self.addresses[index],
            "key {index} no longer derives its pool address"
        );
        wallet
            .sign_hash(hash)
            .with_context(|| format!("failed to sign with key {index}"))
    }

    fn signing_key(&self, index: usize) -> Result<SigningKey> {
        let account = self.first_account + u32::try_from(index).context("key index overflow")?;
        let key = self
            .coin_key
            .derive_child(account | BIP32_HARDEN)
            .and_then(|account_key| account_key.derive_child(0))
            .and_then(|change_key| change_key.derive_child(0))
            .map_err(|e| anyhow!("failed to derive {}: {e}", self.derivation_path(index)))?;
        Ok(AsRef::<SigningKey>::as_ref(&key).clone())
    }

    /// Derives the pool's addresses on all cores: a key costs a few curve multiplications, and a
    /// pool holds tens of thousands of keys.
    fn derive_addresses(&self, size: usize) -> Result<Vec<Address>> {
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        let chunk_len = size.div_ceil(threads);
        let chunks: Vec<Result<Vec<Address>>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..size)
                .step_by(chunk_len)
                .map(|start| {
                    let end = (start + chunk_len).min(size);
                    scope.spawn(move || {
                        (start..end)
                            .map(|index| Ok(LocalWallet::from(self.signing_key(index)?).address()))
                            .collect()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("key derivation thread panicked"))
                .collect()
        });
        let mut addresses = Vec::with_capacity(size);
        for chunk in chunks {
            addresses.extend(chunk?);
        }
        Ok(addresses)
    }
}

/// The leaf of `key`: `keccak256(bytes.concat(keccak256(abi.encode(key))))`.
pub fn key_leaf(key: Address) -> H256 {
    let mut encoded = [0u8; 32];
    encoded[12..].copy_from_slice(key.as_bytes());
    H256(keccak256(keccak256(encoded)))
}

fn hash_pair(a: H256, b: H256) -> H256 {
    let (low, high) = if a < b { (a, b) } else { (b, a) };
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(low.as_bytes());
    data[32..].copy_from_slice(high.as_bytes());
    H256(keccak256(data))
}

/// The root that `proof` leads to from `leaf`, as OpenZeppelin's `MerkleProof.processProof`.
pub fn process_proof(leaf: H256, proof: &[H256]) -> H256 {
    proof
        .iter()
        .fold(leaf, |node, sibling| hash_pair(node, *sibling))
}

/// Merkle tree laid out as OpenZeppelin's `StandardMerkleTree`: leaves sorted by hash, nodes in a
/// flat array with the root first.
#[derive(Default)]
struct KeyTree {
    nodes: Vec<H256>,
    /// Position of each key's leaf in `nodes`, in key order.
    leaf_positions: Vec<usize>,
}

impl KeyTree {
    fn new(keys: &[Address]) -> Result<Self> {
        let count = keys.len();
        ensure!(count > 0, "a key tree needs at least one key");
        let leaves: Vec<H256> = keys.iter().copied().map(key_leaf).collect();
        let mut order: Vec<usize> = (0..count).collect();
        order.sort_by_key(|&index| leaves[index]);
        if let Some(pair) = order
            .windows(2)
            .find(|pair| leaves[pair[0]] == leaves[pair[1]])
        {
            anyhow::bail!("keys {} and {} have the same address", pair[0], pair[1]);
        }

        let mut nodes = vec![H256::zero(); 2 * count - 1];
        let mut leaf_positions = vec![0; count];
        for (rank, &key_index) in order.iter().enumerate() {
            let position = nodes.len() - 1 - rank;
            nodes[position] = leaves[key_index];
            leaf_positions[key_index] = position;
        }
        for position in (0..nodes.len() - count).rev() {
            nodes[position] = hash_pair(nodes[2 * position + 1], nodes[2 * position + 2]);
        }
        Ok(Self {
            nodes,
            leaf_positions,
        })
    }

    fn root(&self) -> H256 {
        self.nodes[0]
    }

    fn proof(&self, key_index: usize) -> Vec<H256> {
        let mut position = self.leaf_positions[key_index];
        let mut proof = Vec::new();
        while position > 0 {
            let sibling = if position % 2 == 1 {
                position + 1
            } else {
                position - 1
            };
            proof.push(self.nodes[sibling]);
            position = (position - 1) / 2;
        }
        proof
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethers::types::U256;
    use std::str::FromStr;

    /// Foundry's public test mnemonic.
    const TEST_MNEMONIC: &str = "test test test test test test test test test test test junk";

    fn addresses(values: &[&str]) -> Vec<Address> {
        values
            .iter()
            .map(|v| Address::from_str(v).unwrap())
            .collect()
    }

    fn hashes(values: &[&str]) -> Vec<H256> {
        values.iter().map(|v| H256::from_str(v).unwrap()).collect()
    }

    /// Expected values from `cast wallet address --mnemonic-derivation-path "m/44'/60'/<i>'/0/0"`. With
    /// an empty passphrase, which BIP-39 treats as none, these are also the keys the era-contracts tests
    /// derive.
    #[test]
    fn derives_the_same_addresses_as_cast() {
        let pool = KeyPool::derive(TEST_MNEMONIC, "", 0, 5).unwrap();
        assert_eq!(
            pool.addresses,
            addresses(&[
                "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
                "0x8C8d35429F74ec245F8Ef2f4Fd1e551cFF97d650",
                "0x98e503f35D0a019cB0a251aD243a4cCFCF371F46",
                "0xCB9fA1eA9b8A3bf422a8639f23Df77ea66020eC2",
                "0xEFDd9Ca0e063Bd6974D8fa944A747620fe7032E3",
            ])
        );
        assert_eq!(pool.derivation_path(4), "m/44'/60'/4'/0/0");

        let pool = KeyPool::derive(TEST_MNEMONIC, "", 1000, 3).unwrap();
        assert_eq!(
            pool.addresses,
            addresses(&[
                "0xA94C82a5Cd0a5104B6abd66cbB127c6B1a81250D",
                "0xdd99B7119D75a4372084e01401C1be3512E563D7",
                "0x25463546eD4A32e0bc1B6B9dc79128ec50cF3b26",
            ])
        );
        assert_eq!(pool.derivation_path(2), "m/44'/60'/1002'/0/0");
    }

    /// A pool depends on the chain and validator it is bound to. Expected values from `cast wallet
    /// address --mnemonic-passphrase <passphrase> --mnemonic-derivation-path "m/44'/60'/<i>'/0/0"`.
    #[test]
    fn binds_keys_to_the_chain_and_validator() {
        let mainnet = Address::from_str("0xdC26B08F0335b68721F64001C38b05D0BC9B539d").unwrap();
        let stage = Address::from_str("0x7De650653744Aa36eB6de0b384073fc3Cfe03275").unwrap();
        assert_eq!(
            key_passphrase(1, mainnet),
            "1:0xdc26b08f0335b68721f64001c38b05d0bc9b539d"
        );

        let derive = |chain_id, validator| {
            KeyPool::derive(TEST_MNEMONIC, &key_passphrase(chain_id, validator), 0, 2).unwrap()
        };
        let pools = [
            derive(1, mainnet),
            derive(11_155_111, mainnet),
            derive(1, stage),
        ];
        let expected = [
            addresses(&[
                "0xf8aed7E582a325d73e9071C9e28274a0672183DE",
                "0xe1AA9EF081B655729E3EA35F7b3E5657366bb3DD",
            ]),
            addresses(&[
                "0x458B4347bd02ab66b163af4E6F2ABf20C7721dbE",
                "0x58ae0d3C7598136eD2F3eb2Ce9C615648859A07E",
            ]),
            addresses(&[
                "0x7201D1228d316f7cC4f3F2CeA452fcE22Ea35E72",
                "0xdFc7F279bA8AC46e09b76414872eB62eFb3F9D2a",
            ]),
        ];
        for (pool, expected) in pools.iter().zip(&expected) {
            assert_eq!(&pool.addresses, expected);
        }
        // No key and no root is shared with another binding, or with the unbound pool.
        let unbound = KeyPool::derive(TEST_MNEMONIC, "", 0, 2).unwrap();
        let mut keys: Vec<Address> = unbound.addresses.clone();
        let mut roots = vec![unbound.root()];
        for pool in &pools {
            keys.extend(&pool.addresses);
            roots.push(pool.root());
        }
        keys.sort();
        keys.dedup();
        roots.sort();
        roots.dedup();
        assert_eq!(keys.len(), 8);
        assert_eq!(roots.len(), 4);
    }

    /// Expected values from OpenZeppelin's `StandardMerkleTree.of(keys.map(k => [k]), ["address"])`
    /// over the addresses above.
    #[test]
    fn tree_matches_openzeppelin_standard_merkle_tree() {
        let pool = KeyPool::derive(TEST_MNEMONIC, "", 0, 5).unwrap();
        let root =
            H256::from_str("0xfef0cf5a93f4da64d140ce2c8a71770564d2b58847e693f4a2e5b3606dc075df")
                .unwrap();
        assert_eq!(pool.root(), root);
        let expected_proofs = [
            hashes(&[
                "0xd575f66e327d30ad17d6a92e7445e6d89ec7ba4707d952c88ef953785e2ef90a",
                "0x005f59c2268e3481a8407b7c7248fc03e603df7ba0475fefa8597579b945ae35",
            ]),
            hashes(&[
                "0x9867e386a1b56200fd13ad1dfa586e2cf724aff5278b218daba3a4f1fd0a419b",
                "0xd791b4384f11048b2330e9ec924a5c80226526b5e9d7f65537637981af4d404f",
                "0x005f59c2268e3481a8407b7c7248fc03e603df7ba0475fefa8597579b945ae35",
            ]),
            hashes(&[
                "0xd2702c92690efce59f2e6e7e53ca9cf2512b138b260ebd36cd0cd8048c14318e",
                "0xc7c394bef8afe7c31f844123e41206c1e155ee9a9e32ae53f99287803aaae3a4",
            ]),
            hashes(&[
                "0xd5bcf0aaf02e26d254f46b736077435f86fe1a7d6d5b1e8b372fa844098f34b7",
                "0xc7c394bef8afe7c31f844123e41206c1e155ee9a9e32ae53f99287803aaae3a4",
            ]),
            hashes(&[
                "0x4041aaa628106f5c443e9ba5ebdf5364193b206d4144f8c51332828875b3b8ad",
                "0xd791b4384f11048b2330e9ec924a5c80226526b5e9d7f65537637981af4d404f",
                "0x005f59c2268e3481a8407b7c7248fc03e603df7ba0475fefa8597579b945ae35",
            ]),
        ];
        for (index, expected) in expected_proofs.iter().enumerate() {
            let proof = pool.proof(index);
            assert_eq!(&proof, expected, "proof of key {index}");
            assert_eq!(process_proof(key_leaf(pool.address(index)), &proof), root);
        }

        let pool = KeyPool::derive(TEST_MNEMONIC, "", 1000, 3).unwrap();
        assert_eq!(
            pool.root(),
            H256::from_str("0x4215223c744a0aa21b5c84dab79059729ec64da12bdb9298c1d14a1c7454aae7")
                .unwrap()
        );

        // A single key is its own root, with an empty proof.
        let pool = KeyPool::derive(TEST_MNEMONIC, "", 0, 1).unwrap();
        assert_eq!(
            pool.root(),
            H256::from_str("0xd791b4384f11048b2330e9ec924a5c80226526b5e9d7f65537637981af4d404f")
                .unwrap()
        );
        assert!(pool.proof(0).is_empty());
    }

    /// The expected signature is `cast wallet sign --no-hash` of the same hash with the same key.
    #[test]
    fn signs_like_cast() {
        let pool = KeyPool::derive(TEST_MNEMONIC, "", 0, 5).unwrap();
        let hash = H256(keccak256("en-2fa one-time key vector"));
        assert_eq!(
            hash,
            H256::from_str("0xa52840ac95eb76048b1e5ddd8ba3051ad356505c1aefbd17a47f6018308c971a")
                .unwrap()
        );

        let signature = pool.sign(1, hash).unwrap();

        assert_eq!(
            hex::encode(signature.to_vec()),
            "1922285795459eaa21fe63fca62abeadc676ff8ff684974a80c738057e8034c1\
             7e99b6eae9e571a6b15cab26049893be16ed06cde8f74ffaf813f59b1ec89cfb1b"
        );
        assert_eq!(signature.recover(hash).unwrap(), pool.address(1));
    }

    /// `approveHash` rejects high-s signatures and anything but a 27/28 `v`.
    #[test]
    fn signatures_are_low_s() {
        let half_order = U256::from_str_radix(
            "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0",
            16,
        )
        .unwrap();
        let pool = KeyPool::derive(TEST_MNEMONIC, "", 0, 5).unwrap();
        for index in 0..pool.len() {
            for message in 0..8u8 {
                let signature = pool.sign(index, H256(keccak256([message]))).unwrap();
                assert!(signature.s <= half_order);
                assert!(signature.v == 27 || signature.v == 28);
                assert_eq!(signature.to_vec().len(), 65);
            }
        }
    }

    #[test]
    fn accepts_a_mnemonic_with_extra_whitespace() {
        let messy = format!("  {}\n", TEST_MNEMONIC.replace(' ', "   "));
        let pool = KeyPool::derive(&messy, "", 0, 1).unwrap();
        assert_eq!(
            pool.address(0),
            Address::from_str("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap()
        );
    }

    #[test]
    fn rejects_invalid_configuration() {
        assert!(KeyPool::derive(TEST_MNEMONIC, "", 0, 0).is_err());
        assert!(KeyPool::derive(TEST_MNEMONIC, "", BIP32_HARDEN - 2, 3).is_err());
        assert!(KeyPool::derive(TEST_MNEMONIC, "", u32::MAX, 1).is_err());
        // The last hardened account is still usable.
        assert!(KeyPool::derive(TEST_MNEMONIC, "", BIP32_HARDEN - 1, 1).is_ok());
    }

    /// A wrong word or checksum must fail without echoing the phrase into logs.
    #[test]
    fn mnemonic_errors_do_not_leak_the_phrase() {
        let bad_checksum = "test test test test test test test test test test test test";
        let unknown_word = "test test test test test test test test test test test zzzzzz";
        for phrase in [bad_checksum, unknown_word] {
            let error = format!("{:#}", KeyPool::derive(phrase, "", 0, 1).err().unwrap());
            assert!(!error.contains("test"), "error leaks the phrase: {error}");
        }
    }
}
