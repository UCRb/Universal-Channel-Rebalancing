# UCRb: Universal Channel Rebalancing

**Flexible, fully off-chain coin shifting for Payment Channel Networks (PCNs)**

This repository contains the prototype implementation of **Universal Channel Rebalancing (UCRb)**: the zero-knowledge circuits and the on-chain verifier contracts used to evaluate the protocol.

📄 **Paper:** *Universal Channel Rebalancing: Flexible Coin Shifting in Payment Channel Networks*, IACR ePrint [2025/1023](https://eprint.iacr.org/2025/1023)

---

## Overview

In a PCN, repeated one-directional multi-hop payments drain channels on one side until they can no longer forward payments (*channel depletion*). Existing rebalancing protocols such as Revive, Shaduf and Horcrux rely on cycle formation, a trusted coordinator, or on-chain operations.

UCRb is a **blockchain-agnostic, fully off-chain** rebalancing framework. When an intermediate node on a payment path lacks liquidity in its outgoing channel, it **shifts coins** from any of its neighbouring channels, including channels that are not on the payment path, into the depleted channel, without touching the blockchain and without interrupting the payment.

Key ideas:

- **Single on-chain deposit per user.** A user locks coins once and privately allocates them across all of its channels, instead of funding every channel separately.
- **Off-chain coin shifting.** Liquidity is moved between a user's channels on demand during payment execution.
- **Atomicity with Pedersen commitments.** A Pedersen Commitment-based Time Lock Contract (PCTLC) makes multi-hop payments and coin shifts atomic and prevents wormhole attacks.
- **Privacy with zero-knowledge proofs.** Coin allocations and coin shifts are proven correct without revealing individual channel balances, which prevents double-allocation and double-shifting.
- **Incentive compatibility.** Nodes that shift coins (and the neighbours that supply liquidity) are rewarded, funded either by the sender (Case 1) or by relaying nodes (Case 2).
- **Signature-only on-chain logic.** The on-chain part only verifies (multi-)signatures, so it can be ported to Bitcoin-like and Ethereum-like chains.

### Protocol operations

| Operation | Where | Purpose |
|---|---|---|
| `CoinDeposit` | on-chain | Lock a user's total deposit once, with neighbours' signatures |
| `CoinAllocation` | off-chain + ZKP | Privately split the deposit across channels; prove that the allocations sum to the deposit |
| `Payment` (PCTLC) | off-chain | Lock/unlock a multi-hop payment atomically with Pedersen commitments |
| `CoinShift` | off-chain + ZKP | Move liquidity from neighbouring channels into a depleted channel |
| `CoinSettlement` | on-chain | Settle the final state of all of a user's channels in one transaction using an aggregated multisignature |

---

## Repository structure

```
.
├── circuits/                       # Circom circuits (Groth16)
│   ├── coin_alloc.circom           # CoinAllocation statement: CoinAlloc(10)
│   ├── coin_shift.circom           # CoinShift statement (entry point)
│   └── verifyKeySchnorrGroup.circom# Schnorr (Baby Jubjub + Poseidon) group verification
├── contracts/                      # Solidity verifier contracts (Hardhat)
│   ├── contracts/Schnorr.sol       # Schnorr verification via ecrecover (secp256k1)
│   ├── contracts/BatchSchnorrVerifier.sol  # Batch verification + coinDeposit
│   └── test/schnorr-test.js        # Tests and gas measurements
├── samples/
│   ├── inputCircuit.json           # Example input for coin_shift.circom
│   └── coinAllocInput.json         # Example input for coin_alloc.circom
└── src/
    └── interface.ts                # Input generator (legacy RSA-based version)
```

### Circuits

**`coin_alloc.circom`: CoinAllocation proof** (`CoinAlloc(n)`, compiled with `n = 10` channels)

- Private inputs: allocated amounts `v[n]`, channel identifiers `id[n]`, blinding randomness `r[n]`
- Public input: the on-chain deposit `total`
- Outputs: commitments `c[i] = Poseidon(v[i], id[i], r[i])`
- Constraints: every `v[i] > 0` and `Σ v[i] = total`, so a user can never allocate more than it deposited (no double-allocation).

**`coin_shift.circom`: CoinShift proof** (`verifyKeySchnorrGroup(4)`)

- Verifies Schnorr signatures over Baby Jubjub, with Poseidon as the challenge hash, for a group of `N = 4` public keys on a common coin-shift message.
- Public inputs: `enabled`, `message`, `pubX[4]`, `pubY[4]`, `S`, `e`

### Contracts

- **`Schnorr.sol`**: gas-efficient Schnorr signature verification over secp256k1 that uses only `ecrecover` and `keccak256` (about 29.7K gas per verification).
- **`BatchSchnorrVerifier.sol`**: verifies a batch of Schnorr signatures over one message; `coinDeposit(...)` checks the neighbours' signatures on a deposit record. These contracts are used to measure the gas cost of the on-chain operations.

---

## Requirements

- [Node.js](https://nodejs.org/) ≥ 18 and npm
- [circom](https://docs.circom.io/getting-started/installation/) ≥ 2.1.6 (or the npm package `circom2`)
- [snarkjs](https://github.com/iden3/snarkjs) (`npm install -g snarkjs`)
- [circomlib](https://github.com/iden3/circomlib) (installed per project, see below)

---

## Building and running the ZK circuits

All commands are run from `circuits/`.

### 1. Install circomlib

```bash
cd circuits
npm install circomlib
```

### 2. Compile

```bash
mkdir -p build/coin_alloc build/coin_shift
circom coin_alloc.circom --r1cs --wasm --sym -l node_modules -o build/coin_alloc
circom coin_shift.circom --r1cs --wasm --sym -l node_modules -o build/coin_shift
```

Expected size: about 5.2K non-linear constraints for `coin_alloc` and about 21.6K for `coin_shift`.

### 3. Powers of Tau (trusted setup, phase 1)

Both circuits fit in 2^15 constraints. Download the public Hermez ceremony file:

```bash
wget https://storage.googleapis.com/zkevm/ptau/powersOfTau28_hez_final_15.ptau -O pot15_final.ptau
```

You can also generate a local file for testing (slow, about 10 minutes):

```bash
snarkjs powersoftau new bn128 15 pot15_0.ptau
snarkjs powersoftau contribute pot15_0.ptau pot15_1.ptau --name="first" -e="random entropy"
snarkjs powersoftau prepare phase2 pot15_1.ptau pot15_final.ptau
```

### 4. Circuit-specific setup (phase 2)

```bash
for c in coin_alloc coin_shift; do
  snarkjs groth16 setup build/$c/$c.r1cs pot15_final.ptau build/$c/${c}_0000.zkey
  snarkjs zkey contribute build/$c/${c}_0000.zkey build/$c/$c.zkey --name="ucrb" -e="more entropy"
  snarkjs zkey export verificationkey build/$c/$c.zkey build/$c/verification_key.json
done
```

### 5. Generate a witness, prove, and verify

```bash
# CoinAllocation
node build/coin_alloc/coin_alloc_js/generate_witness.js \
     build/coin_alloc/coin_alloc_js/coin_alloc.wasm ../samples/coinAllocInput.json build/coin_alloc/witness.wtns
snarkjs groth16 prove  build/coin_alloc/coin_alloc.zkey build/coin_alloc/witness.wtns \
                       build/coin_alloc/proof.json build/coin_alloc/public.json
snarkjs groth16 verify build/coin_alloc/verification_key.json build/coin_alloc/public.json build/coin_alloc/proof.json

# CoinShift
node build/coin_shift/coin_shift_js/generate_witness.js \
     build/coin_shift/coin_shift_js/coin_shift.wasm ../samples/inputCircuit.json build/coin_shift/witness.wtns
snarkjs groth16 prove  build/coin_shift/coin_shift.zkey build/coin_shift/witness.wtns \
                       build/coin_shift/proof.json build/coin_shift/public.json
snarkjs groth16 verify build/coin_shift/verification_key.json build/coin_shift/public.json build/coin_shift/proof.json
```

Each `verify` command should print `[INFO] snarkJS: OK!`.

Optionally, export a Solidity verifier for on-chain verification:

```bash
snarkjs zkey export solidityverifier build/coin_shift/coin_shift.zkey CoinShiftVerifier.sol
```

---

## Smart contracts

```bash
cd contracts
npm install
npx hardhat compile
npx hardhat test
```

The tests check single and batch Schnorr verification and the `coinDeposit` function (valid, invalid and edge-case signatures), and print the estimated gas cost.

---

## Results reported in the paper

**Zero-knowledge proofs** (Groth16, constant-size proofs):

| Proof | Constraints | Prove time | Verify time | Proof size |
|---|---|---|---|---|
| Coin Allocation | ~5K | < 1 s | < 0.2 s | 814 B |
| Coin Shift | ~22K | 1.2 s | < 0.2 s | 814 B |

**On-chain gas cost** (`k` = number of neighbours):

| Function | Gas |
|---|---|
| Deployment | 420K + 780K |
| CoinDeposit | 30K + 10K × k |
| CoinSettlement | 30K + 13K × k |

**Network evaluation.** On a Lightning Network snapshot (10,529 nodes, 38,910 channels) with payment values sampled from real Bitcoin transactions, UCRb:

- improves the payment success ratio by **15%–50%** over LN, Revive, Shaduf and Horcrux;
- reduces the required user deposits by **72%–92%**;
- keeps channel depletion **close to zero**;
- improves its performance under long-term operation, to about **1.5×** its short-term performance.

---

## Citation

If you use this code, please cite:

```bibtex
@misc{ucrb2025,
  author       = {Stefan Dziembowski and Shahriar Ebrahimi and Omkar Gavhane and Susil Kumar Mohanty},
  title        = {Universal Channel Rebalancing: Flexible Coin Shifting in Payment Channel Networks},
  howpublished = {Cryptology {ePrint} Archive, Paper 2025/1023},
  year         = {2025},
  url          = {https://eprint.iacr.org/2025/1023}
}
```

---

## Disclaimer

This is an **academic research prototype**. It has not been audited and must not be used with real funds. The keys and signatures in `samples/` and `src/` are test values only.

## License

The contracts in `contracts/` are released under the GNU LGPL v3.0 (see `contracts/LICENSE`).

## Acknowledgements

Kudos to these libraries:

- Schnorr signatures inside Circom: [circom-schnorr-verify](https://github.com/nixkitax/circom-schnorr-verify) by [@nixkitax](https://github.com/nixkitax)
- Schnorr signatures in Solidity: [schnorr-verify](https://github.com/noot/schnorr-verify) by [@noot](https://github.com/noot)
