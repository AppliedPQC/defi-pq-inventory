import json
import pathlib
import sys

CHAIN = 1
BLOCK = 26583771
POOL = "0xa160cdab225685da1d56aa342ad8841c3b53f291"
VERIFIER = "0xce172ce1f20ec0b3728c9965470eaf994a03557a"
HASHER = "0x83584f83f26af4edda9cbe8c730bc87c364b28fe"
CORE = "https://github.com/tornadocash/tornado-core/blob/1ef6a263ac6a"
BN254_MARGIN = ("CFRG draft-irtf-cfrg-pairing-friendly-curves-14 (at most 100 bits); "
                "EIP-2537 states 80; Botrel ePrint 2026/2831 (2^95.4 scalar instructions); "
                "EF warning 2026-12-06 treats BN254 as insecure")


def ref(address):
    return f"evm:{CHAIN}:{address}"


def props(**kv):
    return [{"name": "appliedpqc:defi:" + k.replace("_", "-"), "value": str(v)} for k, v in kv.items()]


def algorithm(bom_ref, name, primitive, functions, curve=None, classical=None, quantum=None, **p):
    a = {"primitive": primitive, "cryptoFunctions": functions}
    if curve:
        a["curve"] = curve
    if classical is not None:
        a["classicalSecurityLevel"] = classical
    if quantum is not None:
        a["nistQuantumSecurityLevel"] = quantum
    return {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": a},
        "properties": props(**p),
    }


def src(address, path, line, symbol=None):
    o = {"location": f"sourcify:{CHAIN}:{address}/{path}", "line": line}
    if symbol:
        o["symbol"] = symbol
    return o


def code(address, offset, context):
    return {"location": f"{ref(address)}#runtime", "offset": offset, "additionalContext": context}


components = [
    algorithm("algorithm:groth16-bn254", "Groth16 over BN254", "other", ["verify"],
              curve="BN254", classical=100, quantum=0,
              surface="proof-system", owner="protocol", threat_class="both",
              margin_trend="eroding", security_margin_source=BN254_MARGIN, detector="hand"),
    algorithm("algorithm:bn254-precompiles", "BN254 precompiles: ECADD 0x06, ECMUL 0x07, ECPAIRING 0x08",
              "other", ["verify"], curve="BN254", classical=100, quantum=0,
              surface="evm-precompiles", owner="base-layer", threat_class="both",
              margin_trend="eroding", security_margin_source=BN254_MARGIN, detector="hand"),
    algorithm("algorithm:pedersen-babyjubjub", "Pedersen hash on Baby Jubjub (circomlib)", "hash", ["digest"],
              curve="Baby Jubjub", quantum=0,
              surface="data-commitments", owner="protocol", threat_class="quantum",
              margin_trend="stable", evidence_source="published-document", detector="hand",
              note="Deposit commitment Pedersen(nullifier||secret) and nullifier hash Pedersen(nullifier). "
                   "Computed in the circuit and by the client, so no contract code shows it; "
                   f"see {CORE}/circuits/withdraw.circom#L12-L13"),
    algorithm("algorithm:mimc-sponge", "MiMC-Sponge over the BN254 scalar field", "hash", ["digest"],
              surface="data-commitments", owner="protocol", threat_class="quantum",
              margin_trend="stable", detector="hand"),
    {
        "type": "application",
        "bom-ref": ref(POOL),
        "name": "TornadoCash_eth (100 ETH pool)",
        "properties": props(owner="protocol", upgradeable="false",
                            block=f"{CHAIN}:{BLOCK}", evidence_source="chain", detector="hand",
                            note="No authority finding: operator() returns the zero address, so "
                                 "the onlyOperator functions updateVerifier and changeOperator "
                                 "cannot be called"),
        "evidence": {"occurrences": [
            src(POOL, "TornadoCash_eth.sol", 196, "onlyOperator"),
            src(POOL, "TornadoCash_eth.sol", 252, "withdraw"),
            src(POOL, "TornadoCash_eth.sol", 281, "updateVerifier"),
            src(POOL, "TornadoCash_eth.sol", 286, "changeOperator"),
        ]},
    },
    {
        "type": "application",
        "bom-ref": ref(VERIFIER),
        "name": "Verifier",
        "properties": props(finding="proof-verify", surface="proof-system", owner="protocol",
                            upgradeable="false", fallback="bound-exposure",
                            block=f"{CHAIN}:{BLOCK}", evidence_source="chain", detector="hand",
                            confidence="high"),
        "evidence": {"occurrences": [
            src(VERIFIER, "Verifier.sol", 74, "Pairing.plus"),
            src(VERIFIER, "Verifier.sol", 95, "Pairing.scalar_mul"),
            src(VERIFIER, "Verifier.sol", 138, "Pairing.pairing"),
            code(VERIFIER, 0x08B2, "STATICCALL to 0x06 (PUSH1 0x06, PUSH2 0x07d0, GAS, SUB)"),
            code(VERIFIER, 0x0947, "STATICCALL to 0x07 (PUSH1 0x07, PUSH2 0x07d0, GAS, SUB)"),
            code(VERIFIER, 0x0C34, "STATICCALL to 0x08 (PUSH1 0x08, PUSH2 0x07d0, GAS, SUB)"),
        ]},
    },
    {
        "type": "library",
        "bom-ref": ref(HASHER),
        "name": "Hasher (MiMCSponge library, linked into the pool)",
        "properties": props(finding="dependency", surface="data-commitments", owner="protocol",
                            upgradeable="false", block=f"{CHAIN}:{BLOCK}",
                            evidence_source="chain", detector="hand"),
        "evidence": {"occurrences": [
            src(POOL, "TornadoCash_eth.sol", 61, "Hasher.MiMCSponge"),
            code(POOL, 0x0A8E, "DELEGATECALL to the linked Hasher library"),
            code(POOL, 0x0B30, "DELEGATECALL to the linked Hasher library"),
        ]},
    },
]

bom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "metadata": {
        "timestamp": "2026-12-08T00:00:00Z",
        "component": {
            "type": "application",
            "bom-ref": "protocol:tornado-cash-100eth",
            "name": "Tornado Cash, 100 ETH pool (Ethereum)",
        },
        "properties": props(block=f"{CHAIN}:{BLOCK}", mode="dataset",
                            note="hand-written; A1 input and evaluation label"),
    },
    "components": components,
    "dependencies": [
        {"ref": ref(POOL), "dependsOn": [ref(VERIFIER), ref(HASHER), "algorithm:pedersen-babyjubjub"]},
        {"ref": ref(VERIFIER), "dependsOn": ["algorithm:groth16-bn254"]},
        {"ref": "algorithm:groth16-bn254", "dependsOn": ["algorithm:bn254-precompiles"]},
        {"ref": ref(HASHER), "dependsOn": ["algorithm:mimc-sponge"]},
    ],
}

out = pathlib.Path(sys.argv[1])
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n")
print("wrote", out)
