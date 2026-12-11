"""Prepare the CLEAR-BL protocol code for local execution.

Use Python 3.12 and Node.js 22. From this directory run:

    python setup.py
    npm install --ignore-scripts --no-audit --no-fund
    npm run build
    npm test
    python model/check.py
    python model/priority_model.py

Additional suites are listed in the generated package.json. Generated
transactions are confined to the local in-memory Ganache testbed.
All outputs are generated locally under build/ and results/.
"""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent
PACKAGE = {
    "name": "clearbl-protocol-code",
    "version": "2.0.0",
    "private": True,
    "scripts": {
        "build": "node scripts/build.cjs",
        "test": "node scripts/test.cjs",
        "test:admission": "node scripts/admission.cjs",
        "test:duplicate-lineage": "node experiments/admission/duplicate_lineage_check.cjs scripts/lib.cjs results/duplicate-lineage.json",
        "test:priority": "node scripts/priority_extension.cjs",
        "test:certificates": "node experiments/certificate_context/certificate_context_check.cjs scripts/lib.cjs results/certificate-context.json",
        "test:reattestation": "node experiments/claim_reattestation/claim_reattestation_check.cjs scripts/lib.cjs results/claim-reattestation.json",
        "test:withdrawal": "node experiments/source_status/source_withdrawal_check.cjs scripts/lib.cjs results/source-withdrawal.json",
        "test:differential": "node experiments/correspondence/differential_fuzz.cjs scripts/lib.cjs results/differential.json",
        "test:guards": "node scripts/randomized_guards.cjs",
        "test:guards:pilot": "node scripts/randomized_guards.cjs --pilot",
    },
    "dependencies": {
        "@openzeppelin/contracts": "5.4.0",
        "ethers": "6.15.0",
        "ganache": "7.9.2",
        "solc": "0.8.30",
    },
}

GUARD_SPECIFICATION = {
    "seeds": list(range(18001, 18009)),
    "guardCampaign": {
        "probabilities": [0, 0.2, 0.4, 0.6, 0.8, 1],
        "trialsPerSeed": 12,
        "modes": ["direct", "reserved"],
        "variants": ["full", "no-business", "no-policy", "no-use-time"],
    },
}


def main():
    for name, value in (("package.json", PACKAGE), ("experiment-spec18.json", GUARD_SPECIFICATION)):
        file = ROOT / name
        if not file.exists():
            file.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    (ROOT / "results").mkdir(exist_ok=True)


if __name__ == "__main__":
    main()
