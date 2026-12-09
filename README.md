# DKIM Key Exploitation Research Tool

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

---

## Disclaimer and Legal Notice

> **This project is strictly theoretical and academic. It is not a working attack tool.**

This repository demonstrates DomainKeys Identified Mail (DKIM) RSA factorization using Shor's quantum algorithm, implemented in Q# and C#. It exists for **educational and research purposes only** — specifically to illustrate how quantum computing *would* threaten RSA-based cryptography if sufficiently large fault-tolerant quantum hardware existed.

**It does not work against real RSA keys today.** No quantum computer has factored a real RSA key. The gap is closing faster than once expected, though: the estimated cost of breaking RSA-2048 fell from about 20 million physical qubits (2019) to under 1 million (2025), and 2026 preprints claim far less. Today's machines run at most a few dozen error-corrected logical qubits in short demonstrations, against roughly 1,400 needed for days on end. See [Hardware gap](#hardware-gap) for the numbers and sources.

By using, modifying, or distributing this software, you agree that:

- You will only test against domains and systems you own or have **explicit written permission** to test.
- You will not use this software to impersonate, defraud, or harm any person or organization.
- Unauthorized use to access, compromise, or impersonate others may violate the Computer Fraud and Abuse Act (CFAA), the UK Computer Misuse Act, the EU Network and Information Security Directive, and equivalent laws in your jurisdiction.

**The authors and contributors accept no responsibility or liability for any misuse of this software.** If you are not certain you have authorization to test a given domain, you do not have authorization.

---

## Overview

This tool performs the following steps:

1. **Fetches the DKIM public key** from DNS for a configured domain and selector.
2. **Runs Shor's period-finding circuit** via Q# (on `N=15` as a simulator-scale demonstration).
3. **Applies classical post-processing** (continued fractions) in C# to extract the period from QFT measurements.
4. **Falls back to classical Pollard's rho** to factor the real RSA modulus for the demo (the simulator cannot handle RSA-scale inputs).
5. **Derives the private key** from the factored primes.
6. **Generates and sends a DKIM-signed email** using the derived private key.

---

## Technologies Used

- **C#** – Core application logic and classical post-processing
- **Q#** – Shor's algorithm circuit (BigInt arithmetic throughout)
- **.NET 10 SDK** (LTS, supported to November 2028)
- **Classic QDK 0.28** (`Microsoft.Quantum.Sdk`) – Q# compiler and simulators for .NET
- **DnsClient.NET** – DNS lookups
- **Microsoft.Azure.Quantum.Client** – Azure Quantum workspace integration

---

## Features

- DNS-based DKIM public key retrieval
- RSA modulus factorization using Q# Shor's algorithm — supports arbitrary-precision (BigInt) inputs
- Probabilistic retry loop with classical continued-fraction post-processing (all in C#)
- Classical fallback factorization using Pollard's rho (O(n^1/4))
- Private key reconstruction and encrypt/decrypt demonstration
- Email signing and sending with forged DKIM headers
- Azure Quantum integration — targets Quantinuum H2-1 when credentials are present, local simulator otherwise (see [Toolchain status](#toolchain-status))

---

## How It Works

### Quantum circuit (Q#)

The Q# circuit implements Shor's period-finding algorithm:

- Prepares a superposition over the x-register, applies modular exponentiation `|x⟩|0⟩ → |x⟩|a^x mod N⟩`, measures the y-register to collapse entanglement, applies the QFT, then returns the raw x-register measurements as `Result[]`.
- Uses arbitrary-precision `BigInt` throughout — no 32/64-bit overflow at any input size.
- All classical post-processing runs in C#, making the circuit compatible with Quantinuum hardware targets (no classical control flow conditioned on measurement results inside Q#).

### Classical post-processing (C#)

The C# host applies continued-fraction expansion to the QFT measurement output to find period candidates, then verifies each candidate with `a^r mod N == 1`. Because the algorithm is probabilistic, the host retries up to 20 times before giving up.

### Classical factoring fallback

`FactorizeModulus` uses Pollard's rho (O(n^1/4)) with a per-polynomial iteration cap to stay responsive. It is used for the demo because the local simulator cannot run circuits large enough for real RSA keys.

---

## Limitations

### Simulator scale

`QuantumSimulator` supports approximately 30 qubits. The period-finding circuit for an n-bit modulus requires `3n` qubits, so the simulator can only demonstrate the algorithm on small inputs. The project runs `N=15, a=2` by default.

The Classic QDK's full-state `QuantumSimulator` needs a CPU with AVX. On older CPUs it fails with `DllNotFoundException ... Microsoft.Quantum.Simulator.Runtime ... (0x8007045A)`; `SparseSimulator` works there instead.

### Known issue: noisy period-finding results

On `N=15, a=2` (period 4, 8-bit x-register) a correct circuit only ever measures 0, 64, 128 or 192. In testing on `SparseSimulator`, about two thirds of runs gave one of those values and the rest were noise, and the simulator reports that released qubits were not left in the zero state. That points to an ancilla that is not fully uncomputed somewhere in the modular arithmetic. The C# host verifies every candidate period and retries, so it still finds the period, but the circuit is not exact yet.

### Classical fallback is also infeasible for real keys

Pollard's rho requires O(n^1/4) operations. For RSA-1024 that is approximately 2^256 operations — computationally infeasible on any classical hardware.

### Hardware gap

Factoring cryptographically relevant RSA keys requires fault-tolerant quantum hardware that does not yet exist. What has changed is how much hardware the estimates say is needed. Estimates for RSA-2048 (as of December 2026):

| Year | Source | Physical qubits | Run time | Status |
|---|---|---|---|---|
| 2019 | Gidney & Ekerå | ~20 million | ~8 hours | Peer reviewed |
| 2025 | Gidney (~1,400 logical qubits) | < 1 million | < 1 week | Widely cited baseline |
| 2026 | Neutral-atom designs (arXiv 2603.28627) | ~10,000 – ~100,000 atoms | weeks to months | Preprint |
| 2026 | Iceberg Quantum "Pinnacle" (qLDPC codes) | < 100,000 | ~1 month | Company claim |
| 2026 | Alice & Bob (cat qubits) | ~23,000 | ~3 days | Preprint, assumes very rare bit-flip errors |

The newest figures are not yet peer reviewed and rely on hardware assumptions no one has demonstrated at scale. The trend matters more than any single number: each new design has cut the requirement substantially.

Hardware for comparison: the largest machines have hundreds to a few thousand physical qubits (for example Google Willow, 105 superconducting qubits; Quantinuum Helios, 98 trapped-ion qubits, the successor to this project's original H1-1 target). Error-corrected logical qubits have been shown at most a few dozen at a time, in short demonstrations, against the ~1,400 that RSA-2048 needs for days of continuous operation.

The classical record is RSA-250 (829 bits), factored in 2020 using the General Number Field Sieve on classical supercomputers.

RSA-based DKIM keys are **not at immediate quantum risk**, but the planning horizon is shorter than it looked in 2025. NIST has standardized ML-KEM, ML-DSA and SLH-DSA (FIPS 203/204/205), and its transition guidance (NIST IR 8547) proposes deprecating RSA and elliptic-curve signatures after 2030 and disallowing them after 2035.

### What replaces RSA in DKIM?

There is no standard post-quantum DKIM yet. Two IETF efforts are in progress (December 2026, neither final):

- **DKIM2** ([draft-ietf-dkim-dkim2-spec](https://datatracker.ietf.org/doc/draft-ietf-dkim-dkim2-spec/)), the DKIM working group's successor protocol, specifies ML-DSA-44 signatures.
- **PQ for DKIM1** ([draft-buck-dkim-pq-dkim1](https://datatracker.ietf.org/doc/draft-buck-dkim-pq-dkim1/)), an individual draft, proposes adding a post-quantum signature next to the existing RSA one, as a second `DKIM-Signature` header, so old verifiers keep working.

Ed25519 DKIM (RFC 8463) is smaller and faster than RSA but is **not** quantum safe: Shor's algorithm breaks elliptic curves too, with fewer qubits than RSA.

### 2026: AI-assisted cryptanalysis

In November 2026 Anthropic reported that its models found a faster attack on the lattice problems behind ML-KEM and ML-DSA. The attack applies only to very large parameter sizes, still needs a large quantum computer, and Anthropic and outside reviewers say it has no practical effect on today's systems. It does not help factor RSA. Their advice is to keep migrating to post-quantum algorithms, and to build for crypto agility so an algorithm can be swapped if a weakness is found. That is the same lesson this project makes for DKIM: the RSA signature is the part that quantum computers threaten, and its replacement is still being studied.

Sources: [qubit estimates over time](https://cipherstance.com/knowledge/quantum-threat/how-many-qubits-to-break-rsa/), [neutral-atom estimate](https://arxiv.org/abs/2603.28627), [Alice & Bob and Iceberg estimates](https://postquantum.com/security-pqc/alice-bob-rsa-2048-cat-qubits/), [Quantinuum H1 retirement](https://docs.quantinuum.com/systems/support/product_change_notifications.html), [MIT Technology Review on the Anthropic result](https://www.technologyreview.com/2026/12/01/1150237/anthropics-bombshell-cryptography-breakthrough-is-kind-of-fine-actually/), [Schneier on AI and cryptography](https://www.schneier.com/blog/archives/2026/11/will-ai-break-cryptography-this-week.html).

---

## Running Against Real RSA Keys (When Hardware Exists)

Two lines in `Program.cs` switch the quantum path from the demo values to a real RSA modulus:

```csharp
// Uncomment these two lines:
// qnum = n;
// qa = BigintegerMath.PickCoprime(n);
```

`PickCoprime` is already implemented — it picks a random `a` with `gcd(a, n) == 1`, with an early-exit check in case the chosen `a` already reveals a factor directly.

### Targeting Azure Quantum (Quantinuum H2-1)

Set four environment variables before running and authenticate with `az login`:

```
AZURE_SUBSCRIPTION_ID=<your-subscription-id>
AZURE_RESOURCE_GROUP=<your-resource-group>
AZURE_WORKSPACE_NAME=<your-workspace-name>
AZURE_LOCATION=eastus
```

When `AZURE_WORKSPACE_NAME` is set, the program submits to Quantinuum H2-1 via Azure Quantum. Otherwise it runs on the local simulator.

### Toolchain status

- **Quantinuum H1-1 was retired on 15 October 2025.** Azure Quantum now offers the H2 machines, so the target is `quantinuum.qpu.h2-1`.
- **The Azure submission path is untested since that change.** It uses the Classic QDK (0.28). Microsoft has replaced it with the Modern QDK, which supports Python and VS Code but not .NET hosts like this one. Moving the circuit to the Modern QDK would mean rewriting the C# host in Python.
- **The Classic QDK compiler tools target .NET 6, which is out of support.** `QuantumEmail.csproj` tells them to run on the newest installed runtime (`--roll-forward Major`), so only the .NET 10 SDK is needed.
- **`Azure.Identity` is pinned to a patched version.** The Classic Azure Quantum client otherwise pulls in 1.5.0, which has known vulnerabilities.

---

## Installation

### Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/en-us/download)
- The Classic QDK packages restore from NuGet automatically; no separate install is needed
- A DKIM-enabled domain and selector for testing

### Clone

```bash
git clone https://github.com/BillVolz/quantum-dkim-email-factoring.git
cd quantum-dkim-email-factoring
```

### Build

```bash
cd src/QuantumEmail && dotnet build
cd ../QuantumEmail.Host && dotnet build
```

### Run

```bash
cd src/QuantumEmail.Host
dotnet run
```

Update `mailDomain` and `mailSelector` in `Program.cs` to test against a specific DKIM key.

---

## License

MIT
