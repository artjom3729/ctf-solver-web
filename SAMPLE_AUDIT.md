# Sample acceptance audit (2026-12-07)

The private archive supplied for testing contains four offline artifacts and a certificate/API folder. This source release contains neither the original archive nor its keys, certificates, original flags or recovered secrets. All bundled fixtures are synthetic.

| Artifact | Verified local path | Result |
|---|---|---|
| `welcome.eml` | MIME attachment → PNG IEND trailer → ZIP member | Exact extracted token |
| `recipe.txt` | Chef one-bowl stack, liquefy, pour, reverse stack order | Exact interpreted token |
| `ciphertext.hex` | Hex → short-period repeating XOR using known flag prefix | Full candidate, period five, consistent with crib and terminal brace |
| `evidence.json` | Repeated ECDSA r on distinct messages → recovered scalar verified against P-256 public key → stated SHA-256 KDF → AES-GCM authentication | Authenticated plaintext |
| `certs/` | Client certificate/key, CA and API instructions; note describes remote mTLS | Not solved offline; no service accessed |

A separate native reference crypto library confirmed the original report's public point and successful authenticated decryption. Manual inspection of the PNG trailer and Chef stack independently corroborated those two outputs. The repeating XOR candidate is based on the prefix and matching closing brace, not scoreboard confirmation. The observed flag prefix is `KTMTY{`.

With depth 4 the actual full archive returned all four offline tokens as the top four candidates, both with explicit prefix and with prefix inferred from a decoded sibling. Heuristic decoys can still appear further down the list. The structured lane traverses at most 180 nodes, with a total input-byte budget, time and depth caps; it is not an exhaustive solver. The ECDSA parser recognizes the stated schema only, and the Chef interpreter supports a strict subset. No live service or arbitrary source execution is attempted.

To repeat the private acceptance check, run `python scripts/check_samples.py /path/to/cyberspike.zip`. The script reports evidence paths rather than printing flag values. The test verifies recovered candidates and paths, not scoreboard acceptance. Do not upload the input or reports to public hosting. Native runtime tests and synthetic browser bridge tests are included; real WASM execution is checked in GitHub Actions before deployment.
