# Verification — v5.0 (7 December 2026)

- Native suite: 74 tests passed in this environment, including opt-in HTTP behavior, availability inventory, bounded subprocess timeout/output, fixed argument selection, flag provenance, failure handling, real GNU strings and jq, and a real OpenCV QR extraction test. Optional-tool tests may skip in CI where dependencies are missing.
- Private CyberSpike regression: all four offline artifacts recovered individually; archive yields the four expected results in the top four. Service-dependent certificate task was not contacted.
- Real Tesseract test on a synthetic generated image produced `Flag {OCRTEST }`; explicit OCR normalization recovered the intended synthetic candidate `flag{OCRTEST}`. The candidate is labeled unverified and original output is retained.
- All 194 wiki articles have unique IDs and match generated source. All 73 Python-tagged snippets passed AST syntax checking; not all optional libraries or manual commands were executed.
- Static assets and JavaScript syntax validated. GitHub Pages build bundles the tool advisor; browser-only mode never launches native utilities. Full runtime download, Chromium/WASM, GitHub Pages deployment and Docker remain unverified here. CI includes browser recommendation and offline checks before publishing.
- Native profiles for missing utilities were not run against real input; availability is checked at runtime. Third-party parsing is not sandboxed. The native mode is opt-in, for a disposable non-root local VM only. It operates on the original input, not all nested outputs.
- Original private samples, credentials and real flags are excluded. The QR fixture is synthetic.

Earlier verification follows for context.

# Verification — v4.0 (7 December 2026)

- Native suite: 61 tests, including 10 new synthetic sample tests (see `tests/test_samples.py`).
- Actual private sample archive: all four offline artifacts recovered individually; complete archive recovered all four as its top four results at depth 4. Prefix inference also worked with blank prefix.
- AES-256 block and AES-GCM known-answer vectors, nonempty associated data, low-S normalization, wrong public key and tampered tag tested. A reference library independently authenticated the original sealed report during development.
- Browser bridge and static build tests pass. Real Pyodide/Chromium execution remains unverified in this environment; the Pages CI smoke test now includes a synthetic authenticated report.
- Certificate/API challenge not solved: no service endpoint or response was supplied; no network interaction occurred.
- Private handouts and real flags are excluded. Test fixtures are synthetic.

Historical v3 verification follows for context.

# Verification — v3.0 (5 December 2026)

## Reproduction

```sh
python -m unittest discover -s tests -v
python build_wiki.py
python scripts/build_pages.py --assets-only # static assets test ONLY, not deployable
```

All 51 native tests passed (51 run, no skips). The native suite includes previous engine, HTTP, wiki and bridge tests plus historical regressions. Two public CyberSpike 2025 companion-game clues are tested directly; all flag fixtures are synthetic. New tests include UTF-8 coordinate rank and preview, double Base64, transformed flag prefix through Base64/ROT13, nested JSON and JSON Lines, hexdump, PEM, data URI, little-endian integers, byte arithmetic, word-endian reversal, Unicode normalization, JPEG segment and BMP LSB recovery, PCAPNG streams, optional native SQLite extraction and malformed blocks. The actual historical finals were not executed. Native SQLite row extraction requires `Connection.deserialize`; the browser runtime may not expose it.

The generated 96-article wiki was checked for unique IDs and consistency with its source. All 44 Python-tagged snippets passed AST parsing (not execution). Static asset build and JavaScript syntax checks passed. Commands requiring external tools and operating systems were not all executed.

## Outstanding validation

This environment cannot resolve `cdn.jsdelivr.net`; the pinned Pyodide distribution cannot be downloaded locally. Full browser execution, offline service-worker behavior, GitHub Pages deployment and Docker are unverified. The GitHub Actions workflow builds the real runtime, runs native tests and tests Chromium under a project subpath before deployment. The browser test includes nested decoding, English ranking, Unicode coordinate display, offline wiki and offline file XOR. If it fails, publishing is blocked; use the tested local server meanwhile. No external challenge endpoints were contacted.

To reproduce real browser tests, with network access at build time:

```sh
python scripts/build_pages.py
npm install --no-save --no-package-lock playwright@1.51.1
npx playwright install chromium
node scripts/smoke_pages.cjs
```
