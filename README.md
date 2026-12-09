# CTF Workbench

CTF Workbench v5.0 is a deterministic, self-hostable CTF toolkit: file analyzer, recursive text decoder, and a searchable **194-article** field wiki. Both the GitHub Pages edition (Python compiled to WebAssembly) and the original local Python server use the same decoding engine. No AI, API keys, accounts or telemetry. Two public 2025 CyberSpike companion-game encoding clues are regression fixtures; no final challenge handouts or real flags are bundled.

## New in v5: native toolkit edition

The wiki retains its 102 previous articles and adds **92**: 65 tool guides, 24 optional library guides and three preparation/usage/rules pages. Both modes show artifact-specific tool suggestions linked to wiki pages. GitHub Pages never executes native commands. To use the optional local utility integration on Kali, run as an ordinary (non-root) user in a disposable VM:

```bash
python3 scripts/check_tools.py
python3 server.py --native-tools
```

Open <http://127.0.0.1:8765>, select a file and enable **Native local inspection** before running analysis. The server must bind to loopback. Native mode is disabled by default; tools not installed are reported as missing. No arbitrary shell commands or user-supplied arguments, remote scanning, automated password cracking, or uploaded executable execution. The native inspection uses temporary read-only artifact copies, fixed command arguments, a 15-second soft aggregate budget, per-process 4-second timeout and 96 KiB output cap. Tools may contain parser vulnerabilities; this is **not a security sandbox**. Do not use native mode on a machine containing sensitive unrelated files. Native output may contain challenge secrets, so keep reports private. Native mode works on the original input; extract and re-analyze nested files to run dedicated native tools on them.

Optional libraries (proposed list, original full list unavailable):

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-optional.txt
python scripts/check_tools.py
python -m pip check
python server.py --native-tools
```

The packages are not pinned or installed automatically; test against your own Kali release ahead of time. Only OpenCV, Pillow and NumPy are currently invoked in the optional QR helper; the other libraries are documented for manual use. All 24 are optional for ordinary use. See [TOOLING.md](TOOLING.md) for the exact automation scope, inventory and installation caveats.

## Publish to GitHub Pages (recommended for browser-only mode)

1. Create a new GitHub repository named `ctf-workbench` (public is simplest for Pages). Extract this archive and upload **the contents** of the `ctf-workbench` directory, including `.github/workflows/pages.yml`, to the `main` branch.
2. In your repository open **Settings → Pages → Build and deployment → Source → GitHub Actions**. Enable Pages if GitHub prompts you. Do not select "Deploy from a branch" for this source repository.
3. Open **Actions → Test and deploy GitHub Pages → Run workflow** on `main` (or push another commit). The workflow runs native tests, downloads pinned Pyodide runtime files, builds `dist/`, tests real Chromium at a repository subpath, and deploys only if tests pass.
4. Open `https://YOUR-USERNAME.github.io/ctf-workbench/` (or use the URL shown in the deployment job). The Text and Wiki links are relative `.html` pages, so project paths work correctly.

The workflow downloads Pyodide **0.27.7** from the pinned official distribution CDN at build time, including required optional standard library packages and dependencies. The published files are same-origin: no CDN or remote decoder requests at runtime. The first visit downloads static assets and registers a service worker to cache them, including the runtime. Wait for **OFFLINE CACHE READY**, then test all three pages with your network disconnected. Browser caches may be evicted; keep the local Python server as a fallback.

### Publish using Git CLI (optional)

```bash
git init -b main
git add .
git commit -m "CTF Workbench v5.0"
git remote add origin https://github.com/YOUR-USERNAME/ctf-workbench.git
git push -u origin main
```

### Build and test the Pages version locally

```bash
python3 scripts/build_pages.py        # internet required at build time only
python3 -m http.server 8765 --bind 127.0.0.1 --directory dist
# Open http://127.0.0.1:8765/ in a current Chromium or Firefox browser.
```

If you have the full unpacked Pyodide 0.27.7 distribution, use `python3 scripts/build_pages.py --runtime-dir /path/to/pyodide`. The runtime is not committed in this source ZIP; it is assembled at build time. Do not open the generated HTML via `file://`. HTTPS or localhost is required for the service worker. For a branch-only static hosting setup, publish **the built dist contents**, not this source tree. No GitHub account or repository was created on your behalf.

## Competition coverage and rules

The 2026 CyberSpike final is scheduled for 10 December; the public scenario concerns an escaped AI. No complete public list of final challenges was found on 4 December 2026. The wiki covers all ten top-level groups of the Estonian ECSC competency framework: pwn, reverse engineering, crypto, web, forensics, boot-to-root, admin, miscellaneous (including OSINT and steganography), hardware and other skills. It includes a coverage map, 19 additional historical-technique guides beyond v2, and supplemental AI incident-response and artifact analysis guidance. Advanced topics are introductory triage references, not exhaustive exploit manuals.

Sources: [2026 event announcement](https://sites.google.com/view/kyberolympia/2026), [ECSC skills](https://ecsc.ee/oskused/), [AI policy](https://ecsc.ee/ai-terms/), [GitHub Pages configuration](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site), [Pyodide self-hosting](https://pyodide.org/en/0.27.7/usage/downloading-and-deploying.html). The AI policy allows pre-generated references and pre-competition tool preparation, not interactive AI during competition. Record all screens as required and retain recordings until 13 December 2026. Check the rules and ask organizers if uncertain.


## Sample-driven upgrade (v4)

The supplied private sample bundle exposed four missing local analysis paths. v4 adds a separate bounded structured traversal before generic cipher guesses: MIME parts, PNG trailers, nested ZIP members, a strict one-bowl Chef interpreter, short-period known-prefix XOR (including optional sibling-prefix inference), and a schema-specific P-256 ECDSA repeated-nonce report decoder. The latter verifies the recovered public point and AES-GCM authentication tag. Evidence labels distinguish authenticated plaintext, exact structured output and crib-based candidates from heuristic matches. No real challenge files, private certificates, recovered keys or actual sample flags are included in this repository. Do not commit them to your public Pages repo.

To analyze the complete original archive, select depth 4 and specify its observed case-sensitive prefix (or leave it blank to infer from structured sibling outputs). For a single XOR ciphertext, supply the known prefix. The offline sample checks can be repeated privately:

```bash
python scripts/check_samples.py /path/to/cyberspike.zip
```

This reports extraction paths and evidence types without printing flags or credentials. The separate certificate/API task depends on a live mTLS service and is not solved or contacted by this software. See `SAMPLE_AUDIT.md`. New code is a bounded puzzle interpreter, not a production crypto implementation. Six new wiki articles explain the supplied artifact patterns with synthetic examples. Both native and browser builds include the same module.

## Historical upgrade (v3)

See [HISTORICAL_AUDIT.md](HISTORICAL_AUDIT.md) for all 15 competition-year entries, evidence quality and traceability. The review was selective; full historical challenge coverage was not possible. New guides cover mathematical crypto, public archives, QR recovery, Bluetooth mouse reconstruction, PCAPNG, Office macros, database evidence, cloud IAM, AI artifacts and incident analysis. The engine now recognizes Unicode coordinate-shaped clues, preserves Unicode previews, extracts nested JSON/JSONL, parses offset-prefixed dumps, extracts Base64 data URIs and PEM bodies, tries byte addition and endian reversal, extracts uncompressed BMP LSBs and JPEG metadata, and collects bounded PCAPNG enhanced-packet data and supported IP streams. SQLite row extraction uses optional in-memory `sqlite3.deserialize` where available; browser support is not guaranteed. Neither QR decoding, Bluetooth HID plotting, cloud services nor advanced cryptanalysis is fully automated. See relevant wiki guides.

## Run locally

Requires **Python 3.10+** (tested on Python 3.13). From the repository directory:

```bash
python3 server.py
```

Open <http://127.0.0.1:8765> in your browser. Ctrl+C stops the server. Windows users may use `py -3 server.py`. Routes: `/file`, `/text`, `/wiki`.

```bash
python3 server.py --port 9000
# Optional Docker (publish only on loopback):
docker build -t ctf-workbench .
docker run --rm -p 127.0.0.1:8765:8765 ctf-workbench
```

For VM access from your host, prefer SSH port forwarding or a host-only network. If binding the server to a private interface, explicitly allow the exact Host header with `--allow-host HOST:PORT`. This is not a hardened public service: it has no authentication or TLS, uses Python's development HTTP server, and accepts untrusted file bytes. Do not expose it directly to the internet. Prefer running in an isolated VM.

## Quick start

1. Drag a file onto **File analyzer**, or paste a string into **Text decoder**.
2. Select **Flags + English**, **Flags only**, or **English only**. Specify the exact case-sensitive flag prefix if known (e.g. `flag{`). Empty prefix in flag mode searches generic brace tokens.
3. Run analysis. Inspect detected type, entropy, hashes, candidate flags and exact transformation paths. Candidate flags are not independently validated by the application.
4. Filter, sort by English score, inspect previews, copy candidates or download original output bytes (up to 64 KiB). Load a candidate back into the analyzer or export the whole JSON report.
5. For a difficult artifact, use advanced depth, Deep search, known keys, or the relevant wiki article.

Use the built-in page examples or files in `examples/`. All included flags are synthetic and unrelated to any competition.

## Coverage

| Family | Implemented operations |
| --- | --- |
| Identification | File magic, size, SHA-256, MD5 (fingerprinting only), Shannon entropy, printable-byte percentage, hex header |
| Encodings | Base64/URL-safe, Base32/Base32hex, ASCII85/Base85, Base58, basE91, hex, 7/8-bit binary, decimal/octal/hex byte arrays, integer-to-bytes, A1Z26, URL/form, HTML entities, quoted-printable, backslash escapes, JSON strings/arrays/nested fields and JSON Lines, offset-prefixed dumps, data URIs, PEM bodies, Unicode normalization, JWT header/payload (unverified) |
| Classical ciphers | All nonidentity Caesar shifts, ROT13/5/18/47, Atbash, Morse, Bacon variants, QWERTY horizontal shifts, rail fence, natural-order column transposition, supplied-key Vigenère |
| Byte operations | Single-byte XOR all 255 nonidentity values on small inputs (identity is the original), prefix-guided XOR for larger data, supplied-key repeating XOR, reversed bytes/bits, nibble swap, odd/even bytes, reverse characters/lines, byte addition, word-endian reversal |
| Containers | ZIP including supported traditional encryption with supplied password, TAR, Gzip, Bzip2, XZ, zlib, bounded extraction; common embedded magic carving, ASCII/UTF-16 string extraction |
| Steganography and formats | PNG text chunks, appended bytes, supported PNG channel/interleaved LSB extraction, JPEG trailing data heuristic, PCM WAV sample LSB, zero-width two-symbol bit encodings, heuristic PDF stream extraction, basic classic-PCAP and PCAPNG IPv4 TCP/UDP payload collection; JPEG metadata, BMP LSB; optional SQLite row extraction |
| Deep mode additions | Base62 variants, nontrivial affine pairs, more rail/column counts, additional PNG bit plane, byte rotations, raw DEFLATE, prefix-guided repeating XOR with offset-zero assumption |

## How the search works

The engine operates on bytes. At each layer it tries applicable methods, deduplicates outputs by SHA-256, scans for flag patterns and scores readability using an embedded English vocabulary and simple printable/letter statistics. It retains a bounded ranked output list and expands only the most promising intermediate candidates, favoring recognizable container types and encoding-like strings. Each result includes the operation path and byte offset of matching patterns. The report's `rank` combines flag evidence, English score and recognized Unicode coordinate clues; it is **not a probability**. The language score can miss uncommon English, code, short words and other languages.

Default: depth 3, beam width 12, 8,000 unique candidates, 12-second soft time budget. Deep: beam 24, 22,000 unique candidates, 25-second soft budget; the UI sets depth to at least 4 when enabled. Depth is adjustable from 1 to 6. Soft deadlines are checked between transforms, not enforced by an external watchdog. Complex parsing or slow machines can take longer. Large inputs receive limited expensive transforms; decoded artifacts are capped at 4 MiB, total unpacked members per archive at 4 MiB, input at 8 MiB. The engine is not an exhaustive Cartesian search over every possible operation sequence. A valid path can be pruned. If that happens, try an intermediate file manually or use a challenge-provided key.

## Security and privacy

- The pure decoder processes inputs in memory, never executes them or writes to arbitrary archive paths, and does not transmit them to external services. Opted-in native mode uses temporary artifact copies as described above; third-party parsers are not sandboxed. The server does not persist reports. Browser downloads are user-initiated.
- In native mode, all assets are local. In Pages mode, the pinned runtime is downloaded at build time, hosted with the site and cached for offline use. The browser worker never sends input to the host. No telemetry, runtime CDN, remote AI or external fonts. Wiki reference links require internet only if you choose to open them.
- The backend checks request type, size, Host and Origin; only one analysis runs at once. Responses include restrictive CSP and no-store headers. Uploaded text is rendered through textContent, not HTML.
- This is not a malware sandbox or a guarantee against malicious parser inputs. Run it in an isolated competition VM, and use only files/systems explicitly authorized by the event. Do not run suspicious binaries or macros.
- Known keys may appear in transform labels and exported JSON. Do not share reports containing sensitive inputs or keys.

## Limitations

No universal decipherer exists. Secure modern cryptography cannot be reversed without keys or exploitable weaknesses. This tool does not crack arbitrary hashes, brute-force modern keys, solve general monoalphabetic substitution, enumerate all possible transposition permutations, recognize images or OCR, analyze audio spectrograms, fully reassemble TCP, fully dissect PCAPNG/Bluetooth, unpack all archive formats, decompile programs, or automate web attacks. Some parsers are deliberately partial. A `No matching flag` result means only that the bounded search did not observe a match. See the wiki for dedicated tools and next steps.

## Tests and development

```bash
python3 -m unittest discover -s tests -v
python3 build_wiki.py       # regenerate static/wiki.json after editing articles
python3 examples/generate.py
```

`tests/test_engine.py` exercises layered encodings, compression, XOR, prefix-guided XOR, English-only mode, UTF-16, ZIP/TAR, synthetic PNG/WAV LSB, zero-width data, malformed inputs and expansion limits. `tests/test_server.py` exercises HTTP endpoints and request validation. Native tests need no package installation. `tests/test_pages.py` checks the bridge, wiki and relative static paths, plus synthetic runtime manifest handling. Real browser testing requires a built runtime and `npm install --no-save --no-package-lock playwright@1.51.1`, `npx playwright install chromium`, then `node scripts/smoke_pages.cjs`. This runs automatically in GitHub Actions before deployment.

```text
ctf-workbench/
├── server.py           # stdlib HTTP server, static routes and JSON endpoint
├── engine.py           # bounded decoding and artifact analysis
├── build_wiki.py       # original wiki source + regeneration
├── wiki_expansion.py   # expanded general-purpose guides
├── browser_bridge.py   # JSON bridge to identical engine
├── pages/             # Web Worker and offline cache templates
├── scripts/           # static build and real browser smoke test
├── .github/workflows/ # build/test/deploy pipeline
├── static/             # HTML, CSS, JS, generated wiki and icon
├── tests/
├── examples/
├── Dockerfile
├── LICENSE
└── README.md
```

Native server only: `POST /api/analyze`, JSON body `{"kind":"text","data":"aGVsbG8=","options":{"mode":"english","depth":3,"deep":false,"prefix":"","keys":[]}}`. For files use `kind:"file"`, standard Base64 bytes in `data`, and optional `filename`. Returns `file`, `flags`, `results`, `stats`, `hints`, `recommended_tools` and `options`. For local file requests, `native:true` opts in only when the server was explicitly launched with `--native-tools`; `GET /api/tools` reports availability in that mode. See `engine.Options` for validation. This is a local API, not an internet-facing contract.

## References

Original explanatory material with links to the [picoCTF Primer](https://primer.picoctf.org/), [CTF Field Guide](https://trailofbits.github.io/ctf/), [CTF101](https://ctf101.org/), [CyberChef](https://github.com/gchq/CyberChef), [Wireshark documentation](https://www.wireshark.org/docs/wsug_html_chunked/), [PortSwigger Web Security Academy](https://portswigger.net/web-security), and other official tool documentation. The wiki is a field reference, not a complete security textbook; practice the approaches in authorized labs.
