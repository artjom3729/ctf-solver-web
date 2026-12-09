# Native tools and coverage (v5)

Checked against [ECSC skills](https://ecsc.ee/oskused/), [general terms](https://ecsc.ee/terms/) and [AI Policy](https://ecsc.ee/ai-terms/), 7 December 2026. These are preparation topics, not a confirmed final challenge list.

## Automation contract

The browser is pure Python/WebAssembly: it only provides native-tool suggestions, not tool execution. Native local mode requires explicit server startup and a per-file opt-in. The fixed inspection profiles below have a common 15-second budget, per-command 4-second timeout and 96 KiB output cap. No shell, user-supplied command arguments, automatic target access or password cracking. Native parsers are not a sandbox. Run in a disposable VM as a non-root user.

| Profile | Fixed command (artifact is a temporary copy) | Trigger |
|---|---|---|
| file | `file -b artifact` | all |
| strings | `strings -a -n 4 artifact` | all |
| strings UTF-16LE | `strings -a -e l -n 4 artifact` | all |
| xxd | `xxd -g 1 -l 512 artifact` | all |
| readelf | `readelf -h -l -S -s -d artifact` | elf |
| objdump | `objdump -p artifact` | elf, pe |
| patchelf | `patchelf --print-interpreter artifact` | elf |
| exiftool | `exiftool -a -G1 -s artifact` | image, media, pdf |
| pngcheck | `pngcheck -v artifact` | png |
| tesseract | `tesseract artifact stdout` | image |
| OpenCV QR | `python -I native_image.py` | image |
| tshark | `tshark -n -r artifact -c 500 -T fields -e frame.number -e _ws.col.Protocol -e data.data` | pcap |
| tcpdump | `tcpdump -nn -r artifact -c 100` | pcap |
| jq | `jq -r .. \| strings artifact` | json |
| sqlite3 | `sqlite3 -readonly -init /dev/null artifact .schema` | sqlite |
| ffprobe | `ffprobe -v error -protocol_whitelist file -show_format -show_streams artifact` | media |
| checksec | `checksec --file=artifact` | elf |
| zsteg | `zsteg artifact` | png, bmp |
| binwalk | `binwalk artifact` | all |

OpenCV QR requires OpenCV, Pillow and NumPy; image size is bounded. OCR and QR results are candidates. OCR case/brace-space normalization is a separately labeled hypothesis; inspect the original pixels. Tool stdout is retained, scanned and, for selected short output, recursively decoded. Stderr is discarded; nonzero exit, timeout, capped output and missing commands are surfaced. Native analysis currently runs on the original file only.

Binwalk is signature scanning only, not extraction ([upstream](https://github.com/ReFirmLabs/binwalk), [Kali documentation](https://www.kali.org/tools/binwalk/)); zsteg uses its default PNG/BMP scan ([upstream](https://github.com/zed-0xff/zsteg)). Version differences may cause some optional commands to fail.

## All requested utility guides

| Tool | Category | Local automation |
|---|---|---|
| Python 3 | Development | Manual / advisory |
| pipx | Development | Manual / advisory |
| GCC | Development | Manual / advisory |
| Make | Development | Manual / advisory |
| Git | Development | Manual / advisory |
| Java | Development | Manual / advisory |
| Node.js | Development | Manual / advisory |
| Ruby | Development | Manual / advisory |
| GDB | Binary exploitation | Manual / advisory |
| GDB multiarch | Binary exploitation | Manual / advisory |
| GEF | Binary exploitation | Manual / advisory |
| Checksec | Binary exploitation | Fixed inspection profile |
| ROPgadget | Binary exploitation | Manual / advisory |
| readelf | Binary exploitation | Fixed inspection profile |
| objdump | Binary exploitation | Fixed inspection profile |
| strings | Binary exploitation | Fixed inspection profile |
| strace | Binary exploitation | Manual / advisory |
| ltrace | Binary exploitation | Manual / advisory |
| patchelf | Binary exploitation | Fixed inspection profile |
| Ghidra | Reverse engineering | Manual / advisory |
| Radare2 | Reverse engineering | Manual / advisory |
| Rizin | Reverse engineering | Manual / advisory |
| Cutter | Reverse engineering | Manual / advisory |
| JADX | Reverse engineering | Manual / advisory |
| Apktool | Reverse engineering | Manual / advisory |
| SageMath | Cryptography | Manual / advisory |
| CyberChef | Cryptography | Manual / advisory |
| Burp Suite | Web security | Manual / advisory |
| Firefox ESR | Web security | Manual / advisory |
| FFuf | Web security | Manual / advisory |
| Gobuster | Web security | Manual / advisory |
| SQLMap | Web security | Manual / advisory |
| SecLists | Web security | Manual / advisory |
| Nmap | Networking | Manual / advisory |
| Netcat | Networking | Manual / advisory |
| Socat | Networking | Manual / advisory |
| curl | Networking | Manual / advisory |
| wget | Networking | Manual / advisory |
| OpenVPN | Networking | Manual / advisory |
| WireGuard | Networking | Manual / advisory |
| Wireshark | Forensics | Manual / advisory |
| TShark | Forensics | Fixed inspection profile |
| tcpdump | Forensics | Fixed inspection profile |
| Binwalk | Forensics | Fixed inspection profile |
| Foremost | Forensics | Manual / advisory |
| ExifTool | Forensics | Fixed inspection profile |
| fls | Forensics | Manual / advisory |
| icat | Forensics | Manual / advisory |
| Autopsy | Forensics | Manual / advisory |
| Volatility 3 | Forensics | Manual / advisory |
| TestDisk | Forensics | Manual / advisory |
| pngcheck | Forensics | Fixed inspection profile |
| FFmpeg | Forensics | ffprobe only |
| Tesseract | Forensics | Fixed inspection profile |
| SQLite3 | Forensics | Schema only (internal decoder handles selected records) |
| xxd | Forensics | Fixed inspection profile |
| Hexedit | Forensics | Manual / advisory |
| jq | Forensics | Fixed inspection profile |
| Steghide | Steganography | Manual / advisory |
| Stegseek | Steganography | Manual / advisory |
| zsteg | Steganography | Fixed inspection profile |
| OutGuess | Steganography | Manual / advisory |
| John the Ripper | Steganography | Manual / advisory |
| Hashcat | Steganography | Manual / advisory |
| tmux | Administration | Manual / advisory |

## Optional Python libraries

The exact 24-library list from the earlier discussion was not available; this is a proposed list covering all explicitly named libraries. Requirements are unpinned and optional. Install in a venv, check dependencies, and test the provided example for each.

| Library | Distribution | Use |
|---|---|---|
| SymPy | `sympy` | Exact symbolic algebra, modular arithmetic |
| GMPY2 | `gmpy2` | Fast large integer arithmetic |
| PyCryptodome | `pycryptodome` | Cryptographic primitives; distinguish encoding, encryption and authentication |
| Pwntools | `pwntools` | Packing, ELF parsing and local lab protocol helpers |
| Z3 | `z3-solver` | Constraint solving with explicit integer or bit-vector widths |
| NumPy | `numpy` | Arrays, pixel planes and numeric transformations |
| Scapy | `scapy` | Offline packet parsing and protocol structure |
| Unicorn | `unicorn` | CPU emulation for reviewed toy instructions |
| Capstone | `capstone` | Disassemble known instruction bytes |
| Keystone | `keystone-engine` | Assemble toy instructions for architecture study |
| ROPGadget | `ROPGadget` | Static instruction inventory; CLI companion |
| pyelftools | `pyelftools` | Read ELF headers and sections |
| pefile | `pefile` | Inspect PE header and resource structures |
| Pillow | `Pillow` | Image pixels, channels and metadata |
| OpenCV | `opencv-python-headless` | Image preprocessing and QR analysis |
| pytesseract | `pytesseract` | Python wrapper for installed Tesseract OCR |
| cryptography | `cryptography` | Certificate parsing and authenticated cryptography |
| requests | `requests` | HTTP client for explicitly assigned lab endpoints |
| Beautiful Soup | `beautifulsoup4` | Parse saved HTML without executing JavaScript |
| lxml | `lxml` | Structured HTML/XML parsing; disable external entities |
| PyYAML | `PyYAML` | Read YAML using safe_load only |
| dpkt | `dpkt` | Lightweight offline packet data parsing |
| python-magic | `python-magic` | libmagic file type hints |
| oletools | `oletools` | Inspect Office compound documents and macro indicators |

## Setup and inventory

Run `python3 scripts/check_tools.py` (or `--json`) to check PATH and installed distribution metadata. This is not a functional test. Use `apt-cache search` and `apt-cache policy` to confirm Kali package names before installation. Some applications (CyberChef offline HTML, GEF, Ghidra, SecLists) require manual installation or configuration; see their wiki pages. Do not run automatic installers from this repository; none are included. Keep a clean VM snapshot and test the utilities on synthetic local files before the competition.
