"""Tool profiles shared by the wiki, static advisor and local inventory.
Each row: name, executable (or distribution), group, cue, workflow, command, interpretation.
Commands are manual examples, never interpreted by the analyzer.
"""
TOOLS=[]
def add(group, rows):
    for line in rows.strip().splitlines():
        name, exe, cue, workflow, command, evidence = line.split('|')
        TOOLS.append(dict(name=name,exe=exe,group=group,cue=cue,workflow=workflow,command=command,evidence=evidence))
add('Development', r'''
Python 3|python3|Byte operations and repeatable scripts|Use a virtual environment; distinguish bytes from text, retain raw data and test a small example first.|python3 -m venv .venv|A reproducible script with explicit input, output and assertions is more useful than a screenshot.
pipx|pipx|Isolated command-line Python applications|Use pipx for CLI packages and a venv for importable libraries. Install ahead of time.|pipx list|Listed applications have separate environments; they are not necessarily importable in your venv.
GCC|gcc|C source or a small local test program|Compile your own minimal test source with debug symbols. Never build or execute unknown challenge source without reviewing it.|gcc -g -Wall -o demo demo.c|Compiler diagnostics and architecture reveal assumptions; inspect the resulting executable separately.
Make|make|Project with Makefile|Read all recipes before running make; recipes can execute arbitrary programs.|sed -n '1,160p' Makefile|Targets, variables and dependencies reveal how the project is built; dry-run is not a security sandbox.
Git|git|Source history or a supplied repository|Inspect commit history and differences in a local copy. Do not fetch or run hooks from an unknown repository.|git log --all --oneline --decorate|Commit messages and diffs can reveal deleted clues; inspect the actual objects before trusting them.
Java|java|JAR, Java bytecode or tooling runtime|Identify the installed runtime and inspect classes with javap or JADX; avoid running untrusted JARs.|java -version|Runtime availability is distinct from whether a class can be decompiled.
Node.js|node|JavaScript challenge or browser tooling|Read source and package scripts before executing anything. Use a disposable lab for untrusted code.|node --version|Version helps establish syntax and runtime compatibility; npm install can execute scripts.
Ruby|ruby|Ruby scripts or dependencies|Review source first and use a clean environment for your own code.|ruby --version|Version information identifies language compatibility; it does not validate supplied scripts.
''')
add('Binary exploitation', r'''
GDB|gdb|Local executable, crash or register trace|Start with static inspection. In an isolated lab use a debugger on a known toy program; disable auto-loaded scripts from supplied objects.|gdb -nx -nh -iex 'set auto-load off' ./demo|Registers, stack frames and disassembly show state at a breakpoint, not a proof of exploitability.
GDB multiarch|gdb-multiarch|Non-native ARM or MIPS ELF|Identify ELF machine and endianness first; use multiarch for disassembly and an isolated matching emulator when needed.|gdb-multiarch -nx -nh -iex 'set auto-load off' ./demo|Correct architecture is essential; loading symbols does not run the file.
GEF|gdb|GDB enhancement for lab debugging|Install from trusted upstream before the event; use its context display on your own demo. Keep unknown GDB init scripts disabled.|gdb --version|GEF is an optional extension, not a separate debugger; check installation manually inside trusted GDB.
Checksec|checksec|ELF hardening or mitigation question|Read the ELF headers and report enabled protections; do not infer a vulnerability solely from missing protections.|checksec --file=./artifact|RELRO, NX, PIE and canaries describe mitigations; versions differ in command syntax.
ROPgadget|ROPgadget|Static instruction-sequence inventory|Use only on a supplied lab binary; correlate sequences with disassembly and architecture.|ROPgadget --help|An inventory of instruction sequences is not a working chain; inspect the binary in context.
readelf|readelf|ELF executable or shared object|Inspect headers, segments, sections, symbols and dynamic dependencies without running the object.|readelf -h -l -S -s -d ./artifact|Machine, entry point and symbol names guide the next static step; stripped files may omit symbols.
objdump|objdump|Executable code or object file|Check architecture, then disassemble relevant sections and compare with raw bytes.|objdump -d ./artifact|Disassembly can mistake data for code; cross-check references and control flow.
strings|strings|Unknown binary or embedded readable clues|Scan ASCII and UTF-16 little-endian strings with offsets; review the bytes around interesting hits.|strings -a -n 4 -t x ./artifact|A token at an offset is a lead, not proof; confirm its source context.
strace|strace|System-call behavior of your own program|Only trace reviewed, trusted demo code in an isolated lab; tracing executes the target.|strace -f -o trace.log ./demo|System calls reveal files and processes, but do not capture every user-space operation.
ltrace|ltrace|Dynamic library call behavior|Use a trusted toy executable in an isolated lab; inspect static dependencies first.|ltrace -o calls.log ./demo|Library calls may be missing in static, optimized or unsupported binaries.
patchelf|patchelf|ELF interpreter or runtime library mismatch|Inspect the current interpreter and RPATH; change only a disposable copy if needed.|patchelf --print-interpreter ./artifact|The interpreter path helps explain loading failures; modifying ELF changes its checksum.
''')
add('Reverse engineering', r'''
Ghidra|ghidra|Native executable with unknown logic|Import into a fresh project, check language/compiler selection, run analysis, find strings and cross-references, then compare decompiler output with assembly.|ghidra|Decompiler pseudocode is approximate; verify constants, byte order and branch conditions.
Radare2|radare2|Interactive static binary analysis|Open read-only; inspect binary information, strings and functions without debugger mode or unknown scripts.|radare2 -q -c 'iI; iz; q' ./artifact|String addresses and binary metadata provide starting points for manual inspection.
Rizin|rizin|Static binary inspection|Use read-only mode and inspect information and strings; verify disassembly against architecture.|rizin -q -c 'iI; iz; q' ./artifact|Analysis is heuristic; function boundaries may be incorrect.
Cutter|cutter|GUI for Rizin analysis|Import in a clean project and use sections, strings, graph and decompiler; avoid running the target.|cutter|Compare the graph to raw instructions, particularly conditional branches.
JADX|jadx|APK, DEX or Java bytecode|Decompile a copy; inspect manifest, resources and search code for challenge-provided constants and validation logic.|jadx -d jadx-out ./artifact.apk|Decompiler output may be incomplete or misleading under obfuscation; inspect smali when needed.
Apktool|apktool|Android resources or smali|Decode an APK in an isolated working folder; inspect manifest and smali without installing the application.|apktool d ./artifact.apk -o apk-out|Resources and smali supplement JADX; never treat decoded code as trusted.
''')
add('Cryptography', r'''
SageMath|sage|Finite fields, modular arithmetic, polynomial systems|Translate the problem into exact integers or finite-field elements; test with toy parameters before applying to the challenge.|sage -c 'print(inverse_mod(7, 26))'|The output 15 verifies a modular inverse; field and ring choices matter.
CyberChef|cyberchef|Layered encodings, compression and byte conversions|Use the offline release; build a recipe step by step, inspect intermediate bytes, and save the recipe.|# Open the locally saved CyberChef HTML file.|Magic offers hypotheses, not a guaranteed solution; reproduce the final recipe.
''')
add('Web security', r'''
Burp Suite|burpsuite|Authorized challenge HTTP traffic|Use an isolated browser profile, restrict scope to the assigned challenge, inspect request and response history; do not enable automated scanning by default.|burpsuite|Compare headers, status, cookies and response body; separate observed behavior from assumptions.
Firefox ESR|firefox-esr|Web application, HTML or browser state|Open a dedicated profile, use Developer Tools Network, Storage and Sources; disable AI features as required.|firefox-esr --ProfileManager|Client-side source and network logs expose browser behavior, not necessarily server internals.
FFuf|ffuf|Authorized web lab enumeration|Read the task scope, wordlist size and rate limits; prepare a small lab-specific list and inspect help before deciding whether enumeration is permitted.|ffuf -h|Response size and status filters can hide valid results or include wildcard responses; verify manually.
Gobuster|gobuster|Authorized lab content discovery|Choose the appropriate mode, check scope and request limits, and inspect help before running against a permitted lab.|gobuster --help|Discovery output is a hypothesis; compare against known baseline responses.
SQLMap|sqlmap|Authorized SQL injection practice lab|Understand the supplied query and reproduce behavior manually in the lab first; never point automated scanners at competition infrastructure.|sqlmap --help|Tool findings need manual verification; no scans are launched by Workbench.
SecLists|seclists|Wordlists and test data for permitted labs|Locate installed data and select the smallest relevant list; inspect its contents and license before use.|ls /usr/share/seclists|Wordlists contain guesses, not answers; availability varies with installation.
''')
add('Networking', r'''
Nmap|nmap|Explicitly assigned service or network lab|Read the challenge scope and allowed scanning policy first; identify the supplied host and protocol without assuming broader network permission.|nmap --help|Service banners can be wrong; Workbench never scans hosts automatically.
Netcat|nc|Provided TCP service or your own loopback test|Review the protocol and use only a target explicitly authorized by the prompt; do not send unknown binary payloads.|nc -h|Netcat is a byte stream, not a protocol decoder; terminal line handling can change inputs.
Socat|socat|Local sockets or protocol bridging|Understand endpoint types, framing and direction before setting up a loopback-only experiment.|socat -V|A bridge changes transport, not application semantics; avoid exposing listeners to other networks.
curl|curl|HTTP headers and responses|For local evidence, inspect a saved response; use curl only with an explicitly assigned URL and avoid sending challenge data elsewhere.|curl --version|HTTP status, headers and body are separate observations; TLS errors should not be ignored by default.
wget|wget|Fetching permitted reference files|Download documentation before the event from trusted sources; verify checksums where supplied.|wget --version|Download success does not establish file authenticity.
OpenVPN|openvpn|Organizer-provided VPN configuration|Inspect the configuration for script hooks and routing changes; connect only using the organizer's instructions.|openvpn --version|Tunnel availability does not grant authorization to scan every routed address.
WireGuard|wg|Organizer-provided WireGuard tunnel|Inspect allowed IPs and route configuration; protect private keys and use organizer instructions.|wg --version|Peer handshake and routes indicate connectivity, not challenge scope.
''')
add('Forensics', r'''
Wireshark|wireshark|PCAP or PCAPNG capture|Open the capture offline; use Protocol Hierarchy, Conversations, display filters and Follow Stream; export objects to a new directory.|wireshark -r ./capture.pcapng|Packet numbers, directions and timestamps support findings; retransmissions and encryption complicate reconstruction.
TShark|tshark|Repeatable packet capture inspection|Read a capture with -r, disable name resolution, and extract selected fields rather than dumping live traffic.|tshark -n -r ./capture.pcapng -T fields -e frame.number -e _ws.col.Protocol -e data.data|Empty fields may indicate dissector handling or encrypted payloads; inspect the original frames.
tcpdump|tcpdump|Offline packet capture summary|Read capture files rather than live interfaces; disable name resolution and limit output.|tcpdump -nn -r ./capture.pcap -c 50|Shows packet summaries, not complete application reconstruction.
Binwalk|binwalk|Unknown blob, firmware or appended archive|Use signature scanning only first; compare reported offsets with a hex viewer. Avoid automatic extraction on untrusted inputs.|binwalk ./artifact|Signatures can be false positives; verify the container before extracting.
Foremost|foremost|Carving files from a disk image|Work on a copy and use a dedicated output directory in an isolated VM; compare carved headers and lengths.|foremost -i ./disk.img -o carved|Carved objects may be fragmented or truncated; retain offsets and original image.
ExifTool|exiftool|Image, document or media metadata|Read metadata with duplicate tags and group names; never write metadata to the original.|exiftool -a -G1 -s ./artifact|Metadata can be forged; cross-check tags and content.
fls|fls|Disk image filesystem and deleted entries|Identify partitions and sector offsets before listing a filesystem; use read-only image files.|fls -r ./disk.img|Inode numbers and deleted-entry markers guide targeted extraction; offset may be required.
icat|icat|Recover file by inode from disk image|Use an inode verified with fls and the same filesystem offset; redirect bytes to a new file.|# icat image inode > recovered.bin (replace verified inode and image)|Verify recovered size and checksum; deleted data may have been overwritten.
Autopsy|autopsy|Complex disk image case|Create a fresh case, add an image as evidence, review filesystem, timeline and keyword results without mounting writable.|autopsy|Automated ingest hits require corroboration with original evidence.
Volatility 3|vol|Memory image analysis|Identify the OS and image profile/symbol requirements, then select process, network or file plugins matching the image.|vol -h|Missing symbols or unsupported OS versions can cause incomplete results; do not equate absence with proof.
TestDisk|testdisk|Damaged partition table or filesystem|Use a copy or read-only image; inspect partition layout and avoid write/repair options on originals.|testdisk ./disk.img|Detected partitions are candidates; verify filesystem signatures and offsets.
pngcheck|pngcheck|Corrupt PNG or suspicious chunks|Validate structure and CRCs, then compare chunk offsets and bytes after IEND.|pngcheck -v ./artifact.png|CRC errors locate corruption; valid PNG structure does not rule out appended data or LSB clues.
FFmpeg|ffmpeg|Audio or video, hidden channels and frames|Use ffprobe first, inspect stream layout, then export selected frames or audio into a new directory using a disposable VM.|ffprobe -v error -show_format -show_streams ./artifact|Metadata and stream count identify alternate tracks; audio may need spectrogram analysis.
Tesseract|tesseract|Text visible in images or rendered screenshots|Run OCR on a copy; crop and rotate if needed, compare recognized text against image visually.|tesseract ./artifact.png stdout|OCR can confuse O/0 and I/l/1; never silently correct a flag.
SQLite3|sqlite3|SQLite database file|Open a copy read-only; list tables and schema, then inspect selected records; do not execute SQL from the artifact.|sqlite3 -readonly ./artifact.db '.schema'|WAL and deleted records may be absent from standard queries; preserve sidecar files.
xxd|xxd|Binary or hexadecimal representation|Display offsets and byte values; use reverse mode only for known hex format, writing to a new file.|xxd -g 1 -l 128 ./artifact|Offsets are byte positions, not character positions; check endian interpretation.
Hexedit|hexedit|Interactive byte-level inspection|Open a copy and use search/navigation; do not save changes to the evidence file.|hexedit ./artifact|Record offsets and original bytes before modifying a copy.
jq|jq|JSON logs or structured puzzle data|Validate JSON and select fields; quote expressions and never evaluate strings as shell code.|jq . ./artifact.json|Pretty-printing changes representation, not values; inspect nested escaped strings.
''')
add('Steganography', r'''
Steghide|steghide|JPEG, BMP, WAV or AU with possible embedded content|Check format support and use only a password supplied by the puzzle for manual extraction in a VM.|steghide --help|Failure may mean wrong format or password; a clean metadata scan does not rule out hidden content.
Stegseek|stegseek|Possible Steghide-format puzzle|Confirm the carrier and permitted candidate space; review the tool documentation and resource costs before using it manually.|stegseek --help|A password-search failure is not proof of no embedded content; Workbench does not run cracking tools.
zsteg|zsteg|PNG or BMP with hidden bit planes|Inspect bit order, channels and offsets; compare any reported printable token with original pixels.|zsteg ./artifact.png|Many bit-plane strings are random coincidences; retain exact extraction parameters.
OutGuess|outguess|JPEG steganography clue|Check that the file is a supported carrier and review documentation; use only supplied keys in an isolated lab.|outguess -h|Different steganographic formats are not interchangeable.
John the Ripper|john|Challenge-supplied password hash or toy archive|Identify hash format and use only the authorized practice data; inspect supported formats and avoid real credentials.|john --list=formats|A recovered candidate needs verification against the intended puzzle; no automatic password cracking.
Hashcat|hashcat|Challenge-supplied hash with defined candidate space|Identify the algorithm, constraints and hardware requirements; use local toy data for practice.|hashcat --help|Hash type and input format must match; benchmark results do not imply recovery.
''')
add('Administration', r'''
tmux|tmux|Long-running local tasks and separate terminals|Start a named session, split panes, keep logs and stop tasks when finished.|tmux new -s ctf|Detaching does not stop jobs; check active sessions and disk space.
''')

# Proposed library list: original exact list was not supplied.
LIBRARIES=[
('SymPy','sympy','Exact symbolic algebra, modular arithmetic','from sympy import factorint; print(factorint(8051))'),
('GMPY2','gmpy2','Fast large integer arithmetic','import gmpy2; print(gmpy2.invert(7, 26))'),
('PyCryptodome','pycryptodome','Cryptographic primitives; distinguish encoding, encryption and authentication','from Crypto.Hash import SHA256; print(SHA256.new(b"demo").hexdigest())'),
('Pwntools','pwntools','Packing, ELF parsing and local lab protocol helpers','from pwn import p32; print(p32(0x12345678).hex())'),
('Z3','z3-solver','Constraint solving with explicit integer or bit-vector widths','from z3 import Int, Solver; x=Int("x"); s=Solver(); s.add(x*2==14); print(s.check(), s.model())'),
('NumPy','numpy','Arrays, pixel planes and numeric transformations','import numpy as np; print(np.array([1,2,3], dtype=np.uint8)^1)'),
('Scapy','scapy','Offline packet parsing and protocol structure','from scapy.all import IP; print(IP(dst="127.0.0.1").summary())'),
('Unicorn','unicorn','CPU emulation for reviewed toy instructions','from unicorn import Uc, UC_ARCH_X86, UC_MODE_32; print(Uc(UC_ARCH_X86, UC_MODE_32))'),
('Capstone','capstone','Disassemble known instruction bytes','from capstone import Cs, CS_ARCH_X86, CS_MODE_64; print(list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(b"\\x90",0)))'),
('Keystone','keystone-engine','Assemble toy instructions for architecture study','from keystone import Ks, KS_ARCH_X86, KS_MODE_64; print(Ks(KS_ARCH_X86,KS_MODE_64).asm("nop"))'),
('ROPGadget','ROPGadget','Static instruction inventory; CLI companion','from importlib.metadata import version; print(version("ROPGadget"))'),
('pyelftools','pyelftools','Read ELF headers and sections','from elftools.elf.elffile import ELFFile; print(ELFFile)'),
('pefile','pefile','Inspect PE header and resource structures','import pefile; print(pefile.PE)'),
('Pillow','Pillow','Image pixels, channels and metadata','from PIL import Image; print(Image.new("RGB",(2,2)).size)'),
('OpenCV','opencv-python-headless','Image preprocessing and QR analysis','import cv2; print(cv2.__version__)'),
('pytesseract','pytesseract','Python wrapper for installed Tesseract OCR','import pytesseract; print(pytesseract.get_tesseract_version())'),
('cryptography','cryptography','Certificate parsing and authenticated cryptography','from cryptography.hazmat.primitives import hashes; print(hashes.SHA256().digest_size)'),
('requests','requests','HTTP client for explicitly assigned lab endpoints','import requests; print(requests.__version__)'),
('Beautiful Soup','beautifulsoup4','Parse saved HTML without executing JavaScript','from bs4 import BeautifulSoup; print(BeautifulSoup("<b>demo</b>","html.parser").get_text())'),
('lxml','lxml','Structured HTML/XML parsing; disable external entities','from lxml import etree; print(etree.fromstring(b"<x>demo</x>", parser=etree.XMLParser(resolve_entities=False,no_network=True)).text)'),
('PyYAML','PyYAML','Read YAML using safe_load only','import yaml; print(yaml.safe_load("x: 2"))'),
('dpkt','dpkt','Lightweight offline packet data parsing','import dpkt; print(dpkt.ethernet.Ethernet)'),
('python-magic','python-magic','libmagic file type hints','import magic; print(magic.from_buffer(b"hello"))'),
('oletools','oletools','Inspect Office compound documents and macro indicators','from oletools import olevba; print(olevba.VBA_Parser)'),
]
