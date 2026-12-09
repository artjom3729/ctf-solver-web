"""Edit this source, then run python build_wiki.py to regenerate the offline wiki."""
import json
from pathlib import Path
articles=[]
def article(id,category,title,cue,*blocks):
    articles.append(dict(id=id,category=category,title=title,cue=cue,blocks=list(blocks)))
def p(x):return {'p':x}
def h(x):return {'h':x}
def ls(*x):return {'list':list(x)}
def c(x,lang='TERMINAL'):return {'code':x.strip(),'lang':lang}
def t(*rows):return {'table':[list(r) for r in rows]}
def links(*x):return {'links':list(x)}

article('triage','00 / START HERE','Competition triage: the first five minutes','Use when: any new challenge, especially when you have no idea where to start.',
p('Capture the Flag (CTF) tasks are puzzles with a submission token. Your goal is not to compromise everything; it is to identify the intended weakness or hidden evidence and recover the exact token. Category labels are clues, not rules. A network capture may contain a ZIP, which may contain a cipher.'),
h('Decision tree'),t(('What you receive','First action','Next question'),('Unknown file','File analyzer; file; xxd; strings','Known container? Embedded content?'),('Text / ciphertext','Text decoder; inspect alphabet and length','Encoding, cipher, hash, or compression?'),('Image / audio','Metadata, EOF, channels, spectrogram','Is information hidden visually or in samples?'),('PCAP / PCAPNG','Wireshark protocol hierarchy and streams','Which conversation contains the relevant data?'),('Executable / source','Identify architecture; strings; static review','What checks the expected input?'),('Website / provided URL','Read task and inspect browser devtools','What is client-side vs server-side?'),('Remote challenge service','Read protocol instructions; supplied binary/source','How are input, output and constraints defined?'),('Public clue / coordinates','Search terms, reverse image, map','What evidence independently corroborates the answer?'),('Numbers / equations','Identify number representations and modular relations','Is there a small search space or structural weakness?')),
h('A disciplined workflow'),ls('Read the entire prompt and copy the flag format exactly, including case and punctuation. Preserve original bytes.','Start with cheap observations: size, signature, strings, visible source, metadata. Record what you actually observe.','Form one hypothesis, test it with the smallest reproducible command, and record the result. If it fails, do not claim the hypothesis is true.','If the first idea fails, use a different tool or category. Time-box a difficult task and return later.','A decoder output is only a candidate. Reproduce the transformation, verify its context and avoid blind submission of hundreds of guesses.'),
c('''mkdir -p ~/ctf/challenge
cd ~/ctf/challenge
# Put the provided artifact here, then preserve its checksum.
sha256sum artifact
file artifact
xxd -l 128 artifact
strings -a -n 6 artifact | head -80'''),
p('Stay inside the event scope: use only explicitly provided systems, challenge data and permitted tools. Avoid attacking event infrastructure, other teams, or unrelated third-party services. Check whether offline tools and external resources are allowed under the current competition rules.'),
links(('picoCTF Primer','https://primer.picoctf.org/'),('CTF Field Guide','https://trailofbits.github.io/ctf/')))

article('linux','00 / START HERE','Linux and shell essentials','Use when: tools, paths, pipes, filtering and byte-level operations feel unfamiliar.',
p('The shell connects small programs. A pipe sends stdout to the next program; redirection saves it. Quote paths and patterns, keep original files unchanged, and do not run commands copied from untrusted artifacts.'),
t(('Command','Purpose'),('pwd / ls -lah','Current directory; list files including hidden ones'),('find . -type f','List files recursively'),('grep -a -n -i PATTERN file','Search binary/text as text; line numbers, case insensitive'),('xxd -g 1 -l 128 file','Hex dump of first 128 bytes'),('strings -a -n 6 file','Printable strings of at least six bytes'),('wc -c file','File size in bytes'),('sort | uniq -c','Count repeated lines after sorting'),('cut / awk / sed','Extract columns and transform lines'),('sha256sum file','Fingerprint file content'),('man COMMAND / COMMAND --help','Read tool documentation')),
c('''# Replace flag with the expected prefix, and quote it.
strings -a artifact | grep -iF 'flag{'
find . -type f -print
xxd -p artifact | tr -d '\\n' > artifact.hex
xxd -r -p artifact.hex > rebuilt.bin
cmp artifact rebuilt.bin
# Never use sudo merely because a command fails.'''),
h('Python byte handling'),p('In Python, str represents text and bytes represents raw data. Most CTF file operations require bytes. Decode only once you know or suspect the representation.'),c('''from pathlib import Path
b = Path("artifact").read_bytes()
print(len(b), b[:32].hex())
print(b.decode("utf-8", errors="replace"))
Path("copy.bin").write_bytes(b)''','PYTHON'))

article('flags','00 / START HERE','Flags, validation and reproducible notes','Use when: a flag seems plausible but you are unsure which candidate to submit.',
p('A flag format is a pattern, not a proof. Strings may contain decoys, code examples, random braces, or unfinished tokens. Preserve exact capitalization, underscores, whitespace and braces; do not silently fix apparent typos.'),
c('''import re
from pathlib import Path
b = Path("artifact").read_bytes()
prefix = b"flag{"  # replace with the competition prefix
for m in re.finditer(re.escape(prefix) + rb"[^{}\\r\\n\\x00]{1,200}\\}", b):
    print(m.start(), m.group())''','PYTHON'),
h('Notebook template'),c('''Challenge:
Category and points:
Prompt / supplied data:
Expected flag prefix:
Artifact checksum:
Observations (verified):
Hypothesis:
Command or script:
Actual output:
Candidate flag and evidence:
Next action:''','NOTES'),p('If a candidate is rejected, check spelling and source context first. Do not repeatedly submit random outputs. Record failed approaches to avoid repeating work.'))

article('encoding','01 / CRYPTO & TEXT','Recognize encodings by their alphabet','Use when: suspicious printable characters, padding, numbers or repeated symbols.',
p('Encoding changes representation without a secret key. Encryption requires a key; hashing maps data to a fixed-size digest and is not generally invertible. Compression reduces redundancy and is usually binary. Decode in the right order rather than assuming every string is Base64.'),
t(('Appearance','Candidate','Recognition clue'),('aGVsbG8=','Base64','A–Z a–z 0–9 + /, optional = padding'),('aGVsbG8_','Base64url','- and _ replace + and /'),('NBSWY3DP','Base32','A–Z and 2–7, optional padding'),('68656c6c6f','Hex','Pairs of hex characters'),('104 101 108 108 111','Decimal ASCII','Integers in byte range'),('150 145 154 154 157','Octal ASCII','Only digits 0–7'),('01101000 01100101','Binary','7- or 8-bit groups'),('%68%65%6C%6C%6F','URL encoding','Percent followed by two hex digits'),('&#104; or &lt;','HTML entities','Ampersand and semicolon'),('.... . .-.. .-.. ---','Morse','Dots and dashes separated by spaces'),('8 5 12 12 15','A1Z26','Numbers 1–26'),('AAAAA AABAA','Bacon','Two symbols in groups of five'),('<~BOu!rDZ~>','Ascii85','Large printable alphabet, optional delimiters')),
h('Quick reproducible decodes'),c('''import base64, urllib.parse, html
print(base64.b64decode("aGVsbG8="))
print(bytes.fromhex("68656c6c6f"))
print(bytes([104,101,108,108,111]))
print(urllib.parse.unquote("%68%65%6c%6c%6f"))
print(html.unescape("&#104;&#101;&#108;&#108;&#111;"))''','PYTHON'),
p('If the first output is another encoded-looking token, repeat. If it starts with magic bytes such as PK or 1f 8b, treat the output as a binary file, not broken text. The text decoder tries multiple variants and recursively explores plausible outputs.'),links(('CyberChef source and offline release','https://github.com/gchq/CyberChef'),('Python base64 documentation','https://docs.python.org/3/library/base64.html')))

article('classical','01 / CRYPTO & TEXT','Classical substitution and transposition','Use when: letters remain letters, word lengths remain recognizable, or the prompt mentions Rome, rails, mirrors or keys.',
p('Caesar shifts every alphabetic character by a fixed offset. Try all 26 including the unchanged input. ROT13 is its own inverse. Atbash mirrors the alphabet. Affine maps x to ax+b modulo 26; a must be coprime to 26. Vigenère repeats a key, applying different shifts. Transposition changes positions without changing character counts.'),
c('''s = "khoor zruog"
for k in range(26):
    print(k, "".join(chr((ord(ch)-97+k)%26+97)
          if "a" <= ch <= "z" else ch for ch in s))''','PYTHON'),
h('How to choose'),ls('Same spaces and repeated letters, but unreadable: try Caesar, Atbash, affine, then monoalphabetic substitution. Frequency of e/t/a/o/i/n can help on longer English samples.','Letters have plausible frequencies but wrong positions: try reverse, rail fence, columnar transposition, and reading rectangular grids in alternate directions.','Repeating patterns and a key hint: try Vigenère. Key length estimates from repeated trigrams or index of coincidence need enough ciphertext.','Short messages defeat frequency analysis. Use prompt clues, known prefix, word patterns and independent verification.'),
c('''from collections import Counter
s = "YOUR CIPHERTEXT"
print(Counter(c.upper() for c in s if c.isalpha()).most_common())''','PYTHON'),p('Workbench exhausts Caesar offsets, common rail counts and natural column widths; Deep adds nontrivial affine pairs. General substitution and arbitrary column permutations are not exhausted.'))

article('xor','01 / CRYPTO & TEXT','XOR and bytewise puzzles','Use when: binary gibberish, small keys, known flag prefix, or repeated XOR in source code.',
p('XOR is reversible: (p XOR k) XOR k = p. A single-byte key has exactly 256 values, so testing all is practical for short inputs. Repeating-key XOR repeats a byte sequence; short known plaintext can expose a repeating pattern.'),c('''from pathlib import Path
b = Path("artifact").read_bytes()
prefix = b"flag{"
for k in range(256):
    out = bytes(x ^ k for x in b)
    if prefix in out:
        print(hex(k), out[:200])''','PYTHON'),
h('Known-key example'),c('''b = bytes.fromhex("070902070c")
key = b"key"
print(bytes(x ^ key[i % len(key)] for i,x in enumerate(b)))''','PYTHON'),
p('A guessed prefix only provides bytes of a potential key, not verification that the key is correct. If the ciphertext does not begin with the prefix, its position matters. For an unknown longer key, look at periodicity and score plausible plaintext; many different keys are consistent with a short crib. Modern encryption with a secure key is not a single-byte XOR puzzle.'))

article('hashes','01 / CRYPTO & TEXT','Hashes, checksums and candidate verification','Use when: fixed-length hex, digest, checksum or a challenge-provided password candidate list.',
p('A hash is a one-way fingerprint; decoding a hex digest only produces digest bytes. Common hex lengths: MD5 32, SHA-1 40, SHA-256 64, SHA-384 96, SHA-512 128. Length alone does not identify a hash. Salt and iteration parameters matter.'),c('''import hashlib
print(hashlib.sha256(b"hello").hexdigest())
# Compare a digest to known, challenge-provided candidates.
target = hashlib.sha256(b"hello").hexdigest()
for candidate in [b"world", b"hello", b"test"]:
    if hashlib.sha256(candidate).hexdigest() == target:
        print("match:", candidate)''','PYTHON'),
p('If the challenge provides a small candidate space, enumerate it and compare exact digests. Account passwords, leaked credentials and unrelated hashes are out of scope. A checksum like CRC32 detects accidental changes but does not provide cryptographic authentication.'),
links(('Python hashlib','https://docs.python.org/3/library/hashlib.html')))

article('rsa','01 / CRYPTO & TEXT','RSA and modular arithmetic','Use when: n, e, c, p, q, d or modular exponentiation appear in a challenge.',
p('RSA works with integers modulo n=pq. Public exponent e and modulus n encrypt m as c=m^e mod n. If both prime factors are known in a toy textbook exercise, compute φ(n)=(p−1)(q−1), find d=e⁻¹ mod φ(n), and recover m=c^d mod n. Real RSA uses padding and sufficiently large primes; simple textbook math does not break it.'),c('''p, q, e = 61, 53, 17  # deliberately tiny toy example
n = p*q
phi = (p-1)*(q-1)
d = pow(e, -1, phi)
m = 65
cipher = pow(m, e, n)
plain = pow(cipher, d, n)
print(n, cipher, plain, plain.to_bytes((plain.bit_length()+7)//8,"big"))''','PYTHON'),
h('Recognition cues'),ls('Tiny n: factorization may be feasible with arithmetic or a local symbolic tool. Large well-generated n is not generally factorable in contest time.','Shared prime between two toy moduli: gcd(n1,n2) is informative.','Small e and no padding: if m^e<n, the ciphertext may be an ordinary integer power. Verify exact integer root; do not use floating-point rounding for large integers.','Public key files: inspect format with openssl pkey -pubin -in key.pem -text -noout.','Keep byte order, padding and integer length in mind; leading zero bytes can be significant.'),
c('''from math import gcd
print(gcd(61*53,61*47))
# modular inverse, available in modern Python
print(pow(17,-1,3120))''','PYTHON'),links(('Cryptohack learning challenges','https://cryptohack.org/'),('Python modular pow','https://docs.python.org/3/library/functions.html#pow')))

article('modern-crypto','01 / CRYPTO & TEXT','AES, block modes, randomness and keys','Use when: IV, nonce, tag, AES, CBC, CTR, ECB or random-number generation are mentioned.',
p('Modern ciphers are not deciphered by trying encodings. Look for an intended construction flaw, disclosed key, predictable input, or deliberately simplified toy implementation. Read the supplied source and track exact byte lengths. AES has a 16-byte block size and common key sizes of 16, 24 or 32 bytes.'),
t(('Term','What to inspect'),('ECB','Equal plaintext blocks under the same key give equal ciphertext blocks; repeated ciphertext can reveal repeated structure.'),('CBC','IV, block alignment, padding and authentication; encryption is not integrity.'),('CTR / stream cipher','Nonce and counter reuse under the same key can reuse a keystream.'),('GCM / AEAD','Key, nonce, associated data and authentication tag all matter.'),('PRNG','Is the generator cryptographic? Is a seed explicitly provided or constrained by puzzle clues?'),('KDF','Salt, iteration/work factor and algorithm; a password is not always an AES key.')),
c('''from collections import Counter
# Toy example, not AES decryption: inspect repeated 16-byte blocks.
b = b"A"*16 + b"B"*16 + b"A"*16
blocks = [b[i:i+16] for i in range(0,len(b),16)]
print(Counter(blocks))''','PYTHON'),p('Use a maintained cryptographic library for known-key decryption and validate authentication where applicable. Do not assume that a printable result means the key is correct. Workbench does not brute-force modern encryption keys.'),links(('Cryptography library documentation','https://cryptography.io/en/latest/')))

article('file-magic','02 / FORENSICS','Unknown files, signatures and entropy','Use when: file extension is missing or misleading.',
p('A filename is a claim; bytes are evidence. Many formats begin with a fixed signature. Workbench reports recognized signatures, hashes, entropy, printable ratio and header bytes. A high entropy score can also mean compression or random data, not necessarily encryption.'),
t(('Hex / text signature','Likely format'),('89 50 4e 47 0d 0a 1a 0a','PNG'),('ff d8 ff','JPEG'),('47 49 46 38','GIF'),('50 4b 03 04','ZIP / Office / APK / JAR'),('1f 8b 08','Gzip'),('42 5a 68','Bzip2'),('fd 37 7a 58 5a 00','XZ'),('25 50 44 46 2d','PDF'),('7f 45 4c 46','ELF'),('4d 5a','PE / DOS'),('52 49 46 46','RIFF (WAV/AVI etc.)'),('53 51 4c 69 74 65','SQLite'),('0a 0d 0d 0a','PCAPNG')),
c('''file artifact
xxd -g1 -l 128 artifact
strings -a -n 5 artifact | head -100
strings -a -e l artifact | head -100
# Search for literal signatures in the dump or use binwalk for offsets.
binwalk artifact'''),
p('If a header appears at a nonzero offset, there may be an embedded file, but signatures can occur by chance. Carve a copy and validate by parsing. A malformed magic header may be deliberate; compare fields with a known-good minimal file.'))

article('carving','02 / FORENSICS','Carving, appended files and nested containers','Use when: binwalk reports embedded offsets, files appear larger than expected, or image/document has extra data.',
c('''# Inspect bytes around a suspected decimal offset 1024.
xxd -s 1024 -l 80 artifact
# Carve from byte 1024 to EOF, keeping original untouched.
dd if=artifact of=carved.bin bs=1 skip=1024 status=none
file carved.bin
# If known length is 200 bytes, add count=200.'''),
p('PNG ends at an IEND chunk; JPEG has an EOI marker. Data after these boundaries may be a second artifact. ZIP has a directory near its end; Office Open XML, JAR and APK are ZIP containers with meaningful paths. Inspect archive listings before opening entries. Never execute embedded binaries or macros.'),
h('Safe container workflow'),c('''unzip -l artifact.zip
7z l artifact.7z
tar -tf artifact.tar
# Print a known small member without extracting to a path.
unzip -p artifact.zip path/to/member.txt | head -c 8192'''),p('Archive names can contain traversal paths or symlinks, and small archives can decompress into huge data. Workbench reads selected ZIP/TAR members in memory and limits expansion; it does not write member paths to disk. RAR, 7z and unusual ZIP encryption require a dedicated tool.'))

article('metadata','02 / FORENSICS','Metadata, documents and SQLite','Use when: photographs, PDFs, Office files, emails, database files or timestamps.',
c('''exiftool artifact.jpg
pdfinfo artifact.pdf
pdftotext -layout artifact.pdf output.txt
unzip -l artifact.docx
unzip -p artifact.docx word/document.xml | head -c 8192
sqlite3 -readonly artifact.db '.tables'
sqlite3 -readonly artifact.db '.schema' '''),
p('Metadata may contain author, camera, description, comments, timestamps, GPS or custom fields. EXIF data is editable, so treat it as a lead. PDFs can have visible text, compressed streams, embedded files or scanned images. OCR a screenshot only when ordinary text extraction fails. Office documents may have comments, hidden sheets, shared strings, or revisions; inspect XML as data, not macros.'),
h('SQLite and structured logs'),c('''# Run these in an SQLite shell opened read-only.
.tables
.schema
SELECT name FROM sqlite_master WHERE type='table';
-- Inspect a known table after reading its schema.
-- SELECT * FROM messages LIMIT 20;''','SQL / SQLITE SHELL'),p('Database WAL and journal files can be relevant. Preserve them with the main file. For timelines, normalize timestamps to a single timezone and distinguish creation, modification and event time.'))

article('images','02 / FORENSICS','Image steganography: PNG, JPEG, BMP','Use when: an image looks ordinary but its size, metadata, color channels or edges are suspicious.',
p('Start with metadata and the format structure. Then inspect individual RGB/alpha channels, palette indexes, low bit planes, appended content, contrast and image dimensions. A QR code may be hidden in a channel or recovered by rotation. JPEG is lossy, so pixel LSBs are not generally preserved through JPEG compression.'),c('''file image.png
exiftool image.png
pngcheck -v image.png
binwalk image.png
# If installed: test common PNG/BMP bit-plane layouts.
zsteg -a image.png'''),
h('Read a bit plane in Python (requires Pillow)'),c('''from PIL import Image
im = Image.open("image.png").convert("RGB")
# Red channel LSB visualized as black or white.
r = im.getchannel("R")
r.point(lambda x: (x & 1)*255).save("red-lsb.png")''','PYTHON'),p('Workbench supports non-interlaced 8-bit PNG with basic filters, text chunks, appended bytes, channel/interleaved LSB and MSB/LSB bit packing; deep mode also checks the next bit. Indexed PNG uses indexes rather than decoded palette colors. It does not cover every pixel traversal, JPEG DCT methods, arbitrary stego keys or visual recognition. Inspect a copy in an offline image editor.'))

article('audio','02 / FORENSICS','Audio, spectrograms and WAV samples','Use when: audio contains tones, odd silences, noise, or a spoken clue.',
p('Listen at a comfortable volume and inspect waveform, channel differences and the spectrogram. Slow or reverse a copy if the clue suggests it. A spectrogram visualizes frequency over time, and may reveal text or recognizable patterns. DTMF, Morse, SSTV and FSK are different signal families; identify the signal before decoding.'),c('''file recording.wav
exiftool recording.wav
ffprobe -hide_banner recording.wav
# If SoX is installed:
sox recording.wav -n spectrogram -o spectrum.png
sox recording.wav reversed.wav reverse'''),p('In Audacity, switch the track display to Spectrogram, adjust the frequency range and window size, and inspect left/right channels independently. Workbench reads PCM WAV sample low bits, but does not automatically decode spectrogram images, radio modulations or speech.'),links(('Audacity manual','https://manual.audacityteam.org/')))

article('pcap','02 / FORENSICS','Network captures and Wireshark','Use when: .pcap, .pcapng, HTTP traffic, DNS queries or stream fragments.',
p('A packet capture is a recorded conversation. Start with Protocol Hierarchy, Conversations, Endpoints and the task time range. Then isolate interesting traffic. Follow TCP or UDP Stream; use Export Objects for supported protocols. Do not confuse capture filters (during recording) with display filters (on existing traffic).'),
t(('Wireshark display filter','Purpose'),('http','HTTP traffic'),('dns','DNS messages'),('dns.qry.name','Packets with a DNS question name'),('tcp.stream == 0','One TCP stream (change index)'),('ip.addr == 192.0.2.1','Example documentation IP'),('tcp contains "flag"','Packet-level substring; may miss split content'),('icmp','ICMP messages'),('frame contains "flag"','Raw frame substring')),
c('''tshark -r capture.pcapng -q -z io,phs
tshark -r capture.pcapng -q -z conv,tcp
tshark -r capture.pcapng -Y dns -T fields -e dns.qry.name
tshark -r capture.pcapng -q -z follow,tcp,ascii,0'''),p('For encoded DNS labels, examine ordering, repeated suffixes and label alphabets. HTTP chunking, compression and TCP segmentation complicate extraction. TLS plaintext generally needs session keys or other challenge-provided evidence. Workbench includes a limited classic-PCAP IPv4 payload extractor, not a full network stack; use Wireshark for PCAPNG, IPv6 and robust reassembly.'),links(('Wireshark user guide','https://www.wireshark.org/docs/wsug_html_chunked/'),('Wireshark manual','https://www.wireshark.org/docs/man-pages/wireshark.html')))

article('disks','02 / FORENSICS','Disk images, deleted files and memory','Use when: .dd, .img, .E01, filesystem, memory dump, deleted file or timeline.',
p('A disk image contains raw sectors or a forensic container. Identify the container, partition layout, filesystem and sector size before extracting. Never mount an untrusted image writable, and do not boot it. Sleuth Kit supports offline inspection of common filesystems; Volatility 3 inspects supported memory images with appropriate symbols.'),c('''file disk.img
mmls disk.img
# Example only: replace 2048 with the actual partition start sector.
fsstat -o 2048 disk.img
fls -r -o 2048 disk.img
# Replace 123 with the inode shown by fls.
icat -o 2048 disk.img 123 > recovered.bin
file recovered.bin'''),p('Deleted directory entries may still point to data if sectors were not overwritten. Search unallocated space and slack only when relevant. For memory dumps, establish OS and symbol support first; process lists, command lines and open handles can guide investigation. Use dedicated tools in an isolated VM.'),links(('The Sleuth Kit','https://www.sleuthkit.org/sleuthkit/'),('Volatility 3 documentation','https://volatility3.readthedocs.io/')))

article('web-basics','03 / WEB','Web fundamentals and challenge reconnaissance','Use when: the prompt supplies a website, frontend, API or source archive.',
p('HTTP is a request/response protocol. Understand method, URL, headers, body, status code and cookies. Browser UI is not a security boundary: server-side validation and authorization are essential. In an authorized lab, inspect exactly what the application sends and receives before guessing vulnerabilities.'),
ls('Read the HTML source, comments and linked scripts. In DevTools use Network to observe your own normal requests, then inspect response headers and bodies.','Look at Storage for challenge-provided cookies and local/session storage. Decode representations locally; do not assume decoded values are authenticated.','If source is provided, locate route definitions, database operations, templates, upload handlers and authorization checks. Trace data from input to output.','Use Burp Suite Repeater for manual, scoped comparisons of your own lab requests. Keep requests low-volume, and do not target the scoreboard or event infrastructure.'),
c('''# Local example only. Start a toy server in an empty directory:
python -m http.server 8000 --bind 127.0.0.1
# In another terminal:
curl -i http://127.0.0.1:8000/
curl -I http://127.0.0.1:8000/'''),
t(('Status','Meaning'),('200','Successful response'),('301/302','Redirect'),('400','Malformed or invalid input'),('401','Authentication required / failed'),('403','Forbidden'),('404','Not found'),('500','Server error; not by itself proof of a vulnerability')),
links(('PortSwigger Web Security Academy (isolated labs)','https://portswigger.net/web-security'),('MDN HTTP overview','https://developer.mozilla.org/en-US/docs/Web/HTTP/Overview')))

article('web-classes','03 / WEB','Web vulnerability recognition guide','Use when: unusual database errors, reflected input, access checks, templates or file paths.',
t(('Class','Recognition cue','What to examine in provided source / lab'),('SQL injection','Database query constructed from input','Are values bound as parameters, or concatenated into SQL?'),('XSS','Input appears in HTML or script context','Output context, escaping, content security policy, safe DOM APIs'),('IDOR / broken access control','Object identifier controls displayed resource','Server checks object ownership and role on every access?'),('Path traversal / file inclusion','Input becomes a filesystem path','Canonicalization, fixed base directory and path allowlist'),('Server-side template injection','User-controlled data becomes template source','Template rendering context; data vs executable template'),('Command injection','Input passed to an OS command','Shell invocation vs argument array; validated data boundaries'),('SSRF','Server fetches a user-controlled URL','URL allowlist, resolved addresses, redirects and network boundaries'),('CSRF','Browser automatically sends ambient credentials','State-changing requests, CSRF token, SameSite and Origin checks'),('Unsafe deserialization','Untrusted serialized data is loaded as objects','Parser type, allowed types and side effects'),('File upload','Uploaded data served or parsed by server','Content validation, storage isolation, filenames and execution policy')),
h('Toy SQL comparison'),c('''# Safe pattern for a local SQLite query (values are separate from SQL).
import sqlite3
con = sqlite3.connect(":memory:")
con.execute("CREATE TABLE notes (id INTEGER, body TEXT)")
con.execute("INSERT INTO notes VALUES (?, ?)", (1, "hello"))
print(con.execute("SELECT body FROM notes WHERE id = ?", (1,)).fetchall())''','PYTHON'),p('These cues are starting points, not proof of exploitability. Use the supplied challenge and its documented scope to verify your hypothesis, not unrelated systems. The decoder does not automate web exploitation.'),links(('OWASP Top 10','https://owasp.org/www-project-top-ten/'),('Web Security Academy topic index','https://portswigger.net/web-security/all-topics')))

article('web-tokens','03 / WEB','Cookies, JWTs, APIs and authorization','Use when: token, session, JSON, base64url, API endpoints, roles or identifiers.',
p('Session cookies often contain an opaque identifier. JWTs normally have three dot-separated base64url segments: header, payload and signature. Decoding the first two is not signature verification. An application must validate signature, algorithm, issuer, audience, expiration and authorization as appropriate.'),c('''import base64, json
# A synthetic, unsigned illustrative token; not an authentication credential.
parts = ["eyJhbGciOiJub25lIn0", "eyJyb2xlIjoidXNlciJ9", ""]
for part in parts[:2]:
    print(json.loads(base64.urlsafe_b64decode(part + "="*(-len(part)%4))))''','PYTHON'),p('Use your own lab session only. Inspect whether provided API routes distinguish authentication (who are you?) from authorization (may you access this object?). Client-side role fields are not authoritative. Read status codes and compare server responses rather than assuming a changed client value affects server state.'))

article('reverse','04 / REVERSE ENGINEERING','Static analysis: ELF, PE, and Ghidra','Use when: executable, library, crackme, assembly or password checker.',
p('Do not execute an unfamiliar binary on your host. Start with static analysis in the competition VM. Identify platform, architecture, endianness and file type. Search strings, imported functions and cross-references; then reconstruct the input validation logic.'),c('''file challenge
sha256sum challenge
strings -a -n 5 challenge | head -100
readelf -h challenge
readelf -s challenge | head -60
objdump -d challenge | head -100'''),
h('Ghidra workflow'),ls('Create a local non-shared project and import a copy. Accept the detected processor only if consistent with file output.','Run analysis, inspect Symbol Tree and Functions, then locate main or the entry point. In a stripped binary start at entry and follow calls.','Search strings such as success/failure messages and use cross-references to find the validator.','Rename variables and functions, annotate types, and follow data flow in both Listing and Decompiler. Decompilation is an approximation.','Translate deterministic input checks into a small Python model. Verify the result against the reconstructed conditions before executing anything.'),
p('Common checks include byte-wise XOR, additive offsets, reverse order, array lookups, integer sums and cryptographic digests. Watch signedness, integer width, overflow and endianness.'),links(('Ghidra official project','https://github.com/NationalSecurityAgency/ghidra')))

article('assembly','04 / REVERSE ENGINEERING','Assembly, registers and debugger basics','Use when: assembly instructions, registers, stack frames, breakpoints or branches.',
t(('x86-64 concept','Meaning'),('RIP','Instruction pointer'),('RSP / RBP','Stack pointer / often frame pointer'),('RAX','Often return value'),('RDI RSI RDX RCX R8 R9','First integer/pointer arguments in SysV AMD64 calling convention'),('mov','Copy data'),('lea','Compute effective address'),('cmp / test','Set condition flags'),('je / jne','Conditional branches'),('call / ret','Call and return'),('xor eax,eax','Set EAX to zero, also clears upper RAX bits')),
p('Calling conventions differ across operating systems and architectures. On Linux x86-64 the first six integer/pointer arguments usually follow SysV AMD64; Windows x64 differs. Debug only a known safe toy program or in an isolated disposable VM.'),
c('''# Build your own harmless local toy and inspect it:
printf '%s\\n' 'int main(void){return 7;}' > toy.c
gcc -g -O0 -o toy toy.c
gdb -q ./toy
# Inside GDB:
break main
run
disassemble main
info registers
x/8gx $rsp
si
quit'''),p('A breakpoint stops before an instruction; si steps one instruction, ni steps over a call. x/NFMT ADDRESS examines memory. Use the decompiler to form a hypothesis and debugger state to check it.'),links(('GDB manual','https://sourceware.org/gdb/current/onlinedocs/gdb.html')))

article('rev-python','04 / REVERSE ENGINEERING','Python, JavaScript, Java and APK challenges','Use when: .pyc, minified JavaScript, JAR, APK, bytecode, obfuscation.',
p('Managed and interpreted languages often retain more high-level structure than native executables. Read source, constants, arrays and transformations before trying to run a program. Untrusted Python pickle, JavaScript eval, shell scripts and macros can execute arbitrary code; never deserialize or evaluate them merely to inspect.'),
c('''# Inspect ZIP-like containers without executing them.
unzip -l challenge.jar
unzip -l challenge.apk
# If installed, decompile Android code to a separate directory.
jadx -d decoded-apk challenge.apk
# Inspect a compiled Java class from a trusted toy build.
javap -c -p Toy.class'''),
p('For Python bytecode, match the Python version: .pyc headers and opcodes change. For JavaScript, use browser pretty-print or an offline formatter; identify string tables and base transformations. For Android, check AndroidManifest.xml, resources, assets and native libraries. Treat generated decompilation as evidence, not guaranteed original source.'),
links(('JADX project','https://github.com/skylot/jadx'),('Python dis module','https://docs.python.org/3/library/dis.html')))

article('pwn','05 / BINARY EXPLOITATION','Pwn concepts, memory safety and mitigations','Use when: C source, ELF, crashing process, stack, heap, provided service or memory corruption.',
p('Binary exploitation tasks study what happens when machine-level memory or control-flow assumptions fail. Read source and understand the intended protocol first. Determine architecture, input boundaries, sizes, data types, and which mitigation mechanisms are active. A crash alone does not establish a controllable vulnerability.'),
t(('Concept','What it means'),('Stack buffer overflow','Write beyond a local array boundary; nearby data may change.'),('Format string bug','Untrusted text used as a format string rather than a data argument.'),('Use-after-free','A reference remains after its allocation was released.'),('Integer overflow','Arithmetic wraps or fails to represent a value, affecting bounds.'),('NX','Non-executable memory prevents execution from designated data pages.'),('ASLR / PIE','Address randomization / position-independent executable.'),('Stack canary','Sentinel designed to detect some stack corruption.'),('RELRO','Hardens relocation-related memory, depending on configuration.')),
c('''file challenge
# If installed:
checksec --file=challenge
readelf -W -l challenge
readelf -W -d challenge
# Read any supplied C source with line numbers:
nl -ba challenge.c | head -120'''),
h('Local toy safety check'),c('''# Compile your own source using sanitizers to understand memory errors.
gcc -g -O1 -fsanitize=address,undefined -o toy toy.c
./toy'''),p('Use a disposable local lab for dynamic analysis. Examine how the challenge reads and validates input, where values are stored, and the precise condition for success. When a remote challenge is explicitly assigned, do not transfer methods to systems outside the stated scope. Workbench analyzes strings and bytes; it does not generate exploits or attack remote services.'),links(('picoCTF Primer','https://primer.picoctf.org/'),('CTF Field Guide','https://trailofbits.github.io/ctf/')))

article('protocol','05 / BINARY EXPLOITATION','Remote challenge protocols and automation','Use when: a provided interactive challenge expects multiple rounds, numeric answers or a specific line format.',
p('Many CTF services are simply interactive puzzles. Read the prompt format, separators, encoding, and newline expectations. Write a local parser for a saved transcript before connecting. For approved services only, follow the event connection instructions; avoid aggressive loops or flooding.'),
c('''# Local example: communicate with your own toy process.
import subprocess, sys
p = subprocess.run([sys.executable,"-c","print(input()[::-1])"],
                   input="hello\\n",text=True,capture_output=True,timeout=2)
print(p.stdout)''','PYTHON'),
p('For binary data use bytes rather than text, with explicit endian packing using struct. TCP is a stream: one recv is not guaranteed to return a whole message. Set timeouts, parse delimiters, and treat responses as untrusted.'),c('''import struct
print(struct.pack("<I",0x12345678).hex())
print(struct.unpack("<I",bytes.fromhex("78563412")))''','PYTHON'),links(('pwntools documentation (local and authorized labs)','https://docs.pwntools.com/')))

article('osint','06 / OSINT & MISC','OSINT and geolocation','Use when: landmarks, a photo, coordinates, a public organization or historical clue.',
p('Open-source intelligence means working with public information and supplied clues. Stay within event rules and protect private individuals. Do not contact strangers, access accounts, or infer sensitive private locations. Focus on public landmarks, public records and challenge-authored identities.'),
ls('Extract visible text, road signs, language, architecture, public transport, terrain and shadows. Note which features are reliable.','Check supplied image metadata and timestamps. Reverse-image search may identify public landmarks or stock images if competition rules permit online tools.','Search distinctive phrases in quotation marks; combine with publicly visible geographic clues. Compare multiple independent sources.','Convert coordinates carefully (decimal degrees vs degrees/minutes/seconds, latitude vs longitude, hemisphere).','If the clue is time-sensitive, distinguish archive date, publication date and event date. Save citations and exact evidence.'),
c('''# Degrees/minutes/seconds to decimal degrees (public example).
deg, minutes, seconds = 59, 26, 0
print(deg + minutes/60 + seconds/3600)''','PYTHON'),p('A plausible image match is not conclusive if buildings, signs or viewpoints differ. Use two or more independent clues to establish confidence.'))

article('misc','06 / OSINT & MISC','Miscellaneous puzzles: QR, grids, Unicode, logic','Use when: unusual symbols, barcodes, invisible characters, colors or puzzle-like instructions.',
ls('QR / barcode: try rotation, inversion and higher contrast on a copy; a missing quiet zone or mirrored image may stop a scanner.','Unicode: inspect code points, zero-width characters, lookalikes, combining marks, bidirectional controls and normalization. Keep raw text unchanged.','Grids: try reading rows/columns, diagonals, boustrophedon (alternating direction), spiral order, or coordinate lookup as indicated by clues.','Numbers: decimal/hex/binary, ASCII, primes, modular relations, dates and coordinates are common representations.','Logic: formalize constraints; use itertools or a constraint solver for small self-contained puzzles, verifying every condition.'),
c('''import unicodedata
s="A\\u200bB"
for ch in s:
    print(repr(ch), hex(ord(ch)), unicodedata.name(ch,"UNNAMED"))
# QR if zbar is installed:
# zbarimg image.png''','PYTHON'),c('''from itertools import permutations
# Tiny local puzzle: 3 distinct digits, sum 6, first less than last.
print([p for p in permutations(range(1,4)) if sum(p)==6 and p[0]<p[-1]])''','PYTHON'))

article('logs','06 / OSINT & MISC','Log analysis and incident timelines','Use when: JSON, access logs, authentication logs, CSV, event timestamps.',
p('Start with schema, timezone, fields, event count and known normal behavior. Group by time, source, destination, status and event type; then examine unusual sequences. A high-frequency source is not automatically malicious. Reconstruct evidence in order and distinguish observations from inferences.'),c('''head -n 10 access.log
wc -l access.log
# Example for common log format; verify the columns first.
awk '{print $1}' access.log | sort | uniq -c | sort -nr | head -20
# JSON Lines, if jq is installed:
jq -r '.event // empty' events.jsonl | sort | uniq -c'''),p('For a flag embedded in log data, inspect URL-encoded fields, Base64 fields, suspicious lengths, uncommon paths and repeated chunks. Preserve event order, source files and timezone conversion details.'))

article('toolkit','07 / REFERENCE','Tool index and offline preparation','Use when: setting up Kali Linux or choosing the right tool.',
t(('Tool','Role'),('CTF Workbench','Offline recursive byte/text extraction and ranked candidates'),('CyberChef','Manual encoding, byte operations and reusable recipes'),('file / xxd / strings','Fast identification and raw-byte inspection'),('binwalk / exiftool','Embedded signatures and metadata'),('7z / unzip / tar','Archive inspection'),('pngcheck / zsteg','PNG structure and steganography checks'),('Audacity / SoX','Audio and spectrograms'),('Wireshark / tshark','Capture analysis'),('Sleuth Kit / Volatility','Disk and memory forensics'),('Ghidra / objdump / readelf','Static reverse engineering'),('GDB / checksec','Debugger and binary mitigation inspection'),('Browser DevTools / Burp','Inspect and compare authorized lab HTTP traffic'),('Python / SageMath','Reproducible scripts and mathematics'),('JADX','APK and Java decompilation'),('sqlite3 / jq','Database and JSON inspection')),
p('Install tools before the final, when downloads are permitted. Test each with a harmless sample. Kali package names vary by release and some tools are not preinstalled; check command -v, apt-cache search and official instructions. Keep a disposable VM snapshot, enough disk space, a Python environment, and copies of allowed documentation. Avoid downloading random scripts in the middle of the competition.'),c('''for t in python3 file xxd strings binwalk exiftool 7z tshark gdb readelf objdump sqlite3 jq; do
  command -v "$t" >/dev/null && printf 'OK %s\\n' "$t" || printf 'missing %s\\n' "$t"
done'''),
links(('picoCTF practice','https://picoctf.org/'),('CTF101','https://ctf101.org/'),('CyberChef','https://github.com/gchq/CyberChef'),('PortSwigger Web Security Academy','https://portswigger.net/web-security'),('CryptoHack','https://cryptohack.org/'),('CTF Field Guide','https://trailofbits.github.io/ctf/')))

article('workbench','07 / REFERENCE','How to use this workbench effectively','Use when: the automatic analyzer has returned many results or no flag.',
p('File analyzer accepts arbitrary bytes (8 MiB input cap). Text decoder accepts UTF-8 pasted text. Both use a shared bounded search: direct inspection, candidate generation, pattern matching, language scoring, deduplication, and expansion of a limited beam at each layer. Outputs include the exact path used and original file checksums.'),
ls('Set the exact prefix if known, such as flag{. Generic mode may match code snippets and decoys. English-only ignores flag patterns.','Start at depth 3. If a convincing intermediate is visible, use Analyze again on its exact downloaded bytes instead of increasing depth indefinitely.','Deep search widens the beam and adds additional transformations. It does not guarantee that all combinations or unknown keys are covered.','Known keys can be supplied line-by-line for repeating XOR, Vigenère or traditional ZIP passwords. They remain local, but reports may include keys in transformation names; keep exports private.','Inspect candidates by English score and actual content. A high score is a heuristic based on a small embedded word list, not a probability. Technical terms or unfamiliar words may be under-ranked.','If a candidate is too large to download, use its transformation chain with the original file and a dedicated tool. Export JSON to preserve the evidence.'),
h('Worked example: nested encoding'),c('''import base64
s = base64.b64encode(b"flag{layered}".hex().encode())
print(s.decode())
# Decode Base64, then hex.
print(bytes.fromhex(base64.b64decode(s).decode()))''','PYTHON'),
p('Scope and limits: no network scanning, exploit automation, arbitrary code execution, modern key brute-force, OCR, full packet analysis or universal steganography. Some format parsing is intentionally partial. If no result appears, the next action is manual analysis, not assuming the flag is absent.'))

article('practice','07 / REFERENCE','Practice plan and competition checklist','Use when: you have limited preparation time.',
ls('Day 1 or first session: practice identifying 10 encodings and decoding nested Base64/hex, XOR, and Morse with and without the tool.','Second session: practice file magic, ZIP members, metadata and embedded strings; open a small PCAP in Wireshark and follow a stream.','Third session: solve beginner web and reverse-engineering tasks in authorized practice labs; learn DevTools, Ghidra strings, cross-references and decompiler.','Fourth session: learn toy RSA arithmetic, basic assembly and memory-safety vocabulary; solve a mixed category set under a time limit.','Before the event: test the site locally, verify competition rules, prepare the allowed tools and save a clean VM snapshot. During the event: triage all tasks first and allocate time according to likely points and difficulty.'),
p('Practice reproducing one success manually for each category. This builds intuition for when automatic decoding is the right move and when it is a distraction.'))

from wiki_expansion import add_articles
add_articles(article,p,h,ls,c,t,links)
from historical_wiki import add_history
add_history(article,p,h,ls,c,t,links)
from sample_wiki import add_samples
add_samples(article,p,h,ls,c,t,links)
from tool_wiki import add_tools
add_tools(article,p,h,ls,c,t,links)
# Group related subjects and put the event/coverage guides first.
priority={'cyberspike-2026':0,'coverage-map':1,'historical-index':2,'triage':3}
articles.sort(key=lambda a:(a['category'], priority.get(a['id'],3)))

if __name__=='__main__':
    path=Path(__file__).parent/'static'/'wiki.json'
    path.write_text(json.dumps(articles,ensure_ascii=False,indent=2),encoding='utf-8')
    print(f'{len(articles)} articles written to {path}')
