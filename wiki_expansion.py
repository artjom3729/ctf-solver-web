"""Additional general-purpose field guides. No live competition solutions."""
def add_articles(article,p,h,ls,c,t,links):
    def guide(id,cat,title,cue,why,steps,example,check,refs=(),lang='TERMINAL'):
        blocks=[p(why),h('Workflow'),ls(*steps),h('Worked example / commands'),c(example,lang),h('Verify and avoid traps'),p(check)]
        if refs: blocks.append(links(*refs))
        article(id,cat,title,cue,*blocks)
    guide('cyberspike-2026','00 / START HERE','CyberSpike 2026: scope, rules and preparation','Start here before the final; this is a general reference, not an official challenge list.',
        'The public 2026 announcement schedules the individual final for 10 December in Tallinn, in English, with an approximately five-hour time budget. Its fictional scenario involves an escaped AI and the resulting disruption. No exhaustive final challenge list was publicly identified on 4 December. The ECSC Estonia skills framework is the basis for the coverage map, not a promise of specific tasks.',[
        'Read the current event rules and AI policy before arriving. Pregenerated material and tooling prepared before the competition are permitted under the AI policy; do not use live LLM chat, agents, code completion, local models or AI search. Ask organizers about ambiguous tools.',
        'Disable AI search summaries and assistants in IDEs and browsers. Test that screen recording captures every screen and cursor; follow the published resolution, frame-rate, encoding and keyframe requirements.',
        'Retain the recording until 13 December 2026 according to the event announcement; check any further organizer instructions. Do not expose private information.',
        'Run the offline toolkit and practice artifacts before the final. Scope all network activity to explicitly assigned systems; do not share solutions or attack the platform.',
        'Use the coverage map and triage guide to decide which reference to open; a flag may be a word, number or other answer rather than a brace-delimited token.'
        ],'sha256sum artifact\nfile artifact\n# In the workbench, choose the actual expected prefix or English-only mode.',
        'The event-specific rules take precedence. The website contains no interactive AI, and its decoder only processes supplied bytes. The theme is not evidence that a specific AI/ML challenge will appear.',
        [('2026 event announcement','https://sites.google.com/view/kyberolympia/2026'),('AI policy and screen recording','https://ecsc.ee/ai-terms/'),('ECSC Estonia skills framework','https://ecsc.ee/oskused/')])
    article('coverage-map','00 / START HERE','Coverage map: official ECSC competencies','Use this index when a challenge category is unfamiliar.',p('The following categories come from the Estonian ECSC community skills page (9 March 2024), referenced as a preparation framework. The 2026 CyberSpike final categories have not been independently confirmed. Entries below describe the scope of this wiki, not a forecast of the actual challenges.'),t(
        ('Framework category','Key topics covered','Open these articles'),
        ('Binary exploitation','Architectures, mitigations, stack/heap, format strings, kernel concepts','pwn, assembly, mitigations, stack-heap, format-strings, kernel-concepts'),
        ('Reverse engineering','ELF/PE, ARM/MIPS, APK/iOS, JavaScript, WASM, obfuscation','reverse, architecture, rev-mobile, rev-js, rev-wasm, rev-obfuscation'),
        ('Cryptography','Classical, RSA, AES, elliptic curves, CRT, padding/oracles, PRNG','rsa, rsa-variants, aes-modes, ecc, randomness, crypto-oracles'),
        ('Web exploitation','SQLi, XSS, CSP, CSRF, SSRF, traversal, auth, IDOR, known CVEs','web-classes, web-auth, web-input, web-browser, web-server, cve'),
        ('Forensics','Memory, network/USB, disk, timelines, Windows/Linux artifacts','memory, usb, disk-deep, windows, linux-forensics, pcap-deep'),
        ('Boot2root','Service inventory, vulnerability research, permissions and privilege boundaries','boot2root, cve, privileges'),
        ('Admin','Linux, Docker, firewall, VPN, IDS/IPS, scripts','networking, containers, firewall-vpn, ids, automation'),
        ('Misc','OSINT, steganography, puzzle/escape-room, QR','osint, osint-geo, osint-web, osint-time, stego-extra, misc, puzzle'),
        ('Hardware','MCUs, firmware, serial buses, JTAG/SWD, side channels','firmware, hardware-buses, hardware-debug, hardware-sidechannels'),
        ('Other','Privacy, censorship, social engineering awareness, communication','privacy, incident-ai, ai-artifacts, communication')),
        p('Search by the article ID, tool name, file extension or symptom. More advanced topics are recognition and investigation guides, not exhaustive exploitation manuals.'),links(('Official skills framework','https://ecsc.ee/oskused/')))
    guide('rsa-variants','01 / CRYPTO & TEXT','RSA failure patterns: factors, CRT and small exponents','n, e, c; multiple RSA ciphertexts; unusually small integers.',
        'RSA textbook encryption is modular exponentiation. The mathematical relation is c = m^e mod n. Distinguish toy weak instances from properly padded real encryption. Look for structural clues instead of brute-forcing large primes.',[
        'Record n, e, c and whether values are decimal or hex. Check lengths, repeated moduli, and gcd relationships among supplied numbers.',
        'If p and q are known, verify p*q == n; calculate phi and d = inverse(e, phi) only when gcd(e,phi)=1.',
        'For a tiny unpadded message and small e, test whether c is an exact e-th power before modular reduction. Broadcast RSA can be recognized by equal message, small exponent and pairwise coprime moduli.',
        'CRT combines residues with pairwise coprime moduli; for an unpadded broadcast toy puzzle, an exact root is necessary. For close primes, research Fermat factorization; do not expect arbitrary factoring to work.',
        'Use CryptoHack and SageMath for modular operations. Preserve leading zero bytes when the challenge specifies fixed-length messages.'
        ],'''from math import gcd
p,q,e,m = 61,53,17,65
n=p*q; phi=(p-1)*(q-1)
c=pow(m,e,n); d=pow(e,-1,phi)
assert pow(c,d,n)==m
# CRT demonstration: x = 2 mod 3 and x = 3 mod 5
mods=[3,5]; residues=[2,3]; N=15
x=sum(a*(N//k)*pow(N//k,-1,k) for a,k in zip(residues,mods))%N
assert x==8''','Do not mistake ordinary floating-point roots for exact integer roots. Check modular re-encryption of a candidate and the challenge padding requirements.', [('CryptoHack RSA','https://cryptohack.org/courses/public-key/')], 'PYTHON')
    guide('aes-modes','01 / CRYPTO & TEXT','AES modes, IVs, nonces and padding','Blocks of 16 bytes, IV/nonce, ciphertext, tag, or repeated blocks.',
        'AES is a keyed block cipher, not an encoding. ECB reveals equality of plaintext blocks; CBC chains blocks; CTR and stream-like modes require unique nonces; GCM authenticates data. The presence of AES does not imply a feasible key recovery.',[
        'Identify mode, key size, IV/nonce, tag and encoding from provided source or metadata; convert hex/Base64 to bytes exactly.',
        'Divide ECB/CBC ciphertext into 16-byte chunks and count equal blocks. Look for explicit IV reuse or reused CTR keystream among challenge-provided ciphertexts.',
        'Know PKCS#7: a full block of padding is required when the message already aligns. Validate every padding byte.',
        'Use a known key and mode in CyberChef or PyCryptodome. Never silently substitute ECB for CBC; authenticate GCM tags before trusting plaintext.',
        'If no key or weakness is provided, move to code review or the oracle/randomness article rather than random brute force.'
        ],'''from collections import Counter
b=b'A'*16+b'B'*16+b'A'*16
print(Counter(b[i:i+16] for i in range(0,len(b),16)))
def unpad(x):
    n=x[-1]
    if not 1<=n<=16 or x[-n:]!=bytes([n])*n: raise ValueError('bad padding')
    return x[:-n]
assert unpad(b'hello'+bytes([11])*11)==b'hello' ''','Repeating ciphertext blocks indicate equality only in certain modes, not the plaintext itself. An apparent readable result is not authentication.',[('PyCryptodome AES','https://pycryptodome.readthedocs.io/en/latest/src/cipher/aes.html')],'PYTHON')
    guide('ecc','01 / CRYPTO & TEXT','Elliptic curves and signatures','Curve parameters, point coordinates, ECDH, ECDSA, r and s.',
        'Elliptic curve groups use point addition rather than ordinary integer multiplication. In ECDH, a shared point is derived from private scalars and public points. In ECDSA, nonce mistakes can compromise signing keys; a sound curve and independent nonce make this difficult.',[
        'Identify field prime p, curve coefficients a,b, base point G and order n. Keep field arithmetic mod p separate from scalar arithmetic mod n.',
        'Check supplied points satisfy y² = x³ + ax + b mod p and are in the intended subgroup.',
        'Look for toy tiny groups, invalid points, repeated signature r, or other explicitly provided weakness. Repeated r is a clue, not proof by itself.',
        'Use SageMath for point addition, point order and small-group experiments. Use existing libraries for real curves; avoid implementing production ECC yourself.'
        ],'''# SageMath, toy curve only
E = EllipticCurve(GF(17), [2,2])
G = E(5,1)
print(G.order(), 2*G)
a,b = 3,7
assert a*(b*G) == b*(a*G)''','Confirm the correct group order, point encoding and coordinate conventions. Do not expect to solve the discrete logarithm of a normal 256-bit curve.',[('CryptoHack elliptic curves','https://cryptohack.org/courses/elliptic/')],'SAGEMATH')
    guide('randomness','01 / CRYPTO & TEXT','PRNGs, seeds, timestamps and entropy','random.seed, repeated values, predictable timestamps, small seed spaces.',
        'Deterministic pseudorandom generators repeat sequences for the same seed. Python random is intended for simulation, not secret tokens. Cryptographically secure generators are a different class.',[
        'Read generator code, library and version; determine exact calls and their order. Distinguish seed space from output space.',
        'Translate timestamps to a consistent timezone and units; milliseconds and seconds differ by 1000.',
        'For a toy challenge with an explicitly bounded seed range, reproduce output for each candidate and compare several observed outputs.',
        'If only high-entropy secure output is supplied and no weakness, there is no general decoder. Look for configuration/log clues.'
        ],'''import random
r=random.Random(42); observed=[r.randrange(100) for _ in range(3)]
for seed in range(100):
    g=random.Random(seed)
    if [g.randrange(100) for _ in range(3)]==observed: print(seed)''','Match multiple outputs to avoid accidental collisions. Library algorithms, call order and seed interpretation matter.',lang='PYTHON')
    guide('crypto-oracles','01 / CRYPTO & TEXT','Cryptographic oracles and chosen-input models','A challenge function returns ciphertext, validity, errors or timing for supplied data.',
        'An oracle is a function that exposes information through allowed queries. A padding oracle leaks validity; chosen-plaintext access can reveal structural properties. In real systems such leakage is a defect. Know the model before selecting a mathematical attack.',[
        'Write a table of inputs you may supply, outputs you actually observe, and query limits. Read provided source to distinguish encryption and decryption interfaces.',
        'With a toy local model, compare identical inputs, equal prefixes, different lengths, and invalid formats; isolate deterministic differences.',
        'For padding, distinguish parser failure, authentication failure and padding validity. For timing, use repeated measurements and account for noise.',
        'Review the applicable CryptoHack lesson on ECB, CBC, RSA or oracle models. Do not query unrelated services; respect contest request limits.'
        ],'''# Local demonstration of a validity-only interface
valid=lambda b: bool(b) and 1<=b[-1]<=len(b) and b[-b[-1]:]==bytes([b[-1]])*b[-1]
for x in [b'abc\\x01', b'abc\\x02', b'ab\\x02\\x02']:
    print(x.hex(),valid(x))'''.replace('\\x','\\x'),'Different errors can be caused by ordinary parsing, not cryptographic leakage. Verify the observation against a local test fixture before drawing conclusions.',[('CryptoHack symmetric crypto','https://cryptohack.org/courses/symmetric/')],'PYTHON')
    guide('pcap-deep','02 / FORENSICS','Packet captures: DNS, HTTP, TLS and streams','PCAP/PCAPNG; many conversations; DNS TXT or transferred files.',
        'A capture contains packets, not necessarily complete files. Reassemble a conversation before interpreting application data. Encrypted TLS payloads generally need supplied session keys or endpoint evidence.',[
        'Open in Wireshark; inspect Statistics > Protocol Hierarchy, Conversations and Endpoints. Identify the time range and busiest flows.',
        'Use display filters for DNS, HTTP, TCP streams, SMB, FTP, ICMP and TLS. Follow stream for a relevant conversation; export objects only from a provided capture.',
        'For DNS, inspect query names and TXT answers, sequence numbers and repeated subdomains. For HTTP, inspect methods, URIs, response status and content encodings.',
        'If given a TLS key log, configure Wireshark TLS protocol preferences; without secrets, examine metadata rather than claiming decrypted payloads.',
        'Save exported data separately, hash it and pass unknown bytes into File analyzer.'
        ],'''capinfos capture.pcapng
tshark -r capture.pcapng -q -z conv,tcp
tshark -r capture.pcapng -Y dns -T fields -e frame.number -e dns.qry.name -e dns.txt
tshark -r capture.pcapng -Y http.request -T fields -e http.host -e http.request.uri''','Display filters are not capture filters. Packet order, retransmissions and fragmentation can duplicate or reorder apparent payloads. Validate against the stream.',[('Wireshark guide','https://www.wireshark.org/docs/wsug_html_chunked/')])
    guide('usb','02 / FORENSICS','USB forensics: HID keyboard reports and transfers','USB capture, usb.capdata, keyboard/mouse events.',
        'USB captures may record Human Interface Device reports or bulk transfer data. A common challenge reconstructs text from a captured keyboard using a known HID report layout. Not every device uses the standard eight-byte keyboard report.',[
        'Inspect the device descriptors, endpoints, direction and report IDs in the provided capture. Find the interrupt IN reports from the keyboard.',
        'For a standard boot keyboard report, byte 0 contains modifiers and bytes 2–7 hold key usage IDs. Zero means no key. Compare successive reports to identify new presses rather than counting repeated held keys.',
        'Map usage IDs using the HID table; apply Shift, keyboard layout, Enter, Backspace and Caps Lock as appropriate.',
        'For bulk devices, preserve endpoint direction and chronological order; reconstruct only relevant data and inspect it as a new artifact.'
        ],'''tshark -r usb.pcapng -Y usb.capdata -T fields -e frame.number -e usb.endpoint_address -e usb.capdata
# Verify your actual field names with tshark -G fields.
# HID example: 02 00 04 00 00 00 00 00 = Left Shift + key A on US layout.''','Modifier bits and non-US layouts affect output; a report containing the same held key is not necessarily a second keypress. Look for corroborating context.',[('USB HID usage tables','https://www.usb.org/hid')])
    guide('memory','02 / FORENSICS','Memory forensics with Volatility 3','RAM dump, .raw, .mem, .vmem, suspicious process.',
        'A memory image may contain process state, command lines, network endpoints, loaded modules and transient artifacts. Volatility plugins depend on the target OS and appropriate symbols; memory images are evidence, not executables.',[
        'Hash the dump and identify OS/architecture from the prompt or banner. Run the OS information plugin, then enumerate processes and compare process lists/scans.',
        'Inspect parent/child relationships, command lines and timestamps. Look for mismatched image paths and unusual modules; none alone proves compromise.',
        'For Windows, consider netscan, handles, dlllist and filescan. For Linux, inspect available plugins and required symbol table (ISF).',
        'Use a matching symbol table prepared before the event where possible; plugins may fail because symbols are absent. Review plugin help and avoid treating failures as evidence.',
        'Export only relevant artifacts into an analysis directory and hash them; never execute recovered binaries.'
        ],'''vol -f memory.raw windows.info
vol -f memory.raw windows.pslist
vol -f memory.raw windows.pstree
vol -f memory.raw windows.cmdline
vol -f memory.raw windows.netscan
vol -h''','Plugin names vary by release and OS. RAM may be incomplete; validate process IDs and timestamps against other evidence.',[('Volatility 3 docs','https://volatility3.readthedocs.io/')])
    guide('disk-deep','02 / FORENSICS','Disk partitions, deleted files and filesystem timelines','dd/E01 image, MBR/GPT, NTFS/ext4, deleted flag.',
        'Disk images may include a partition table or just a filesystem. Analyze read-only; tools may interpret offsets in sectors, not bytes.',[
        'Hash and identify the image. Use mmls to list partitions, note the start sector and sector size; if there is no table, try filesystem offset zero.',
        'Use fsstat/fls to identify filesystem and entries, including deleted entries. Use icat on a specific inode; do not guess paths.',
        'Build a timeline with fls/mactime or review metadata. Compare modified, accessed, changed and created times; understand the filesystem semantics.',
        'For E01 use compatible EWF tools or Autopsy. For encrypted volumes, look for a provided key rather than destructive mounting.'
        ],'''mmls disk.dd
# Example only: replace 2048 with the actual partition start sector.
fsstat -o 2048 disk.dd
fls -r -o 2048 disk.dd
# Replace 42 with an inode observed in fls output.
icat -o 2048 disk.dd 42 > recovered.bin
sha256sum recovered.bin''','Deleted entries may point to overwritten data. Never mount evidence read-write; check offsets and sector sizes before trusting output.',[('The Sleuth Kit','https://www.sleuthkit.org/sleuthkit/')])
    guide('windows','02 / FORENSICS','Windows artifacts: EVTX, registry, Prefetch and shortcuts','Windows event logs, NTUSER.DAT, SYSTEM, .pf, .lnk, browser history.',
        'Windows records different aspects of activity in event logs, registry hives and filesystem artifacts. A single event or Prefetch file rarely proves who performed an action.',[
        'Identify the log provider/channel and machine; inspect EVTX with an offline parser. Common Security IDs include 4624 successful logon, 4625 failure, and 4688 process creation when audited.',
        'Inspect Sysmon logs if present: process creation (1), network connection (3 when enabled) and file creation (11). Use event XML fields, not just event IDs.',
        'Parse registry hives with a dedicated tool. Compare RecentDocs, UserAssist, services and relevant application configuration, respecting which hive/user is involved.',
        'Inspect Prefetch and LNK timestamps and paths; correlate with $MFT, browser history and event logs. Convert all timestamps to UTC before ordering.'
        ],'''# On a Windows analysis VM, read a copied EVTX file:
Get-WinEvent -Path .\\Security.evtx | Select-Object -First 10 TimeCreated,Id,ProviderName
# Use offline tools such as EvtxECmd, PECmd, LECmd, Registry Explorer.''','Event 4624 has multiple logon types; 4688 may be missing if auditing was disabled. Distinguish file existence, execution and user identity.',[('Microsoft security auditing reference','https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-auditing-faq')],'POWERSHELL')
    guide('linux-forensics','02 / FORENSICS','Linux incident evidence: logs, journal, shell and services','auth.log, syslog, journal files, .bash_history, systemd units.',
        'Linux distributions vary in where logs live and whether persistent journald storage is enabled. Investigate the supplied filesystem or snapshot, not your own host by accident.',[
        'Create a timeline from file metadata and logs; record timezone and log rotation. Inspect authentication events, process/service starts and scheduled tasks.',
        'Review /var/log/auth.log or secure, /var/log/syslog or messages, and journal files if present. Inspect users, groups, sudo configuration and SSH authorization metadata.',
        'Look at shell history and crontabs/systemd units as supporting evidence; shell history can be absent, edited or delayed.',
        'Correlate process names, paths, timestamps and user IDs across multiple artifacts; preserve originals and do not start unknown services.'
        ],'''find evidence/var/log -type f | sort
zgrep -hiE 'accepted|failed|sudo|session opened' evidence/var/log/auth.log* 2>/dev/null | head -80
# If a persistent journal directory is supplied:
journalctl --directory=evidence/var/log/journal --utc --no-pager | head -100''','A log line might describe an attempted action rather than a successful one. Use context and time correlation.',[('journalctl manual','https://www.freedesktop.org/software/systemd/man/latest/journalctl.html')])
    guide('stego-extra','02 / FORENSICS','Steganography beyond LSB: JPEG, GIF, SVG, QR and audio','An image looks ordinary; suspicious palette, layers, transparency, or QR fragments.',
        'Different media need different analyses. JPEG is lossy and hides data differently from PNG; a GIF may store data in frames or palette order; SVG is structured XML. Steganography is not automatically encryption.',[
        'Preserve the original and examine dimensions, format, metadata, appended bytes and strings. Inspect all frames/pages rather than just the preview.',
        'For PNG inspect alpha and bit planes; for JPEG use format-aware inspection or challenge-provided stego scheme. Do not resave JPEG before analysis.',
        'For SVG inspect XML text, comments, transforms, hidden elements and embedded data URIs offline; do not open unknown active SVG in a normal browser.',
        'For QR inspect orientation, quiet zone and inversion; try a local decoder. For audio inspect spectrogram, channels and sample rate; compare left/right channels.',
        'If an extraction yields encoded text or a new file, run it through Workbench and preserve the original extraction path.'
        ],'''exiftool image.png
identify image.gif
zbarimg --raw qr.png
# PNG in a local analysis environment:
zsteg image.png
# Inspect SVG safely as text:
head -c 1024 drawing.svg''','Different transformations can create random readable-looking artifacts. Document the channel/bit order and corroborate with the expected format.',[('zsteg','https://github.com/zed-0xff/zsteg'),('Audacity manual','https://manual.audacityteam.org/')])
    guide('web-auth','03 / WEB','Authentication, authorization, IDOR and sessions','Login, user IDs, profile objects, roles, session cookies, API JSON.',
        'Authentication asks who you are; authorization asks whether that identity may perform an action. IDOR occurs when object access is not checked server-side. Client-side hiding is not authorization.',[
        'In a designated practice challenge, read supplied source/routes and inspect the requests your own account makes. Identify object identifiers, session mechanism and role checks.',
        'Compare explicitly provided test users or fixtures if the task author supplies them. A status code alone does not establish access to a protected object.',
        'Review server code for owner checks, role logic and session validation. JWT payload text is not proof of authenticity; a valid signature and claim checks are necessary.',
        'Document which user, object and expected rule are involved. Avoid collecting real user information or guessing identifiers outside the challenge.'
        ],'''# Toy authorization predicate in a local model
users={1:'alice',2:'bob'}
obj={'owner_id':1,'value':'example'}
def allowed(user_id, obj): return user_id==obj['owner_id']
assert allowed(1,obj) and not allowed(2,obj)''','A 200 response may be an error page; a 403 may still contain useful public context. Test only within the supplied lab and confirm the intended object.',[('PortSwigger access control labs','https://portswigger.net/web-security/access-control')],'PYTHON')
    guide('web-input','03 / WEB','Input handling: SQL, shell, paths, templates and serialization','Search parameters, error messages, file downloads, template variables, deserialization.',
        'Injection classes arise when untrusted data is interpreted as query, command, path or template syntax. Identify the interpreter and trust boundary from code, not from a random payload list.',[
        'Read the source if supplied; identify how request parameters flow into SQL, shell processes, file paths or rendering functions.',
        'In a local toy application, distinguish bound parameters from string interpolation. Inspect validation, normalization, quoting and type conversion.',
        'Check whether a file path is constrained to an allowed directory after normalization. For XML, inspect external entity settings; for serialized data, identify format and trusted types.',
        'For contest-specific behavior, use the authorized lab and its instructions. Start with harmless differential observations, not destructive requests.'
        ],'''import sqlite3
con=sqlite3.connect(':memory:')
con.execute('CREATE TABLE users(name TEXT)')
con.execute('INSERT INTO users VALUES (?)',("O'Reilly",))
assert con.execute('SELECT name FROM users WHERE name=?',("O'Reilly",)).fetchone()[0]=="O'Reilly"''','A syntax error is not automatically exploitable. Parameterization fixes SQL data boundaries but not unrelated path or shell handling.',[('PortSwigger learning paths','https://portswigger.net/web-security/learning-paths'),('OWASP Cheat Sheets','https://cheatsheetseries.owasp.org/')],'PYTHON')
    guide('web-browser','03 / WEB','Browser security: XSS, CSP, CSRF and cross-origin behavior','Admin bot, HTML rendering, scripts, iframe, Origin, cookie SameSite.',
        'XSS is script execution in an application origin; CSRF abuses authenticated browser requests. CSP restricts sources and script execution. CORS controls cross-origin reads; it does not by itself prevent cross-origin requests.',[
        'Use developer tools on the provided lab page: Elements, Network, Storage and Console. Inspect where user-controlled text is inserted (HTML, attribute, URL, script context).',
        'Read Content-Security-Policy, frame restrictions, cookie flags and CORS headers. Distinguish report-only CSP from enforced CSP.',
        'For CSRF, check whether state-changing endpoints require tokens or validate origin; review SameSite behavior. For admin-bot tasks, use only the designated bot and test locally first.',
        'For XS-Leaks, learn which browser-visible signal varies with cross-origin state. Avoid probing unrelated origins or extracting real user data.'
        ],'''// Safe local DOM example: text is rendered literally.
const node=document.createElement('div');
node.textContent='<b>example</b>';
console.log(node.outerHTML); // escaped markup, not an interpreted tag''','CSP can mitigate XSS without removing the underlying injection; cookie HttpOnly prevents JS reads but does not stop all authenticated requests.',[('MDN CSP','https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP'),('PortSwigger XSS','https://portswigger.net/web-security/cross-site-scripting')],'JAVASCRIPT')
    guide('web-server','03 / WEB','Server-side HTTP: SSRF, routing, proxies and file access','URL fetcher, proxy, internal service, redirects, file inclusion.',
        'SSRF concerns requests made by the server, not merely the browser. Routing differences, URL parsing and proxy trust can cause access-control discrepancies. Understand the intended lab topology.',[
        'Draw browser → reverse proxy → application → downstream service. Mark which components parse the URL and trust headers.',
        'Read allowed schemes/hosts, redirect behavior and DNS/IP validation from supplied source. Review file path and content-type handling.',
        'Compare harmless responses for documented endpoints in the provided challenge. For redirects, inspect Location and final destination; do not target real internal networks or cloud metadata.',
        'Recognize XXE, request smuggling and cache issues as distinct parser/trust-boundary problems. Review dedicated training labs when necessary.'
        ],'''from urllib.parse import urlsplit
for url in ['https://example.test/a','https://example.test:8443/b']:
    u=urlsplit(url); print(u.scheme,u.hostname,u.port,u.path)''','A server error may reflect DNS, network, URL validation or application code. Keep testing inside the designated range and verify behavior against source or reproducible local evidence.',[('PortSwigger SSRF','https://portswigger.net/web-security/ssrf'),('OWASP SSRF prevention','https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html')],'PYTHON')
    guide('architecture','04 / REVERSE ENGINEERING','Architecture, ABI and endianness: x86, ARM, MIPS','ELF headers, ARM/MIPS executable, unknown byte order.',
        'An instruction set defines operations; an ABI defines registers, stack layout and calling conventions. Decompiler errors often follow a wrong architecture or endianness selection.',[
        'Use file/readelf or PE headers to identify architecture, width, endianness and binary type. Record entry point and sections.',
        'On x86-64 System V, integer arguments commonly start in RDI, RSI, RDX; Windows x64 starts RCX, RDX, R8, R9. ARM AArch64 starts X0–X7; conventions differ for ARM32 and MIPS.',
        'In Ghidra, confirm language and compiler specification. Inspect function prologue, branch conditions and references before reading pseudocode.',
        'For raw firmware, load at an appropriate base and architecture only if supported by the prompt or header. Compare bytes to decoded instructions.'
        ],'''file program
readelf -h program
readelf -S program
# Compare byte order in Python:
python3 -c "print(int.from_bytes(bytes.fromhex('78563412'),'little'))"''','Do not apply x86 register names to ARM or assume every MIPS binary uses big endian. Calling conventions vary by OS and function type.',[('Ghidra','https://ghidra-sre.org/')])
    guide('rev-mobile','04 / REVERSE ENGINEERING','Android APK, DEX and iOS application analysis','APK, classes.dex, AndroidManifest.xml, IPA, Mach-O.',
        'Mobile apps are packages with metadata, resources and executable code. APKs are ZIP containers with DEX bytecode; IPAs contain iOS app bundles and often Mach-O binaries. Inspect without installing untrusted apps.',[
        'List members with unzip -l; look at resources/assets, manifest and package identifiers. Save the original checksum.',
        'Use JADX for DEX decompilation and apktool for decoded resources/smali. Search for challenge-specific strings, comparisons and resource references.',
        'For native libraries (.so) identify architecture and inspect in Ghidra. For IPA inspect Info.plist and Mach-O symbols/strings in an isolated environment.',
        'For encoded constants, reconstruct the transformation in a small Python script. Treat decompiler output as an approximation and confirm critical logic in bytecode.'
        ],'''unzip -l challenge.apk
jadx -d jadx-out challenge.apk
apktool d challenge.apk -o apktool-out
rg -n 'flag|secret|check' jadx-out apktool-out
# IPA: unzip -l challenge.ipa''','A manifest permission is not evidence the permission was used. Dynamic analysis belongs in an isolated lab emulator with no personal accounts.',[('JADX','https://github.com/skylot/jadx'),('Apktool','https://apktool.org/')])
    guide('rev-js','04 / REVERSE ENGINEERING','Minified and obfuscated JavaScript','Huge one-line JS, source maps, packed strings, browser-side checks.',
        'Minification changes readability; obfuscation intentionally obscures behavior. JavaScript may run arbitrary code, so start with static inspection rather than executing an unknown script.',[
        'Save the exact source and look for sourceMappingURL, modules, string tables and references to expected input.',
        'Use a local formatter or DevTools pretty-print on the challenge source. Inspect string decoding routines and constant arrays.',
        'Write a minimal Python equivalent of a selected pure transformation instead of executing the whole program. Preserve JS numeric bitwise and UTF-16 semantics when relevant.',
        'For WebAssembly modules, inspect imported functions, exported functions and memory operations using the WASM article.'
        ],'''# Inspect text without running it:
rg -n 'sourceMappingURL|atob|charCodeAt|fromCharCode|eval|Function' script.js
# Decode a tiny synthetic string table:
python3 -c "print(''.join(chr(x) for x in [104,101,108,108,111]))"''','Do not run unknown eval/Function content. Source maps may be missing or misleading; verify the reconstructed logic against byte-level evidence.',[('MDN JavaScript guide','https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide')])
    guide('rev-wasm','04 / REVERSE ENGINEERING','WebAssembly: modules, memory and exports','File starts 00 61 73 6d; .wasm; JS glue calls exports.',
        'WASM uses typed stack-machine instructions with linear memory and imports/exports. A flag check may live in data segments or a small function called by JavaScript.',[
        'Inspect sections, imports and exports. Convert to WAT text using wabt; search data segments and function references.',
        'Trace the input pointer and length, loads/stores, comparisons and branch conditions. Distinguish a memory offset from a function index.',
        'Read JavaScript glue to see how text becomes bytes, which exported function is called, and how the return value is interpreted.',
        'Reproduce simple integer arithmetic and byte operations offline. Avoid instantiating unknown modules with powerful host imports.'
        ],'''wasm-objdump -x challenge.wasm
wasm2wat challenge.wasm -o challenge.wat
rg -n 'export|data|i32.load|i32.eq|i32.xor' challenge.wat''','WASM integer operations wrap at 32 or 64 bits; signed and unsigned comparisons differ. Check the memory encoding and actual input length.',[('WebAssembly Binary Toolkit','https://github.com/WebAssembly/wabt')])
    guide('rev-obfuscation','04 / REVERSE ENGINEERING','Crackmes, packing, anti-debugging and malware triage','High entropy executable, UPX, unusual imports, encoded constants.',
        'A crackme is a puzzle binary that verifies an input; packed or malicious binaries hide or transform code. Do not run unknown binaries on your everyday machine. Static analysis and isolated snapshots are the default.',[
        'Identify format and inspect headers, sections, imported libraries, strings and cross-references. Locate the success/failure messages and the function deciding between them.',
        'Recognize packer markers, high-entropy sections and unusual entry points; these are clues, not proof. For a known benign UPX-packed exercise, inspect packer metadata and work on a copy.',
        'If anti-debugging appears, document the checks and expected effect; prefer reconstructing the validation function statically. Use a disposable VM for any organizer-authorized execution.',
        'Use YARA or hash comparison only as supporting evidence. Extract decoded constants without executing arbitrary payload code.'
        ],'''file sample
sha256sum sample
strings -a -n 6 sample | head -100
readelf -h sample 2>/dev/null
# In Ghidra: Search > For Strings, then follow cross-references.''','A detection rule or entropy value is not a verdict. A decompiler may omit casts, flags or wrapping; verify with disassembly.',[('Ghidra docs','https://ghidra-sre.org/'),('YARA docs','https://yara.readthedocs.io/')])
    guide('mitigations','05 / BINARY EXPLOITATION','Binary mitigations: NX, ASLR, PIE, canaries and RELRO','checksec results; a memory-corruption exercise; unfamiliar mitigation names.',
        'A mitigation is a property of the execution environment, not a bug. NX restricts execution from data pages, ASLR randomizes addresses, PIE allows the executable base to move, stack canaries detect certain overwrites, and RELRO protects relocation structures.',[
        'Inspect file type and checksec output. Read ELF program headers, dynamic flags and GNU_STACK; distinguish PIE from a fixed-address executable.',
        'Identify the root bug in the supplied source: out-of-bounds access, unsafe length, lifetime error or uncontrolled format string.',
        'Understand how each mitigation constrains a toy exercise. ROP and ret2libc are code-reuse concepts; they require conditions that must be established, not assumed.',
        'Learn on a local intentionally vulnerable teaching binary with matching architecture and library version. Review the pwn.college material before advanced problems.'
        ],'''file challenge
checksec --file=challenge
readelf -W -l challenge
readelf -d challenge
# Compare compiler-generated properties for your own harmless C program.''','Disabled NX or a missing canary does not itself prove a vulnerability. Results from a local machine may differ from the contest service.',[('pwn.college','https://pwn.college/')])
    guide('stack-heap','05 / BINARY EXPLOITATION','Stack and heap memory bugs','Segfault, unsafe C code, buffer boundaries, malloc/free.',
        'The stack often stores local variables and call state; heap objects are dynamically allocated. Bounds bugs, use-after-free and double free are different failure classes. Learn to identify and reproduce the bug before thinking about exploitability.',[
        'Trace allocation size and input length, indices, ownership and frees. Inspect signed/unsigned conversions and integer overflow in length calculations.',
        'For a local source fixture, compile with debug information and AddressSanitizer. Reproduce the smallest input that triggers a report.',
        'In GDB inspect backtrace, registers and memory around the fault. Note which address is invalid and why.',
        'For heap exercises, establish allocator and libc version and review allocation lifetimes. Avoid assuming offsets or allocator metadata from a different release.'
        ],'''# For your own local C teaching program only:
cc -g -O0 -fsanitize=address,undefined toy.c -o toy
./toy
gdb -q ./toy
# GDB: run, bt, info registers, frame 0, list''','A crash is not a verified exploit. The compiler, optimization, architecture and runtime all influence behavior.',[('AddressSanitizer','https://clang.llvm.org/docs/AddressSanitizer.html'),('pwn.college','https://pwn.college/')])
    guide('format-strings','05 / BINARY EXPLOITATION','Format strings and C variadic functions','printf(user_input), percent format specifiers, surprising output.',
        'Format strings tell a variadic function how to interpret additional arguments. Passing data as the format instead of as a string argument can create unexpected reads or writes. Detect the trust-boundary error in source.',[
        'Find printf-family calls and identify the first format argument. Compare literal formats with externally controlled formats.',
        'Understand common specifiers: %s for strings, %d for signed decimal, %p for pointers, and %n for a count write. Incorrect argument types can cause undefined behavior.',
        'In a harmless local example, use the literal format "%s" to print strings verbatim. Enable compiler warnings to recognize insecure nonliteral formats.',
        'For a provided training exercise, consult the official challenge/lab documentation and examine ABI and mitigations before any further work.'
        ],'''/* toy.c: a safe pattern */
#include <stdio.h>
int main(void) {
    const char *input = "literal %s %p";
    printf("%s\\n", input);
    return 0;
}
/* cc -Wall -Wextra -Wformat=2 toy.c -o toy */''','Different ABIs pass arguments differently. An unexpected formatted value does not establish a reliable memory disclosure.',[('CWE-134','https://cwe.mitre.org/data/definitions/134.html')],'C')
    guide('kernel-concepts','05 / BINARY EXPLOITATION','Kernel and driver challenge recognition','Kernel image, initramfs, QEMU, device nodes, ioctl, driver source.',
        'Kernel tasks cross the user/kernel boundary and can be substantially harder than normal user-space CTF tasks. A bug inside a driver has different consequences from a bug in an ordinary process.',[
        'Inspect provided QEMU launch script, kernel command line, version and initramfs; read driver source if supplied.',
        'Identify the device interface and permitted operations. Track user pointer validation, bounds, allocation lifetime and permissions.',
        'Use the supplied isolated VM rather than the host kernel. Read relevant kernel documentation and note hardening features; avoid testing unknown drivers on your machine.',
        'For beginner triage, extract public strings, source comments and configuration clues first; time-box advanced exploitation tasks.'
        ],'''file bzImage initramfs.cpio.gz
# List a supplied cpio archive without extracting:
gzip -dc initramfs.cpio.gz | cpio -it | head -80
# Review the supplied run script as text, not as a command to execute.''','Kernel versions and configurations matter. Never load an untrusted module into the host operating system.',[('Linux kernel documentation','https://docs.kernel.org/')])
    guide('osint-geo','06 / OSINT & MISC','Geolocation: landmarks, maps and image evidence','Photo, map tile, street signs, coordinates, landscape.',
        'Geolocation uses visible clues and publicly available maps to establish a place. A single visual match is weak evidence; aim for independent confirmation.',[
        'Extract EXIF GPS if present. Note script, language, road markings, driving side, architecture, landscape, vehicle plates and signs without identifying private people.',
        'Start with distinctive text, business or public landmark names. Use permitted non-AI map and image search tools; disable search AI features under event rules.',
        'Compare orientation, road geometry, building corners and nearby landmarks with map/satellite or street-view evidence.',
        'Record coordinates and precision; check whether the question needs city, address, latitude/longitude or a formatted token.'
        ],'''exiftool -n -GPSLatitude -GPSLongitude photo.jpg
# Convert degrees/minutes/seconds (example only):
python3 -c "print(59 + 26/60 + 0/3600)"''','Metadata can be edited. Do not publish private addresses or identify real people; use public landmarks and task-provided evidence. Confirm at least two independent features.',[('OpenStreetMap','https://www.openstreetmap.org/'),('Wikimedia Commons','https://commons.wikimedia.org/')])
    guide('osint-web','06 / OSINT & MISC','Public web research, archives, DNS and documents','Domain, public organization, historical page, username or public document.',
        'OSINT is evidence gathering from lawful public sources. Stay within contest scope and do not try to access private accounts or contact real people. Historical sources can contradict current content.',[
        'Separate the exact question from clues. Use quoted distinctive phrases and site/filetype filters in permitted search engines; turn off AI summaries.',
        'For historical pages, inspect public web archives and compare snapshot dates. Look at source comments and public metadata only where allowed.',
        'For domains, inspect public DNS records, RDAP and certificate transparency. Treat a domain association as a clue, not proof of ownership or compromise.',
        'For documents, check author, creation dates, embedded resources and revisions; corroborate with the original public source.',
        'Record the URL, access date, quoted evidence and why it supports your answer.'
        ],'''# Reserved example domain; replace only with an explicitly relevant public domain.
dig example.org A
dig example.org MX
# For supplied documents:
exiftool provided.pdf
pdftotext -layout provided.pdf - | head -60''','Archived pages can omit assets or show redirects; a reused username is not evidence that accounts belong to the same person.',[('Internet Archive','https://web.archive.org/'),('ICANN Lookup','https://lookup.icann.org/')])
    guide('osint-time','06 / OSINT & MISC','Chronolocation, timestamps and verification','Date clues, shadows, public schedules, Unix timestamp, image capture time.',
        'Time-related puzzles combine metadata, timezones and observable events. A timestamp may represent creation, modification, capture, ingestion or publication.',[
        'Keep the original timestamp and timezone offset. Convert to UTC and to the relevant local timezone using a reliable library.',
        'Check whether epoch values are seconds, milliseconds or microseconds. A ten-digit number is often seconds; thirteen digits often milliseconds.',
        'Cross-check public event schedules, weather archives or visible signage only when relevant and permitted; distinguish planned from actual event time.',
        'If using sun position or shadows, record assumptions and uncertainty. Do not infer exact times from one ambiguous clue.'
        ],'''from datetime import datetime, timezone
from zoneinfo import ZoneInfo
x=datetime.fromtimestamp(1700000000,timezone.utc)
print(x.isoformat(),x.astimezone(ZoneInfo('Europe/Tallinn')).isoformat())''','EXIF may contain local time without timezone. Daylight saving transitions can create ambiguity; answer in the format requested.',lang='PYTHON')
    guide('puzzle','06 / OSINT & MISC','Miscellaneous puzzles: combinatorics, grids, symbols and escape rooms','Unusual alphabet, grid, numbered hints, coordinate pairs, puzzle sequence.',
        'Misc challenges often require representation changes or a small search problem. Start with the structure and constraints, not every possible cipher.',[
        'Count symbols, frequencies, lengths and repeated groups. Preserve whitespace, capitalization and ordering in the original.',
        'Test a coordinate interpretation, row/column reading, rotations/reflections, acrostics or indexing when the clue suggests one.',
        'For finite combinatorics, enumerate only a justified small space and filter by all constraints. Use exact arithmetic where possible.',
        'For physical or escape-room clues, follow the event rules and do not damage equipment. Record partial discoveries and how they relate.'
        ],'''from itertools import permutations
# Toy constraint puzzle: digits 1,2,3 exactly once, a+b=c.
for a,b,c in permutations([1,2,3]):
    if a+b==c and a<b: print(a,b,c)''','A plausible English word can occur by chance. Check that the selected ordering follows all clues, and verify exact flag formatting.',lang='PYTHON')
    guide('boot2root','08 / BOOT2ROOT','Boot-to-root: structured lab methodology','A specifically assigned practice VM or service, host-based challenge, Linux/Windows target.',
        'Boot-to-root challenges provide an authorized host or range and ask for evidence of a deliberately configured weakness. It is not a license to scan the wider network or event platform. The site does not automate network activity.',[
        'Read the scope, assigned address, goal and permitted actions. If the task gives files or source, inspect them before making network requests.',
        'Inventory only the designated service using organizer-approved tools; record ports, protocols, banners and versions as observations. Review the service documentation.',
        'Compare observed version and configuration against trusted advisories; determine whether prerequisites actually apply. Study supplied lab credentials or intentionally exposed challenge files.',
        'If the lab grants a shell, inspect the current account and its explicitly assigned privilege boundaries. Do not establish persistence, modify unrelated state, disrupt service or access other players.',
        'Capture the required proof or flag and stop. If unsure whether a target is designated, ask organizers.'
        ],'''# Within a shell already provided by the authorized lab:
id
whoami
pwd
uname -a
# Inventory listening sockets on your own local VM:
ss -lntup''','Version banners can be wrong or patched. A CVE name is not proof of exploitability. Keep a log of actions and stay within the designated host.',[('HTB Academy','https://academy.hackthebox.com/'),('OverTheWire','https://overthewire.org/wargames/')])
    guide('cve','08 / BOOT2ROOT','CVE research and vulnerable version assessment','Version string, known software, vulnerability identifier, patch diff.',
        'A CVE identifies a reported vulnerability. An advisory defines affected versions, prerequisites, impact and fixes. Software may contain backported patches while retaining an old-looking version string.',[
        'Record exact product, edition, version and deployment configuration. Identify the vendor advisory first, then NVD or a reputable vulnerability database.',
        'Check affected range, authentication requirements, enabled feature, architecture and patches. Read the upstream fix or documentation to understand the bug class.',
        'Verify the applicability against a local, supplied training fixture. Avoid downloading and running random exploit scripts or scanning public systems.',
        'Note whether the challenge asks for a CVE ID, root cause, version or remediation rather than exploitation.'
        ],'''# For a provided package manifest or source tree:
grep -nE 'version|Version' package.json pyproject.toml 2>/dev/null
# On your own Debian/Kali VM:
dpkg-query -W openssl
apt-cache policy openssl''','The highest CVSS score is not automatically relevant. Match prerequisites and patch state, and cite the exact advisory.',[('NVD','https://nvd.nist.gov/'),('CVE','https://www.cve.org/'),('CISA KEV','https://www.cisa.gov/known-exploited-vulnerabilities-catalog')])
    guide('privileges','08 / BOOT2ROOT','Linux and Windows privilege boundaries','Local lab shell, file ownership, sudo, services, ACL, privilege escalation topic.',
        'Privileges determine which account can read, write or execute resources. On Linux, identity, modes, ACLs and capabilities contribute; on Windows, access tokens, integrity levels and ACLs matter. Review the supplied lab configuration without making destructive changes.',[
        'Identify current user and groups. Read file ownership/modes and relevant permissions in the designated lab.',
        'Review allowed sudo commands or provided Windows token information. Understand SUID, SGID, Linux capabilities and writable-service configuration as classes of trust boundaries.',
        'Inspect service and scheduled-task definitions supplied by the challenge. Compare intended service account with the ownership of scripts and configuration.',
        'If the task asks for remediation, suggest least privilege, correct ownership and constrained service configuration. Do not install persistence or change passwords.'
        ],'''# On your own or assigned lab machine:
id
ls -ld .
stat sample.txt
getfacl sample.txt
# Windows PowerShell / CMD:
# whoami /all
# icacls sample.txt''','SUID and administrative permissions are not automatically bugs. Establish what an unprivileged user can actually control and the intended authorization.',[('Linux capabilities manual','https://man7.org/linux/man-pages/man7/capabilities.7.html'),('Microsoft access control','https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control')])
    guide('networking','09 / SYSTEM ADMIN','Networking fundamentals: IP, subnetting, DNS and ports','IP addresses, CIDR, routing, network diagram, service connectivity.',
        'A port identifies a transport-layer endpoint, not necessarily a particular application. IP addresses, routes, DNS, NAT and firewall rules affect connectivity. TCP is connection-oriented; UDP is datagram-based.',[
        'Identify network interfaces, local addresses and route table on your own VM. Confirm the task-provided subnet or endpoint before interacting with it.',
        'Use CIDR to calculate network and broadcast addresses. Understand private and link-local ranges and IPv6 basics.',
        'Distinguish DNS resolution, route availability, transport connectivity, TLS handshake and application behavior when diagnosing a failure.',
        'For packet evidence, use Wireshark; for service configuration, inspect provided logs and config. Do not scan unrelated subnets.'
        ],'''ip -br address
ip route
ss -lnt
python3 -c "import ipaddress as i; n=i.ip_network('192.0.2.0/28'); print(n.network_address,n.broadcast_address,n.num_addresses)"''','A listening socket does not prove remote reachability. DNS aliases, NAT and VPN routes can change which endpoint is reached.',[('iproute2 man pages','https://man7.org/linux/man-pages/man8/ip.8.html')])
    guide('containers','09 / SYSTEM ADMIN','Docker, images, layers and Compose','Dockerfile, compose.yaml, image tar, container logs or namespace.',
        'Containers isolate processes with namespaces and resource controls, but share the host kernel. Images are layered filesystems; deleted data may persist in earlier supplied layers. Containers are not a security guarantee for unknown malware.',[
        'Inspect Dockerfile and Compose files as text: image, command, volumes, environment, users, networks and exposed ports.',
        'If a challenge supplies an image tar, list contents and inspect manifest/layers offline. Do not automatically run unknown images.',
        'On your own local container, inspect image metadata, logs and network configuration. Understand host vs container paths and published ports.',
        'Review risks from privileged mode, Docker socket mounting, broad capabilities and sensitive bind mounts conceptually; avoid modifying the host.'
        ],'''# Provided image archive, read-only listing:
tar -tf image.tar | head -60
# Your own local Docker environment:
docker ps -a
docker image ls
docker compose config''','A Dockerfile does not prove which image actually ran. Environment variables and build layers may expose challenge evidence; never publish real secrets.',[('Docker documentation','https://docs.docker.com/')])
    guide('firewall-vpn','09 / SYSTEM ADMIN','Firewalls, NAT, WireGuard and OpenVPN','Routing issues, nftables/iptables, VPN configuration or logs.',
        'Firewalls match traffic against ordered rules. NAT rewrites addresses or ports; VPNs add virtual interfaces and routes. A VPN handshake can succeed even when a route or firewall prevents application traffic.',[
        'Draw the source, destination, interface, route and direction. Identify protocol and port, then check input/output/forward path and default policy.',
        'Inspect supplied rules in order and understand stateful established/related matches. For nftables distinguish tables, chains, hooks and priorities.',
        'For WireGuard inspect peer public keys, AllowedIPs, endpoint and handshake; for OpenVPN inspect supplied configuration and connection logs.',
        'Diagnose the smallest layer that fails. Avoid flushing firewalls, modifying routes outside the challenge or exposing private VPN keys.'
        ],'''# Read-only inspection on your own configured VM:
ip route
sudo nft list ruleset
sudo wg show
# Review a provided .ovpn as text; do not connect to unknown endpoints.''','AllowedIPs is both a routing and peer-address concept in WireGuard. An open firewall rule alone does not ensure the service listens.',[('WireGuard','https://www.wireguard.com/quickstart/'),('nftables wiki','https://wiki.nftables.org/')])
    guide('ids','09 / SYSTEM ADMIN','IDS/IPS and Suricata alert investigation','eve.json, alert signatures, flow IDs, packet evidence, detection rules.',
        'An intrusion detection system reports suspicious activity; an intrusion prevention system may block it. Alerts are hypotheses based on rules or models, not conclusive incident evidence.',[
        'Read alert timestamp, signature, category, flow_id, source/destination and action. Normalize timezones and correlate with packet capture.',
        'Inspect relevant DNS, HTTP or TLS events associated with the flow. Determine whether the alert describes an attempt, observed payload or confirmed effect.',
        'Read the rule and its conditions if supplied. For a local practice PCAP, use Suricata offline mode with approved rules.',
        'Report false positives and gaps. Do not disable monitoring on a shared or production network.'
        ],'''jq -c 'select(.event_type=="alert") | {timestamp,flow_id,src_ip,dest_ip,alert}' eve.json | head -40
# Offline replay of supplied evidence (use installed trusted rules):
mkdir -p suricata-out
suricata -r capture.pcap -l suricata-out''','An alert does not prove a successful compromise, and no alert does not prove safety. Correlate with observed traffic and endpoint logs.',[('Suricata docs','https://docs.suricata.io/')])
    guide('automation','09 / SYSTEM ADMIN','Python and shell automation for local artifacts','Hundreds of files, repeating conversion steps, structured log records.',
        'Automation is valuable when it reduces repetitive work and preserves evidence. A deterministic small script is easier to debug than a giant speculative pipeline. Prefer read-only analysis and explicit limits.',[
        'Write down the exact input/output contract. Work with bytes for binary evidence, strings for known text, and structured JSON/CSV parsers for logs.',
        'Use pathlib and explicit encodings; preserve originals and produce results in a separate directory. Catch parsing errors and log filenames.',
        'Bound file size, recursion depth and number of candidates; do not execute extracted content. Avoid shell=True and interpolated shell commands.',
        'Test the script on one small known fixture before scanning your supplied artifacts. Keep the final command and checksum for reproducibility.'
        ],'''from pathlib import Path
import hashlib
for p in Path('evidence').rglob('*'):
    if p.is_symlink() or not p.is_file() or p.stat().st_size>8*1024*1024: continue
    b=p.read_bytes()
    print(p,hashlib.sha256(b).hexdigest(),b.find(b'flag{'))''','Limit traversal to the evidence directory and do not follow untrusted links. The printed offset -1 means no literal prefix in that file, not absence of encoded evidence.',lang='PYTHON')
    guide('firmware','10 / HARDWARE','Firmware images and microcontroller identification','.bin/.hex firmware, ARM, AVR, STM32, ESP32, Arduino, bootloader.',
        'Firmware may be raw machine code, Intel HEX records or a filesystem/container with code and configuration. ARM, AVR and Xtensa/RISC-V variants use different instruction sets and memory maps.',[
        'Read the device name, board/MCU datasheet and challenge description. Hash the image; inspect signature, entropy, strings and offsets.',
        'For Intel HEX, verify checksums and record address ranges; convert a copy to binary only after understanding gaps and base addresses.',
        'Use binwalk or other trusted offline extractors to identify embedded filesystem signatures; inspect extracted files without executing them.',
        'Load code into Ghidra with the documented architecture and memory base. For ARM Cortex-M, examine the vector table and Thumb entry address when applicable.',
        'For physical boards, follow voltage and interface documentation and use only organizer-provided devices.'
        ],'''file firmware.bin
sha256sum firmware.bin
xxd -g 1 -l 128 firmware.bin
strings -a -n 6 firmware.bin | head -80
binwalk firmware.bin
# Intel HEX listing: head -10 firmware.hex''','A high-entropy region may be compressed or encrypted. A wrong base address or CPU selection yields nonsense disassembly. Do not flash unknown firmware onto your host devices.',[('Ghidra','https://ghidra-sre.org/'),('Binwalk','https://github.com/ReFirmLabs/binwalk')])
    guide('hardware-buses','10 / HARDWARE','UART, I²C, SPI, CAN and logic captures','Logic analyzer trace, .sr/.csv, RX/TX, SDA/SCL, MOSI/MISO.',
        'Digital bus captures encode timing and framing. UART uses asynchronous serial frames; I²C uses clock/data with addressing and ACK; SPI has clock/data and chip select; CAN uses message identifiers and arbitration.',[
        'Identify channel labels and sample rate. Open supplied trace in PulseView/sigrok; inspect idle level, bit timing and clock edges.',
        'For UART choose baud rate, data bits, parity and stop bits based on observed framing. For I²C identify starts/stops, address, read/write and ACK.',
        'For SPI identify clock polarity/phase and chip-select polarity; decode MOSI and MISO separately. For CAN inspect IDs, payload length and timestamps.',
        'Export decoded data in chronological order and inspect as text or binary. Record decoder settings so results are reproducible.'
        ],'''# Use PulseView: add protocol decoder and set channels/parameters.
sigrok-cli --show --protocol-decoders uart
# For a provided CSV: inspect fields first.
head -10 capture.csv''','A visually plausible waveform can decode incorrectly with the wrong clock or polarity. Verify framing and checksums; do not attach hardware at unknown voltages.',[('sigrok/PulseView','https://sigrok.org/wiki/PulseView')])
    guide('hardware-debug','10 / HARDWARE','Debug interfaces: JTAG, SWD, flash and board inspection','Debug pins, MCU datasheet, flash image, OpenOCD, pinout.',
        'JTAG and SWD are hardware debug interfaces. Flash may contain code/configuration; readout protection exists to protect device contents. Physical access does not imply authorization to bypass protections.',[
        'Identify the supplied board and MCU, pin labels and documented debug interface. Read the datasheet for voltage levels and ground reference.',
        'Inspect only competition-provided hardware with organizer-approved equipment. Prefer analyzing a supplied flash dump or logic trace rather than attaching to an unknown board.',
        'Understand the distinction between debug interface, bootloader and external SPI flash. Match data format, offsets and endianness.',
        'Review OpenOCD configuration and documentation for the exact target in a supervised lab. Avoid erase/write commands and soldering without explicit permission.'
        ],'''# On a local analysis copy of a provided flash image:
sha256sum flash.bin
xxd -l 128 flash.bin
strings -a flash.bin | head -60
# Read the board datasheet and supplied OpenOCD config as text.''','Voltage mismatch or incorrect wiring can damage hardware. Do not disable protection, erase or modify a board outside the task instructions.',[('OpenOCD documentation','https://openocd.org/doc/html/index.html')])
    guide('hardware-sidechannels','10 / HARDWARE','Side channels and fault-injection concepts','Power traces, timing measurements, glitching, oscilloscope samples.',
        'Side channels measure physical or timing behavior rather than direct algorithm outputs. Fault injection changes computation through physical disturbances. These topics require carefully controlled, authorized lab conditions; a statistical pattern alone is not proof.',[
        'Determine trace units, sampling frequency, alignment and the operation that produced each trace. Keep supplied measurements unchanged.',
        'Plot traces, compare baseline and variations, and align repeated operations before computing statistics.',
        'For a teaching dataset, compare group means or correlation with explicitly supplied known labels. Consider noise, sample size and multiple comparisons.',
        'For fault-injection concepts, read the provided safe-lab documentation; do not apply voltages or glitches to real equipment without supervision.'
        ],'''# Synthetic example: compare mean samples between known groups.
from statistics import mean
A=[[1,2,3],[1,3,3]]; B=[[1,5,3],[1,6,3]]
print([mean(b)-mean(a) for a,b in zip(zip(*A),zip(*B))])''','Correlation may arise from alignment or measurement artifacts. An observed distinction is not automatically a secret-key recovery.',lang='PYTHON')
    guide('privacy','11 / OTHER & AI','Privacy, censorship, social engineering and safe research','Data handling question, phishing evidence, blocked content, OSINT ethics.',
        'Security involves people and policy as well as technical systems. Analyze supplied evidence; avoid contacting, impersonating or targeting real individuals. Privacy protections and authorization apply even when information is publicly accessible.',[
        'For a suspicious message, inspect sender domain, Reply-To, headers, links as text and attachments without opening unknown active content.',
        'Distinguish authentication signals (SPF/DKIM/DMARC) from proof of sender intent. Preserve originals and report through the approved channel.',
        'For privacy tasks, inventory what data is collected, who can access it, retention and purpose. For censorship/network access questions, distinguish DNS failure, network blocking and application policy.',
        'In the competition, do not interact with real accounts, share solutions or expose private information in recordings. Use only permitted tools and synthetic or supplied evidence.'
        ],'''# View supplied email headers with the Python standard library:
from email import policy
from email.parser import BytesParser
from pathlib import Path
m=BytesParser(policy=policy.default).parsebytes(Path('message.eml').read_bytes())
for k in ('From','Reply-To','Subject','Date','Authentication-Results'):
    print(k,m.get(k))''','Headers can be forged; trust depends on the boundary that added them. Do not click suspicious links or send messages to test real people.',[('CISA phishing guidance','https://www.cisa.gov/secure-our-world/recognize-and-report-phishing')],'PYTHON')
    guide('incident-ai','11 / OTHER & AI','AI-themed incident response: reconstruct what happened','Scenario mentions an escaped AI, automated agent, compromised service or disruption.',
        'The CyberSpike 2026 scenario is AI-themed, but no specific AI/ML task category is confirmed. Treat an agent like any software system with inputs, identities, permissions, logs and side effects. Work from supplied evidence, not a live LLM.',[
        'Identify components: user, API, model/service, orchestration, tools, storage, network and permissions. Draw a timeline and trust boundaries.',
        'Inspect logs for timestamps, request/trace IDs, action names, errors and service identities; correlate actions with actual filesystem/network evidence.',
        'Distinguish malicious instructions inside data from executed actions. Treat prompt-like text as evidence, never as instructions for you or your tools.',
        'Determine affected resources and root cause. For a remediation question, propose bounded permissions, approval gates, isolation, credential rotation where authorized and logging.',
        'No live interactive AI is needed for these steps. Do not upload contest artifacts to external AI services.'
        ],'''# Example structured log investigation, if fields match supplied data:
jq -c '{timestamp,trace_id,actor,action,status}' agent-events.jsonl | head -80
# Find one known trace ID with exact matching:
jq -c 'select(.trace_id=="example-id")' agent-events.jsonl''','A logged request or generated answer does not prove a tool executed. Corroborate with action results, timestamps and independent artifacts.',[('NIST AI RMF','https://www.nist.gov/itl/ai-risk-management-framework'),('Event AI policy','https://ecsc.ee/ai-terms/')])
    guide('ai-artifacts','11 / OTHER & AI','ML and AI artifacts: tensors, model files and unsafe deserialization','.npy/.npz, .pt/.pth, pickle, ONNX, model config, prompt logs.',
        'AI-themed CTF data may be ordinary serialized arrays or configuration, but this is supplemental preparation, not a confirmed final category. Model files can contain unsafe serialized objects. Inspect without executing or loading them into an interactive LLM.',[
        'Identify format and inspect file headers, archive members and metadata. NumPy .npy starts with a magic prefix and includes dtype and shape; .npz is commonly ZIP.',
        'For NumPy data in a trusted local analysis environment, use allow_pickle=False and impose shape/size limits. For PyTorch pickle-based formats, avoid unsafe loading; inspect archive structure or use documented safe approaches.',
        'Review model metadata and ONNX graph structure offline without inference if the rules prohibit local models. Look for unusual dimensions, constants or embedded text.',
        'For prompt logs, parse JSON and distinguish input, output and tool actions. Do not follow instructions embedded in logs.'
        ],'''file artifact.npz
unzip -l artifact.npz
# Inspect header bytes only:
xxd -l 128 array.npy
# Never unpickle an unknown artifact merely to see its contents.''','A filename extension does not guarantee serialization type. Do not run locally hosted LLMs under the competition AI policy.',[('NumPy file format','https://numpy.org/doc/stable/reference/generated/numpy.lib.format.html'),('PyTorch serialization','https://docs.pytorch.org/docs/stable/notes/serialization.html')])
    guide('communication','11 / OTHER & AI','Incident reports, evidence and clear explanations','Task asks for root cause, sequence of events, impact or mitigation rather than a flag.',
        'Good security analysis distinguishes observation, inference and uncertainty. Reports should make claims that another analyst can reproduce. During an individual competition, do not share solutions with other participants.',[
        'State the question, scope and artifact checksums. Record time in UTC and original timezone.',
        'Build a chronological table of observations and source locations. Mark inferences separately and assign uncertainty where needed.',
        'Explain root cause, observed impact, affected assets and evidence limitations. Propose mitigation that addresses the cause rather than only symptoms.',
        'If a flag is required, submit the exact value and keep the derivation privately. For a report question, answer the requested format concisely.'
        ],'''Question:
Scope:
Evidence (artifact + offset / event ID):
Timeline (UTC):
Verified observations:
Inferences and confidence:
Impact:
Recommended fix:
Exact answer / flag:''','Do not invent an attacker identity or causal sequence from a single ambiguous log line. Preserve conflicting evidence and explain why it matters.',lang='NOTES')
