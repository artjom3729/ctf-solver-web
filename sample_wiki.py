"""Synthetic reference guides motivated by the supplied sample set; no actual secrets or flags."""
def add_samples(article,p,h,ls,c,t,links):
    article('sample-triage','00 / START HERE','Five artifact patterns: a practical triage drill','Use when: you receive a bundle containing email, a recipe, hex, signature JSON and certificates.',
        p('Do not assume that a single decoding algorithm can solve every task. A bundle may contain independent challenges. Workbench v4 runs a bounded structured-extraction lane ahead of the generic cipher beam; this prevents a ZIP member or MIME attachment from being displaced by thousands of random-looking guesses.'),
        t(('Artifact','First investigation','Expected evidence'),('EML','Parse MIME, extract attachments, inspect PNG EOF','A real file member and its extraction chain'),('Recipe prose','Look for Chef language keywords','Stack values emitted in the specified order'),('Hex string','Decode hex; compare known flag prefix','A repeated XOR period consistent with the crib'),('Signature JSON','Group r values; inspect algorithms and KDF','Authenticated report, not merely readable text'),('Certificates plus API instructions','Inspect certificate metadata and challenge rules','Service-dependent task; cannot prove its final answer offline')),
        ls('Upload a complete archive with depth 4 or split it into individual artifacts for faster analysis. Enter the exact prefix including the opening brace if known.','Read the evidence label next to a candidate. Authenticated plaintext and exact extracted output rank above heuristic matches. A valid tag proves the decryption under the recovered key, not acceptance by a competition scoreboard.','If you see a key or certificate, do not paste it into third-party tools or commit it to your public GitHub repository. Reports may contain sensitive input bytes.','For a service-dependent task, read the supplied protocol and confirm the authorized scope. The Workbench never contacts a challenge server.'))
    article('mime-attachment','02 / FORENSICS','EML, MIME attachments and appended file containers','Use when: an email contains a normal-looking image or other attachment.',
        p('An EML file is a serialized email. MIME multipart boundaries separate body parts. Content-Transfer-Encoding describes how bytes are represented for transport, often Base64 or quoted-printable. Decode the transfer encoding before looking for file signatures; do not open active HTML or follow links in the email.'),
        c('''from email import policy
from email.parser import BytesParser
from pathlib import Path
m = BytesParser(policy=policy.default).parsebytes(Path("message.eml").read_bytes())
for i, part in enumerate(m.walk()):
    if part.is_multipart():
        continue
    payload = part.get_payload(decode=True)
    if payload is not None:
        print(i, part.get_content_type(), part.get_filename(), len(payload))
        # Use a generated name, not an untrusted attachment path.
        Path(f"part-{i}.bin").write_bytes(payload)''','PYTHON'),
        h('PNG end-of-file check'),p('PNG is a signature followed by chunks: 4-byte big-endian length, 4-byte type, payload and 4-byte CRC. IEND must be the final PNG chunk; a valid image viewer can ignore bytes following it. Parse the chunk boundaries instead of searching for the string IEND arbitrarily.'),
        c('''from pathlib import Path
b = Path("part-2.bin").read_bytes()
assert b.startswith(bytes.fromhex("89504e470d0a1a0a"))
i = 8
while i + 12 <= len(b):
    n = int.from_bytes(b[i:i+4], "big")
    typ = b[i+4:i+8]
    end = i + 12 + n
    if end > len(b):
        break
    if typ == b"IEND" and n == 0:
        print("Trailing bytes:", len(b)-end)
        Path("trailer.bin").write_bytes(b[end:])
        break
    i = end''','PYTHON'),
        c('''file trailer.bin
xxd -l 32 trailer.bin
unzip -l trailer.bin
# Read a known member by name, without extracting arbitrary paths:
unzip -p trailer.bin flag.txt'''),
        p('A ZIP local file signature is 50 4b 03 04. A trailing ZIP can be compressed, so strings alone may miss the flag. Workbench extracts MIME parts, parses IEND and reads ZIP members in memory. Depth 3 from the email or 4 from an outer ZIP is sufficient for this chain.'))
    article('chef-language','06 / OSINT & MISC','Chef esoteric programming language: recipes as programs','Use when: a recipe has unusual ingredient quantities, mixing bowls, liquefy and pour instructions.',
        p('Chef is an esoteric programming language in which ingredient quantities represent numbers and mixing bowls act as stacks. A recipe that appears to be natural language may actually be source code. A bowl is last-in first-out; inserting letters in reverse order can make the output read normally.'),
        t(('Instruction','Meaning in the supported subset'),('65 g flour','Ingredient flour has integer value 65'),('Put flour into the 1st mixing bowl.','Push value onto bowl 1'),('Liquefy contents of the 1st mixing bowl.','Treat values as character codes'),('Pour contents of the 1st mixing bowl into the 1st baking dish.','Copy the stack into the output dish'),('Serves 1.','Print the first dish')),
        c('''ingredients = {"flour": 72, "sugar": 73}
stack = []
# Put sugar, then flour into the bowl.
stack.append(ingredients["sugar"])
stack.append(ingredients["flour"])
print(bytes(reversed(stack)).decode("ascii"))  # HI''','PYTHON'),
        p('The automatic interpreter handles this exact one-bowl, one-dish, byte-valued subset. It rejects unsupported instructions rather than running arbitrary code or pretending to implement all of Chef. Recipes with arithmetic, loops, multiple bowls, auxiliary recipes, mixing, or dry-output behavior require a fuller interpreter or careful manual tracing.'),
        links(('Chef language description','https://esolangs.org/wiki/Chef')))
    article('xor-crib-period','01 / CRYPTO & TEXT','Known-prefix repeating XOR and short-period recovery','Use when: hex ciphertext is short, an expected flag format is known, and single-byte XOR fails.',
        p('For repeating XOR, ciphertext byte C[i] equals plaintext byte P[i] XOR key byte K[i mod L]. A known plaintext prefix reveals the corresponding key bytes. If the prefix is longer than the key period, the recovered bytes should repeat. A complete prefix alone does not prove that the resulting plaintext is correct.'),
        c('''plain = b"flag{synthetic_example}"
key = b"CODE"
ct = bytes(x ^ key[i % len(key)] for i, x in enumerate(plain))
prefix = b"flag{"
crib = bytes(x ^ y for x, y in zip(ct, prefix))
for length in range(1, len(crib)):
    k = crib[:length]
    if all(v == k[i % length] for i, v in enumerate(crib)):
        candidate = bytes(x ^ k[i % length] for i, x in enumerate(ct))
        if candidate.startswith(prefix) and candidate.endswith(b"}"):
            print(length, candidate)''','PYTHON'),
        ls('Decode the hex first, otherwise you are XORing ASCII hex characters instead of the original bytes.','The Workbench assumes the flag starts at byte zero for this bounded crib method. A longer key, nonzero offset, additional encryption or no known prefix can defeat it.','In an archive, the Workbench may infer a prefix from a complete structured sibling output; inspect that inference and specify the prefix explicitly when known.','Re-encode with the candidate key to verify the bytes, and check the whole recovered token. A forced prefix or re-encryption alone is not independent confirmation.'))
    article('ecdsa-report','01 / CRYPTO & TEXT','ECDSA nonce reuse and authenticated encrypted reports','Use when: a JSON record contains ECDSA signatures, a curve, public key and an AES-GCM sealed report.',
        p('ECDSA signatures contain (r,s). Repeated r across distinct signed messages suggests a repeated nonce or its negation. This is a mathematical weakness of the supplied challenge signatures, not a general way to break correctly generated ECDSA keys. Workbench recognizes the explicit P-256/SHA-256 sample schema, confirms the recovered scalar against the included public key, and authenticates the AES-GCM tag before releasing plaintext.'),
        h('Investigation'),ls('Check that the curve and hash algorithm are explicitly specified. Hash the exact UTF-8 message bytes, without adding line breaks or changing whitespace.','Group signatures by r; ignore duplicates of the identical message. Low-S normalization can make two signatures use opposite signs, so a repeated r by itself is not sufficient.','For a local synthetic puzzle, derive the candidate scalar from the ECDSA equations using modular arithmetic. Verify its public point and the nonce point before interpreting any decrypted data.','Read the key derivation literally. A 32-byte unsigned big-endian scalar is different from its hexadecimal text, decimal text or variable-length representation.','For AES-GCM, verify the authentication tag and use the exact IV and associated data. Reject failures; readable-looking plaintext without authentication is not equivalent.'),
        c('''# Inspect a local challenge JSON without displaying private values.
import json, collections
from pathlib import Path
e = json.loads(Path("evidence.json").read_text())
by_r = collections.defaultdict(list)
for i, row in enumerate(e["signatures"]):
    by_r[int(row["r"], 16)].append(i)
print("Repeated r groups:", [v for v in by_r.values() if len(v)>1])
print("Report algorithm:", e["sealed_report"]["algorithm"])''','PYTHON'),
        p('The built-in reference AES implementation is for small deterministic CTF fixtures, not a production crypto library. It is tested against AES and GCM known-answer vectors and rejects tampered tags. Other curves, hashes, nonce-bias attacks, arbitrary KDFs and unrelated report schemas require separate analysis. Do not apply recovered keys to real services or use this as a signing tool.'))
    article('mtls-artifacts','09 / SYSTEM ADMIN','Client certificates, TLS and service-dependent tasks','Use when: an archive provides .crt, .key, ca.pem and API instructions.',
        p('Mutual TLS (mTLS) authenticates both peers with certificates. The certificate is generally public; the private key is sensitive. A CA certificate is a trust anchor, not a private key. A valid chain does not necessarily authorize every route: server-side application authorization is a separate boundary.'),
        t(('File','Purpose'),('client.crt','Client certificate and public key'),('client.key','Private key; keep local and never publish'),('ca.pem','Trusted CA certificate or chain'),('API instructions','Protocol, permitted roles and routes; read scope carefully')),
        h('Local inspection only'),c('''# Inspect public metadata, without printing private-key bytes:
openssl x509 -in client.crt -noout -subject -issuer -dates -serial
openssl x509 -in ca.pem -noout -subject -issuer
openssl verify -CAfile ca.pem client.crt
# Compare the two public-key fingerprints locally:
openssl x509 -in client.crt -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum
openssl pkey -in client.key -pubout -outform DER | sha256sum'''),
        p('Matching public-key hashes show that the supplied private key corresponds to the certificate. They do not prove an application role or grant access to restricted exports. A TLS-version restriction, request framing, and endpoint availability are service-specific constraints. The Workbench intentionally performs no network connections, does not impersonate another certificate, and cannot recover a flag held only in a live response. Use the actual authorized challenge instructions and scope for any manual service interaction. Keep the original ZIP and all analysis exports out of a public GitHub repository.'))
