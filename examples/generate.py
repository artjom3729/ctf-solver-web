"""Generate synthetic practice artifacts (no real competition flags)."""
from pathlib import Path
import base64, gzip, zipfile
root=Path(__file__).parent
(root/'nested.txt').write_bytes(base64.b64encode(b'flag{layered_example}'.hex().encode()))
(root/'xor.bin').write_bytes(bytes(x^93 for x in b'flag{xor_example}'))
(root/'hidden.bin').write_bytes(b'\x00\x88\xff\x01noise\x00flag{embedded_example}\x00\x05\x99')
with zipfile.ZipFile(root/'container.zip','w',zipfile.ZIP_DEFLATED) as z:
    z.writestr('note.gz',gzip.compress(b'flag{nested_archive}',mtime=0))
(root/'english.txt').write_text('khoor zruog',encoding='utf-8')
print('Practice artifacts created.')
