"""Pure format-based suggestions, available offline in both deployments."""
import re

def recommendations(kind, filename, data):
    n=filename.lower(); k=kind.lower(); out=[]
    def add(*names):
        for name in names:
            if name not in out: out.append(name)
    add('strings','xxd','Binwalk')
    if 'elf' in k or 'executable' in k or 'mach-o' in k or 'webassembly' in k: add('readelf','objdump','Checksec','Ghidra','Radare2','Rizin','Cutter','GDB','GDB multiarch','patchelf')
    if n.endswith(('.apk','.dex','.jar','.class')): add('JADX','Apktool','Java')
    if 'pcap' in k: add('Wireshark','TShark','tcpdump','Scapy','dpkt')
    if 'image' in k or n.endswith(('.png','.jpg','.jpeg','.bmp','.gif','.webp','.tif','.tiff')): add('ExifTool','Tesseract','Pillow','OpenCV')
    if 'png' in k: add('pngcheck','zsteg')
    if 'bmp' in k: add('zsteg','Steghide','Stegseek')
    if 'jpeg' in k: add('Steghide','Stegseek','OutGuess')
    if any(x in k for x in ('audio','riff','ogg','flac')) or n.endswith(('.mp3','.mp4','.wav','.mkv','.avi','.mov')): add('FFmpeg','ExifTool')
    if 'sqlite' in k: add('SQLite3')
    if n.endswith(('.img','.dd','.e01','.raw','.vhd','.vmdk')): add('fls','icat','Autopsy','Foremost','TestDisk')
    if n.endswith(('.mem','.vmem','.dmp')): add('Volatility 3')
    if 'text' in k or n.endswith(('.json','.txt','.hex','.csv','.log')): add('CyberChef','Python 3')
    if data.lstrip().startswith((b'{',b'[')) or n.endswith(('.json','.jsonl')): add('jq')
    if re.fullmatch(rb'[0-9a-fA-F]+',data.strip()) and len(data.strip()) in (32,40,64,96,128): add('John the Ripper','Hashcat')
    if 'rsa' in data[:8192].lower().decode('ascii','ignore') or re.search(rb'(?i)\b(nonce|signature|modulus|ciphertext)\b',data[:8192]): add('SageMath','SymPy','GMPY2','PyCryptodome','Z3')
    if n.endswith(('.doc','.docm','.xls','.xlsm','.ppt','.pptm')): add('oletools','ExifTool')
    if b'HTTP/' in data[:8192] or n.endswith(('.har','.html','.js')): add('Firefox ESR','Burp Suite','jq','Beautiful Soup')
    return out
