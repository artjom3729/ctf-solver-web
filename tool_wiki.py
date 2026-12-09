from tool_catalog import TOOLS, LIBRARIES
import re

def slug(name): return 'tool-'+re.sub(r'[^a-z0-9]+','-',name.lower()).strip('-')

def add_tools(article,p,h,ls,c,t,links):
    article('native-tool-guide','07 / REFERENCE','Native toolkit: choose browser or Kali mode','Use when: a format needs a dedicated utility or you want to check your installations.',
        p('GitHub Pages runs the pure Python decoder in WebAssembly and offers format-based recommendations. It cannot launch Linux binaries or inspect the host environment. Local mode uses the same decoder, optionally followed by fixed read-only inspection commands in a disposable VM.'),
        c('python3 scripts/check_tools.py\npython3 server.py --native-tools'),
        ls('Install software and offline documentation ahead of time; check your distribution package names using apt-cache search.','Native mode never runs an uploaded binary, scans a remote host, tries passwords or launches GUI programs. It does not execute command lines copied from wiki pages.','Run as an ordinary user in an isolated Kali VM. Third-party parsers are not sandboxed and may have security bugs.','Read native output status and provenance. Missing, timed-out, truncated or failed outputs are not proof that evidence is absent.'),
        t(('Example artifact','Next tools'),('ELF','readelf, objdump, Checksec, Ghidra'),('PCAPNG','TShark, Wireshark'),('PNG','pngcheck, zsteg, Tesseract'),('JSON','jq, Python'),('Unknown data','strings, xxd, Binwalk'),('Disk or RAM image','fls, icat, Autopsy, Volatility 3')),
        links(('ECSC Estonia skills','https://ecsc.ee/oskused/'),('General competition terms','https://ecsc.ee/terms/'),('AI Policy','https://ecsc.ee/ai-terms/')))
    article('official-rules-check','00 / START HERE','Official skills and rules: final preparation check','Use when: deciding whether a tool or reference is allowed.',
        p('The official skills page describes ten broad training areas: binary exploitation, reverse engineering, crypto, web, forensics, boot-to-root, administration, miscellaneous, hardware and other security topics. It is not a list of guaranteed final tasks.'),
        p('General terms permit prepared references and private tools unless restricted by event-specific terms. Individual competition participants must work independently; do not attack the game platform, interfere with other contestants or share solutions during the event. When the AI Policy applies, pregenerated materials and pre-event AI-assisted preparation are permitted; interactive LLM use is not.'),
        ls('Check the actual event instructions and scope before running any utility.','If the AI Policy applies, record all screens as required and retain the recording according to event terms.','No interactive model is used in this repository. Disable AI features in other tools and search engines where required.','Do not publish supplied artifacts, secrets or reports containing actual competition flags.'),
        links(('Official skills','https://ecsc.ee/oskused/'),('General terms','https://ecsc.ee/terms/'),('AI Policy and recording setup','https://ecsc.ee/ai-terms/')))
    native={'Binwalk','zsteg','Checksec','strings','readelf','objdump','patchelf','ExifTool','pngcheck','Tesseract','TShark','tcpdump','jq','SQLite3','xxd','FFmpeg'}
    for tool in TOOLS:
        name=tool['name']; mode='Selected fixed native inspection available in opted-in local mode' if name in native else 'Manual use; not launched by the analyzer'
        if name=='FFmpeg': mode='Local ffprobe metadata inspection only; FFmpeg itself is manual'
        if name=='SQLite3': mode='Local read-only schema inspection; existing internal SQLite parser may recover records'
        article(slug(name),'13 / TOOLS — '+tool['group'].upper(),name+': practical field guide','Use when: '+tool['cue']+'.',
            h('Recognition and workflow'),p(tool['workflow']),h('First command or manual action'),c(tool['command']),h('Interpreting results'),p(tool['evidence']),
            p('Integration: '+mode+'. Check installation with the inventory script; validate on a harmless sample before the event. The example is not an instruction to run on unrelated systems.'))
    article('python-environment','07 / REFERENCE','Python environment: 24 optional libraries','Use when: preparing an offline Python environment or selecting a library for a challenge.',
        p('This is a proposed 24-library list, not a reconstruction of a previously supplied exact list. Libraries are optional and are not installed automatically. The original Workbench engine remains dependency-free.'),
        c('python3 -m venv .venv\nsource .venv/bin/activate\npython -m pip install -r requirements-optional.txt\npython scripts/check_tools.py\npython -m pip check'),
        p('Install in advance and test in the same interpreter used during the event. Some packages need native system dependencies or wheels. Do not mix pip installs with the system Python. Download wheels in advance only after testing on the target architecture.'),
        t(('Library','Purpose'),*((n,role) for n,_,role,_ in LIBRARIES)))
    for name,dist,role,example in LIBRARIES:
        article(slug(name+' Python'),'14 / PYTHON LIBRARIES',name+' Python library','Use when: '+role+'.',
            p('Package distribution: '+dist+'. Optional local Python environment; not required by the GitHub Pages decoder.'+(' The local native analyzer uses this together with Pillow and NumPy for optional QR recognition.' if name in ('OpenCV','Pillow','NumPy') else '')),h('Minimal known-input smoke test'),c(example,'PYTHON'),
            p('Run the snippet on your own known inputs before using the library on a challenge. Check its output, data types and any exceptions. The tool inventory checks installed package metadata only; it does not guarantee imports or native dependencies work.'),
            p('Use the task constraints to select a library. A library does not automatically identify the intended solution; preserve the input, record assumptions and independently verify any candidate.'))
