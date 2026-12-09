# Historical evidence audit — 2022–2026

Reviewed 5 December 2026. ICC means International Cybersecurity Challenge, the global ENISA competition. This audit is a source inventory and a selective technique review; not a download, execution or full solution of all historical problems. No real historical flag database is included. The two public 2025 companion-game clues are regression tests; all brace-delimited flags in fixtures are synthetic. Challenge endpoints are historical references, not authorized targets. Source availability and permissions can change.

## Evidence inventory

| Event | Edition | Evidence reviewed | Strength / limitation | Relevant additions |
|---|---|---|---|---|
| CyberSpike | 2022 | [Organizer archive](https://sites.google.com/view/kyberolympia/ajalugu/v%C3%B5istlus-2022/kybernaaskel22), [preliminary-round report](https://www.targaltinternetis.ee/en/news/2023/07/piloting-online-safety-exercises-in-the-framework-of-kuberpuuring-and-kubernaaskel-testing-events/) | Scenario and round metadata; no full handouts | Incident workflow |
| CyberSpike | 2023 | [Organizer record](https://sites.google.com/view/kyberolympia/ajalugu/v%C3%B5istlus-2023/kybernaaskel), [CR14](https://www.cr14.ee/insights/estonias-oldest-hacking-competition-opened-the-cyber-month/) | Event only | General triage |
| CyberSpike | 2024 | [CTF Tech past events](https://ctftech.com/past-events/) | Event only | General triage |
| CyberSpike | 2025 | [Public audience puzzles](https://ctftech.com/teliacboe25-cyberspike25-televaataja-mang/), [final report](https://ctftech.com/teliacboe25-cyberspike25/) | Actual companion puzzles, NOT individual final tasks | Unicode coordinates, nested Base64, archived websites, OSINT |
| CyberSpike | 2026 | [Competition portal](https://sites.google.com/view/kyberolympia/avaleht) | Upcoming final on 10 December; no full prelim archive located | Rules, AI-themed incident triage |
| ECSC | 2022 | [Scoring](https://docs.ecsc2022.eu/scoring/), [A/D intro](https://docs.ecsc2022.eu/ad_intro/) | Formats, hardware and escape-room scoring; no comprehensive jeopardy solutions reviewed | Format comparison |
| ECSC | 2023 | [7Rocky 11 writeups](https://7rocky.github.io/en/ctf/other/ecsc-2023/) | Technique index and not crypto writeup, not all event tasks | Layered decoding, multiprime RSA, ECC, WOTS, LWE |
| ECSC | 2024 | [Official Jeopardy source](https://github.com/ECSC2024/ECSC2024-CTF-Jeopardy), [CINI archive confirmation](https://cybersecnatlab.it/european-cybersecurity-challenge-2024/) | Challenge inventory plus selected examples; not executed | UART/I²C, AD identity evidence, reversing |
| ECSC | 2025 | [Blue Mouse writeup](https://ctf.zeba.dev/2025/ecsc/misc/blue-mouse/writeup/), [forensics writeup index](https://jxkxl.click/archive/) | Actual mouse technique; supply-chain title only | HID plotting, PCAPNG support as adjacent capability, provenance |
| ECSC | 2026 | [Score matrix](https://ecsc.ee/archive/ecsc2026/jeopardy/), [competition handbook](https://handbook.ecsc2026.de/v1.0.12/competition/) | Names and category tags, not full solutions | QR, macro, cache and rootkit triage |
| ICC | 2022 | [Participant writeup](https://dev.jameslowther.com/Writeups/ICC-2022), [A/D archive](https://github.com/us-cyber-team/ICC2022-AD-CTF) | Partial writeups and service archive index | Format comparison |
| ICC | 2023 | [A/D archive](https://github.com/us-cyber-team/ICC2023-AD-CTF), [KOTH archive](https://github.com/us-cyber-team/ICC2023-KOTH) | Archive listings, not all Jeopardy handouts | Format comparison |
| ICC | 2024 | [Jeopardy archive](https://github.com/us-cyber-team/ICC2024-Jeopardy) | 33 named challenges listed; not all individual solutions reviewed | Hardware, BLE, forensic and crypto practice |
| ICC | 2025 | [Jeopardy problems](https://github.com/ctfplatform/icc-2025-jeopardy-problems) | Archive category tree; some subfolders could not be opened during review | Cloud, AI, blue team |
| ICC | 2026 | [Event report](https://www.cyberdefense.jp/en/news/event/icc2026), [ENISA overview](https://www.enisa.europa.eu/topics/skills-and-competences/skills-development/international-cybersecurity-challenge-icc) | Event/category evidence only; no full problem archive located | General coverage |

## Change-to-evidence trace

| Evidence / pattern | Change | Verification |
|---|---|---|
| Public companion coordinate clue | Valid UTF-8 previews and DMS clue ranking independent of English score | Actual published clue reconstructed and tested |
| Public companion double Base64 | Preserve recursive decoding and non-English candidate | Actual published short encoded clue tested |
| ECSC 2023 not crypto | Improve beam priority for intermediate brace-shaped text, even when prefix is still transformed | Synthetic Base64 + ROT13 fixture; not original problem execution |
| ECSC 2025 Blue Mouse and ICC 2024 BLE category | Packet-oriented guidance and new PCAPNG reader | Synthetic packet and UDP-stream fixtures; no real mouse capture tested; visual reconstruction manual |
| ECSC 2026 cache/macros titles, ICC 2025 blue-team category | Optional SQLite rows, nested JSON, JSONL, JPEG metadata, hex-dump extraction as general file-analysis tools | Synthetic fixtures; no claim these solve the named events |
| ECSC 2024/2026 reverse tasks | Byte addition, endian word reversal, hex integer and byte arrays | Synthetic reversible puzzles |
| Broader forensics/steganography | BMP LSB, data URI, PEM body, Unicode normalization, acrostics | Synthetic fixtures; not inferred specific historical solutions |

The 19 new wiki guides are original explanations and toy exercises. External challenge repositories are linked rather than copied or executed. This is intentionally a bounded local artifact analyzer, not a network scanner, exploit runner, arbitrary modern-encryption cracker, OCR engine or complete protocol dissector. Historical practice links may require network access; the wiki text itself is offline.
