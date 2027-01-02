---
title: From a Playable MP4 to a Plaintext C2, StormStealer Part 1
description: StormStealer hides its dropper in a playable MP4. Extracting it, mapping its CH builder and plaintext C2 protocol, with YARA, Suricata and Sigma rules.
date: 2027-01-01
pin: true
categories:
  - Malware Analysis
tags:
  - stormstealer
  - infostealer
  - detection-engineering
media_subpath: /assets/img/posts/2027-01-01-FromPlayableMP4ToPlaintextC2
image:
  path: FPM_cover.png
  alt: A video player whose frame is cut open to show the hidden uuid box bytes
---

## Introduction

StormStealer reaches Windows hosts through a chain that hides its last stages inside a playable MP4. Point Wild’s Lat61 team published an analysis of that chain on December 8, 2026. This post starts where that report stops. The carrier technique itself is older: on August 28, 2026, Censys described fake MP4 files that used a `uuid` box to deliver NetSupport Manager. The Hunting section compares both.

What this post adds:

- The layout of the MP4 carrier box and a working extractor, validated end to end against the published hashes.
- The Python dropper behind stage 3. It comes from a configurable builder, referred to here as “CH” after its variable prefix.
- The C2 protocol, reconstructed from a sandbox capture. The configuration travels in plaintext, every stolen artifact is uploaded separately, and the stealer uploads its own debug log.
- Two C2 addresses that were not in the earlier report.
- Suricata, YARA and Sigma rules, each tested against real data.
- A one-year Retrohunt with those rules. The CH builder predates this chain and also delivers NetSupport Manager, and the same crypter sits behind other loaders.

Part 2 will unpack the PE, confirm the protocol in code and look at attribution. This post does not attribute the sample to the “Storm” infostealer that Varonis described in April 2026. The evidence so far is mixed, and the reasons are listed in the C2 section.

## Tools

| Tool | Used for |
| --- | --- |
| VirusTotal Enterprise | Triage, relations, sandbox PCAPs, Retrohunt |
| Custom scripts (published in the repository) | `ch_extract.py` (MP4 and dropper extractor), `ch_source.py` (reads dropper functions without running them), `ch_defang.py` (defanged dropper), `ch_batch.sh` (summarizes many builds). Private helpers, not published, handled VirusTotal triage and the multipart uploads in the PCAP. |
| Wireshark and tshark | C2 traffic in the sandbox PCAP |
| Suricata 7.0.3 | Network rules |
| YARA | File rules |
| sigma-cli and Chainsaw v2.18.1 | Sigma conversion and testing against Sysmon logs |
| Sysmon and Process Monitor | Telemetry of the defanged dropper run |
| Windows 11 VM | Isolated, offline, reverted to a snapshot after each run |

## The delivery chain

The chain has five steps. Steps 1 and 2 come from Point Wild’s report and were not re-analyzed here. Steps 3 to 5 are the subject of this post.

1. A fake verification page asks the victim to run an obfuscated PowerShell command (Point Wild).
2. The PowerShell loader checks for sandboxes, reports the host to a Telegram bot and installs an embedded Python 3.12.7 under `%LOCALAPPDATA%\.jd09ead98a0d\py-embed\312\` (Point Wild).
3. A Python downloader fetches `wp1.mp4` from `13.143.167[.]42` and decrypts a payload hidden in a `uuid` box.
4. The decrypted payload is a Python dropper built with the CH builder. It persists, drops `cF2PROTEctION.Exe` under `C:\Users\Public\` and launches it.
5. `cF2PROTEctION.Exe`, a crypter-wrapped x64 PE, fetches its configuration from the C2 over HTTP on port 2356 and uploads what it collects.

![StormStealer delivery chain from the fake verification page to the C2](FPM_img_1.png)
_Figure 1. The delivery chain. Gold marks what this post analyzes; grey marks what Point Wild reported, the fallback Run key and the NetSupport builds covered under Hunting._

### Samples

| Role | File | SHA-256 | First seen on VT (UTC) |
| --- | --- | --- | --- |
| MP4 carrier | `wp1.mp4` | `a9d7a8a62c271f9c0de20dd056abc219952f0c31618877d60a47885e8650070a` | 2026-11-18 14:12 |
| Stage 3 (decrypted from the MP4) | Python script | `ca2aded1a7dac224c3043680e42b1b506dbc306cf539b3737c5acf03db3edf53` | Not on VT as a standalone file; extracted here |
| Persisted copy of stage 3 | `worker.py` | `171975f3d51e05fbb291729f1203525063e8861821bd500669bfe85050aaea68` | 2026-11-24 05:51 |
| Payload | `cF2PROTEctION.Exe` | `031f6de77e27b282f11f74564acff3c64145315bfbac25820e822bdbeb97e03e` | 2026-11-17 19:55 |

![VirusTotal summary of cF2PROTEctION.Exe](FPM_img_2.png)
_Figure 2. VirusTotal summary of `cF2PROTEctION.Exe` (41/68 at capture time)._

### Timeline

- 2026-10-07: the oldest CH builder script found by the Retrohunt, delivering NetSupport Manager.
- 2026-11-11 22:52:44 UTC: PE timestamp of `cF2PROTEctION.Exe`.
- 2026-11-16: the oldest PE with the same crypter.
- 2026-11-17 19:55 UTC: the PE is first submitted to VirusTotal.
- 2026-11-17 19:59 UTC: a VirusTotal sandbox run records live C2 traffic (the capture used in this post).
- 2026-11-18 to 2026-11-25: the MP4 and 29 Python scripts that embed the PE reach VirusTotal.
- 2026-12-08: Point Wild publishes its report.

The PE timestamp can be forged, so it is weak evidence of the build date. The other dates are VirusTotal observations, not infection dates.

## The MP4 carrier

`wp1.mp4` is a valid ISO base media file. Its playable part is a few kilobytes; almost all of its 6.2 MB sits in one `uuid` box that players skip.

| Box | Offset | Size (bytes) |
| --- | --- | --- |
| `ftyp` | 0 | 24 |
| `moov` | 24 | 889 |
| `mdat` | 913 | 2,024 |
| `free` | 2,937 | 31 |
| `uuid` | 2,968 (0xB98) | 6,237,769 |

The video itself holds nothing. Its sample table declares 72 samples of 28 bytes each, 3,750 ticks apart on a 90 kHz clock: 640×360 at 24 fps, exactly 3 seconds. The `mvhd` and `tkhd` boxes are truncated (74 of 100 and 48 of 84 bytes, the exact overreads FFmpeg reports), and FFmpeg finds no usable H.264 parameters, so it cannot decode a single frame. Browsers still show a black player, which is what Point Wild observed. That fits a generated stub, not an encoded clip.

The `uuid` box carries the user type `10485D49-D6E9-43E9-849D-315C5F84D94F`. Point Wild gave this identifier but not the layout of the payload that follows it. The layout is:

| Field | Payload offset | Size | Value in this sample |
| --- | --- | --- | --- |
| Magic | 0 | 4 bytes | `DB 2E 46 7C` |
| Key length | 4 | 2 bytes, big-endian | `00 18` (24) |
| XOR key | 6 | 24 bytes | `c842e74d46f1fe9307ba95b5d08b638a1aadbbb6b9215489` |
| Data length | 30 | 4 bytes, big-endian | `00 5F 2E 0F` (6,237,711), the exact size of the data that follows |
| Data | 34 | rest of the box | gzip stream, XOR-ed with the repeating key |

![Hex view of the uuid box at 0xB98 in Binary Ninja](FPM_img_3.png)
_Figure 3. The `uuid` box at 0xB98: box size `00 5F 2E 49` and type `uuid`, the 16-byte user type, magic `DB 2E 46 7C`, key length `00 18`, the 24-byte XOR key, and data length `00 5F 2E 0F` at 0xBCE. Encrypted data starts at 0xBD2._

Decoding is two steps: XOR the data with the repeating key, then gunzip it. The result is a Python script of 8,421,852 bytes (`ca2aded1…`). The script carries the PE in Base64, and the PE it decodes to has SHA-256 `031f6de7…`, the same hash Point Wild published. That match validates the extractor end to end.

```python
box = mp4[off + hdr + 16 : off + size]          # skip box header and 16-byte user type
magic, klen = box[:4], int.from_bytes(box[4:6], "big")
key = box[6:6 + klen]
data = box[6 + klen + 4:]                        # skip the 4-byte big-endian data length
stage3 = gzip.decompress(bytes(b ^ key[i % klen] for i, b in enumerate(data)))
```

The full extractor, `ch_extract.py`, walks the boxes, detects this layout and parses the result without executing it.

Only one carrier was available, so it is unknown whether the magic and the key change between builds. The YARA section covers both cases.

### `worker.py` is the same script, saved on Windows

`worker.py` (`171975f3…`) is 714 bytes larger than the decrypted stage 3. Converting the stage 3’s 712 LF line endings to CRLF and adding one trailing CRLF produces a file whose SHA-256 is exactly `171975f3…`. So `worker.py` is the stage 3 script written to disk in text mode on Windows, then copied to the persistence path described in the next section.

## The CH dropper builder

Stage 3 is not a one-off script. It opens with 33 `_CH_*` settings and defines 48 `_ch_*` functions, and most functions run only when a setting turns them on. That is the shape of a builder’s output, so this post calls it the CH builder. The name is descriptive only; no public name for it was found.

### Settings in this build

| Setting | Value | Effect |
| --- | --- | --- |
| `_CH_DATA_DIR` | `.jd09ead98a0d` | Working folder under `%LOCALAPPDATA%` |
| `_CH_SCRIPT` | `worker.py` | Name of the persisted copy |
| `_CH_RUN` | `DefenderPlatformSvc` | Run value name, used only if the VBS fails |
| `_CH_EXE_B64` | `cF2PROTEctION.Exe` (Base64) | Payload file name |
| `_CH_ANCHOR_B64` | `.ch_d3a67089e1a0` (Base64) | Empty marker file in `%ProgramData%` |
| `_CH_DROP_ROOT` | `public` | Payload goes under `C:\Users\Public` |
| `_CH_PUBLIC_STD_DROP` | `True` | Picks Documents, Downloads, Music, Pictures or Videos at random |
| `_CH_DROP_ONLY_EXISTING` | `True` | Never creates a new folder |
| `_CH_AUTOSTART_STARTUP_VBS` | `True` | Persists through a VBS in the Startup folder |
| `_CH_LAUNCH_CHAIN` | `createprocess, shellexecute, exec, popen` | Launch methods, tried in order |
| `_CH_AUTOSTART` | `False` | No autostart for the payload itself |
| `_CH_FIRST_LOLBIN`, `_CH_LAUNCH_FIRST_PE_INDIRECT` | `None`, `False` | Indirect launch disabled |
| `_CH_EXE_HUMAN_CLICK`, `_CH_EXPLORER_BEFORE_LAUNCH` | `False` | “Human-like” launch disabled |
| `_CH_INI_PACKED` | empty | No `client32.ini` to deploy |

### What the dropper does

1. Hides its console window.
2. Copies itself to `%LOCALAPPDATA%\.jd09ead98a0d\runtime\worker.py`. This always happens, whatever the settings.
3. Writes a VBS with a random 10-letter name to `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`. It runs `"<python.exe>" "<worker.py>"` with a hidden window at every logon. Only if this fails does it write `HKCU\...\Run\DefenderPlatformSvc` instead.
4. Decodes `cF2PROTEctION.Exe` into one of the existing public folders.
5. Writes the empty marker `C:\ProgramData\.ch_d3a67089e1a0`.
6. Starts the payload with `CreateProcessW`, hidden (`CREATE_NO_WINDOW`, `SW_HIDE`), so its parent is `python.exe`.
7. Writes the marker again and deletes itself, unless it is already running from the persisted copy.

The marker is written before the launch, and the launch routine returns success even if every method fails. The marker proves the dropper ran, not that the payload did.

### Disabled capabilities worth knowing

The build ships with options that this campaign left off. They matter for detection, because another build can turn them on.

- **NetSupport support.** `_ch_restore_client32` copies files listed in `_CH_INI_PACKED` next to the payload as `client32.ini`, the configuration file of the NetSupport Manager client. Empty in this build, but other builds of the same builder do deliver NetSupport (see Hunting).
- **Indirect execution.** `_ch_forfiles_launch` runs a command through `forfiles.exe /p C:\Windows\System32 /m notepad.exe /c "<cmd>"`, and `_ch_pe_explorer_root_cmdline` through `explorer.exe /root,"<path>"`. Both break the parent-child link to Python.
- **“Human” launch.** Options to open Explorer first, jitter the mouse and double-click the file, with 120 to 650 ms pauses.

### Watching it run, defanged

To test the Sigma rules without running the stealer, `ch_defang.py` rebuilt the dropper with one change: `hostname.exe` replaces the payload in `_CH_FILES`. The rest of the code is byte-identical, which `ch_source.py diff` confirms. The run used an offline Windows 11 VM, a non-elevated session (Medium integrity), Sysmon and Process Monitor.

![Process Monitor file writes by python.exe](FPM_img_4.png)
_Figure 4. Process Monitor, file activity of `python.exe` during the defanged run: working folders, `runtime\worker.py`, the Startup VBS, the payload in `Public\Videos`, the marker, Process Create and the marker again._

![Process Monitor process tree](FPM_img_5.png)
_Figure 5. Process tree: `python.exe` starts `cF2PROTEctION.Exe` from `C:\Users\Public\Videos`. In the defanged run the payload slot carries `hostname.exe` (Hostname APP)._

![Startup VBS content and empty Run key](FPM_img_6.png)
_Figure 6. The Startup VBS runs the persisted `worker.py` with a hidden window; the Run key stays empty. The self-deletion is confirmed by Sysmon event 26 in Figure 7._

Sysmon puts the whole sequence inside about 25 ms:

| UTC time | Sysmon event | Detail |
| --- | --- | --- |
| 19:28:39.498 | 11 FileCreate | `...\.jd09ead98a0d\runtime\worker.py` |
| 19:28:39.502 | 11 FileCreate | `...\Startup\phwblycxue.vbs` |
| 19:28:39.504 | 11 FileCreate | `C:\ProgramData\.ch_d3a67089e1a0` |
| 19:28:39.511 | 1 ProcessCreate | `C:\Users\Public\Videos\cF2PROTEctION.Exe`, parent `python.exe` |
| 19:28:39.520 | 11 FileCreate | Marker overwritten |
| 19:28:39.522 | 26 FileDeleteDetected | The original script |

![Sysmon event 1, process creation](FPM_img_7a.png)

![Sysmon event 11, Startup VBS written](FPM_img_7b.png)

![Sysmon event 26, dropper deletes itself](FPM_img_7c.png)
_Figure 7. Sysmon events 1 (payload started by `python.exe`), 11 (Startup VBS written) and 26 (dropper deletes itself)._

Two details from the run. `worker.py` keeps the modification time of the original file, because the copy uses `shutil.copy2`; on an infected host its timestamp does not date the infection. And in a real infection the VBS would point at the embedded Python under `py-embed\312`, not at a system install.

### Builds this configuration cannot explain

VirusTotal records the payload under `C:\Users\Public\<12 random lowercase letters>\`. This build cannot produce that path: it only uses folders that already exist. Those submissions likely come from another build. The Retrohunt supports that: `b3f40b6f…`, delivered by another CH build, was submitted from `C:\Users\Public\goyyypmtquhc\`. A Retrohunt (see Hunting) finds 29 Python scripts of about 8 MB that embed the same PE. Their names follow a pattern such as `ca2aded1a7da_genetic_polymorph_g2.py`, where the prefix is the start of the SHA-256 of stage 3 or of `worker.py`. That points to automated variant generation from these two files. Who ran it, the operator or a researcher, is unknown.

## The C2 protocol

One VirusTotal sandbox run, on 2026-11-17 at 19:59 UTC, caught the PE talking to a live C2 at `98.142.253[.]227:2356`. The capture holds five TCP sessions: one configuration request and four uploads. A second sandbox shows no C2 traffic at all; the sample never reached that stage there. Everything below comes from the first capture. It still has to be confirmed in the unpacked code, which is Part 2's job.

### Step 1, the configuration request

The client sends `POST /` over plain HTTP with a 75-byte JSON body:

```text
POST / HTTP/1.1
Content-Type: application/json
Accept: */*
User-Agent: 0.0.0.1-spectre
Host: 98.142.253[.]227:2356
Cache-Control: no-cache

{"b":"27200476041247859474","h":"63A048FC06170F4DA31F30F1D535F0BC3D0A3B0D"}
```

`b` is a 20-digit number and `h` is 40 uppercase hex characters, the length of a SHA-1. What each one identifies (build, host) is not confirmed yet.

![Wireshark Follow HTTP Stream of the configuration request](FPM_img_8.png)
_Figure 8. Configuration request and the start of the plaintext response._

### Step 2, a plaintext configuration

The server answers `200` with 68,372 bytes of plaintext. There is no encryption and no encoding. Fields are separated by `|`, entries inside a module by `||` and modules by `|||`. The `*` in `|*||` looks like a file mask, in the position where other entries carry `*.ldb,*.log`, and not part of the separator. The configuration lists what to collect and how:

- Screenshot and system information, with the output file names (`Screen.jpg`, `SysInfo.txt`).
- Chromium browsers (Chrome, Edge, Brave, Avast, Vivaldi, Opera, Opera GX, Yandex, Coc Coc, Chromium). Files include `Login Data`, `Web Data`, `Network\Cookies` and `Local State`, plus the keys `encrypted_key` and `app_bound_encrypted_key`.
- App-Bound Encryption: the `v20` cookie prefix, Chromium's `OSCrypt.AppBoundProvider.Decrypt.ResultCode` names and command-line flags to start a hidden browser with its own `--user-data-dir`.
- Wallet extensions (MetaMask, Phantom, Rabby, Coinbase, OKX, Trust Wallet and others), read from `Local Extension Settings` and IndexedDB.
- File grabbers for the cTrader trading platform.
- At the very end, a 60-character hex session ID used in every upload.

### Step 3, one upload per artifact

Each collected artifact goes to `POST /upload/<session ID>` with the User-Agent `FileUploader/1.0` as `multipart/form-data`. The file name encodes the module that produced it: `-_-_<Module>-_-_<file>`. The sandbox run uploaded four files:

| Order | File name | Size (bytes) |
| --- | --- | --- |
| 1 | `-_-_DebugInfo-_-_c2_ready-_-_debug_001.txt` | 4,686 |
| 2 | `-_-_ScreenCapture-_-_Screen.jpg` | 69,866 |
| 3 | `-_-_SystemInfo-_-_SysInfo.txt` | 396 |
| 4 | `-_-_ProcessList-_-_processes.txt` | 4,841 |

The sandbox had no browser, wallet or messenger data, so no such upload appears. For the same reason, this capture cannot confirm or refute server-side decryption.

![Wireshark conversations](FPM_img_9.png)
_Figure 9. Five TCP sessions from the sandbox to `98.142.253[.]227:2356`._

### The stealer reports on itself

The first upload is the stealer's own debug log, sent because the configuration enables a module named `DebugInfo`. It traces the start of the run:

```text
[5810203] === START ===
[5810203] GetToUser OK (not relaunched)
[5810203] Mutex created OK
[5810203] AntiSandbox sleep begin
[5810203] AntiSandbox sleep done
[5810203] InitializeC2 begin
[5818343] [C2RAW] responseSize=68372
...
[5819562] [C2PARSE] fileConfigCount=46 ssid=1bec43219eb21ba0ce9d
[5819562] [C2PARSE] ft[0] name=ScreenCapture enabled=1 paramCount=1
...
[5819562] InitializeC2 done
[5819562] C2 healthy OK
[5819562] [CRASHMARK] c2_ready
```

The log names the internal steps, prints the whole parsed module table and ends with a "crash mark" that is repeated in the uploaded file name. It reads like developer telemetry left on in the configuration. For Part 2, its strings are anchors into the unpacked code.

![Wireshark debug log upload](FPM_img_10.png)
_Figure 10. The stealer uploads its own debug log as `-_-_DebugInfo-_-_c2_ready-_-_debug_001.txt`._

### Module table

The log lists 36 modules. Thirty are enabled in this configuration.

| Area | Enabled modules | Disabled |
| --- | --- | --- |
| Host | ScreenCapture, SystemInfo, ProcessList, InstalledApps, ClipboardContent, WifiPasswords, VPN |  |
| Browsers | Chromium, ChromiumExtensions, ChromiumLocalStorage, GeckoFile, FirefoxExtensions, FirefoxLocalStorage, BrowserDefs, BrowserStorage |  |
| Messaging and mail | Telegram, Discord, Signal, WhatsApp, Viber, Element, Tox, Pidgin, Skype, Outlook |  |
| Files | CWFile, CustomFile, FileZilla |  |
| Games |  | Steam, EpicGames, RiotGames, BattleNet, UbisoftConnect |
| Other | DebugInfo, Session (purpose not confirmed) | LoaderConfig |

`LoaderConfig` suggests the stealer can also fetch further payloads; it is off here.

### Is this Varonis' "Storm"?

Varonis described a "Storm" infostealer from forum ads and panel screenshots, without a sample. Some points fit, others do not:

| Evidence | Fits Storm? |
| --- | --- |
| Gecko browsers handled through a dedicated module (`GeckoFile`) | Consistent |
| A loader module (`LoaderConfig`) | Consistent |
| App-Bound Encryption keys collected, not decrypted, in the configuration | Consistent with server-side decryption, not confirmed |
| Crypter around the payload | Consistent (Varonis says a crypter is required) |
| Version `0.0.0.1-spectre` in the User-Agent, against `v0.0.2.0 (Gunnar)` in the ad | Does not match |

The name StormStealer comes from earlier reporting; this post keeps it for consistency. Attribution is left open until the unpacked code can be compared.

## Infrastructure

VirusTotal lists three C2 addresses as embedded in the PE; that is not yet checked in the unpacked code. Only one was seen answering. All infrastructure work here was passive: no request was sent to these hosts.

| Address | Port | Hosting | Role | Source |
| --- | --- | --- | --- | --- |
| `98.142.253[.]227` | 2356 | AS59711 HZ Hosting Ltd, DE | C2, answered in the sandbox on 2026-11-17 | Sandbox PCAP |
| `196.251.122[.]23` | 2356 | Not checked | C2, listed by VT as embedded | Point Wild; also embedded in the PE |
| `2.26.224[.]149` | 2358 | Not checked | C2, listed by VT as embedded | Embedded in the PE (VT) |
| `13.143.167[.]42` | 80 | AS201988 VPSPay Networks LTD | Served `wp1.mp4` | Point Wild; VT |

The C2 server is recognizable from its responses. It answers as `nginx/1.24.0 (Ubuntu)`, with the security headers that the helmet middleware adds by default (`Origin-Agent-Cluster`, `X-Download-Options`, `X-Permitted-Cross-Domain-Policies`, `X-XSS-Protection: 0`) and a weak `ETag`. That points to a Node.js Express application behind nginx, which is likely but not confirmed. Rate limits differ by route: `RateLimit-Policy: 30;w=60` on `/` and `300;w=60` on `/upload/`. Several C2 addresses on the same uncommon port fit Varonis’ description of operator “bridge” servers, but that link is not established.

## Detections

Three rule sets, one per layer: Suricata for the C2 traffic, YARA for the files and Sigma for the dropper on the host. Each set was tested against real data, and each test is described with its limits.

| Rule set | Rules | Test | Result |
| --- | --- | --- | --- |
| Suricata | 6 | Sandbox PCAP with live C2 traffic | 12 alerts, all expected |
| Suricata | 6 | Second sandbox PCAP, no C2 traffic | 0 alerts |
| Suricata | 6 | Lab capture with 21 plaintext HTTP requests, five of them near-misses built to resemble the protocol | 0 alerts |
| YARA | 6 | MP4, stage 3, `worker.py`, the PE | Each file matched by its rules |
| YARA | 6 | VirusTotal goodware corpus | 0 matches |
| YARA | 6 | One-year VirusTotal Retrohunt | See Hunting |
| Sigma | 5 | Sysmon log of the defanged dropper run, via Chainsaw | 5 detections from the 3 rules that apply to this build |

The near-miss test sent JSON with `b` and `h` keys in another format, a 40-character hex value in another field, a file name containing `-_-_` without the module pattern, `Screen.jpg` without the prefix, and a `FileUploader/2.3` User-Agent without `/upload/`. It is a targeted negative test, not a broad false-positive evaluation. The goodware corpus is mostly Windows software, so it matters most for the crypter rule.

### Suricata

```text
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LS StormStealer config request (JSON b/h body)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/"; bsize:1; http.request_body; content:"{|22|b|22|:|22|"; startswith; content:"|22|,|22|h|22|:|22|"; distance:20; within:7; pcre:"/^\{\"b\":\"\d{20}\",\"h\":\"[0-9A-F]{40}\"\}$/"; reference:url,lsuastegui.github.io; classtype:trojan-activity; sid:1990001; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LS StormStealer User-Agent (version-spectre)"; flow:established,to_server; http.user_agent; content:"-spectre"; endswith; pcre:"/^\d+\.\d+\.\d+\.\d+-spectre$/"; classtype:trojan-activity; sid:1990002; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"LS StormStealer C2 config response (module list)"; flow:established,to_client; http.response_body; content:"ScreenCapture|7c|"; content:"|7c 7c 7c|SystemInfo|7c|OS:|7c|Arch:|7c|"; distance:0; content:"app_bound_encrypted_key"; distance:0; classtype:trojan-activity; sid:1990003; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LS StormStealer upload (FileUploader/1.0 to /upload/<ssid>)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/upload/"; startswith; pcre:"/^\/upload\/[0-9a-f]{60}$/"; http.user_agent; content:"FileUploader/1.0"; bsize:16; classtype:trojan-activity; sid:1990004; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LS StormStealer upload filename pattern (-_-_Module-_-_)"; flow:established,to_server; http.method; content:"POST"; http.request_body; content:"filename=|22|-_-_"; pcre:"/filename=\"-_-_[A-Za-z0-9]{2,32}-_-_[^\"]{1,128}\"/"; classtype:trojan-activity; sid:1990005; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LS StormStealer debug log upload (DebugInfo/CRASHMARK)"; flow:established,to_server; http.method; content:"POST"; http.request_body; content:"filename=|22|-_-_DebugInfo-_-_"; content:"[C2PARSE]"; distance:0; classtype:trojan-activity; sid:1990006; rev:1;)
```

![Suricata fast.log](FPM_img_11.png)
_Figure 11. Suricata 7.0.3 on the sandbox PCAP: 12 alerts across the five sessions._

Rule 1990005 matches on the upload file-name pattern alone, so it survives a change of User-Agent or of URL path.

### YARA

Six rules: two for the MP4 carrier, two for the dropper script and two hunting rules for the crypter. The two that carry the post:

```text
rule StormStealer_MP4_Carrier_UUID
{
    meta:
        description = "MP4 carrying stage 3 in a uuid box: user type 10485D49... followed by the magic DB2E467C"
        author = "Luis Suastegui"
        hash = "a9d7a8a62c271f9c0de20dd056abc219952f0c31618877d60a47885e8650070a"
    strings:
        $uuid_known = { 75 75 69 64 10 48 5D 49 D6 E9 43 E9 84 9D 31 5C 5F 84 D9 4F DB 2E 46 7C 00 }
    condition:
        uint32be(4) == 0x66747970 and $uuid_known
}

rule StormStealer_CH_Builder_Python
{
    meta:
        description = "CH builder Python dropper (stage 3 / worker.py) that drops and launches _CH_FILES"
        author = "Luis Suastegui"
        hash1 = "ca2aded1a7dac224c3043680e42b1b506dbc306cf539b3737c5acf03db3edf53"
        hash2 = "171975f3d51e05fbb291729f1203525063e8861821bd500669bfe85050aaea68"
    strings:
        $v1 = "_CH_FILES=[" ascii
        $v2 = "_CH_EXE_B64=" ascii
        $v3 = "_CH_ANCHOR_B64=" ascii
        $v4 = "_CH_LAUNCH_CHAIN=" ascii
        $v5 = "_CH_DROP_ROOT=" ascii
        $v6 = "_CH_INI_PACKED=" ascii
        $f1 = "def _ch_set_anchor(" ascii
        $f2 = "def _ch_random_drop(" ascii
        $f3 = "def _ch_restore_client32(" ascii
        $f4 = "def _ch_forfiles_launch(" ascii
        $f5 = "def _ch_persist(" ascii
        $f6 = "def _ch_main(" ascii
    condition:
        filesize < 64MB and 4 of ($v*) and 3 of ($f*)
}
```

The other four: `StormStealer_MP4_Carrier_Magic_Hunt` (the same magic after any user type), `StormStealer_CH_Builder_NetSupport_INI_Hunt` (a builder script with a non-empty `_CH_INI_PACKED`), `StormStealer_Crypter_Nov2026_Hunt` (imphash, the copied Lenovo version information and a large `.rsrc`) and `StormStealer_Crypter_Imphash_Hunt`, which replaced it (see Hunting). The crypter rules describe the wrapper, not the stealer, and may match other families.

All rules and tools are in the [stormstealer-research](https://github.com/lsuastegui/stormstealer-research) repository.

### Sigma

Five rules for the dropper’s behavior on the host. Three fire on this build; the other two cover the fallback Run key and the indirect launch options, which this build leaves off.

| Rule | Log source | Fired on this build |
| --- | --- | --- |
| Python writes a VBS to a Startup folder | `file_event` | Yes (1) |
| Dropper artifacts written by Python (`runtime\worker.py`, `%ProgramData%\.ch_<12 hex>`) | `file_event` | Yes (3) |
| Python starts an executable from `C:\Users\Public` | `process_creation` | Yes (1) |
| Run key pointing at a hidden `runtime\worker.py` | `registry_set` | No, fallback not used |
| Python starts `forfiles /m notepad.exe /c` or `explorer /root,` | `process_creation` | No, disabled in this build |

```yaml
title: Python Writes VBS Launcher to Startup Folder (StormStealer CH Builder)
id: 6b0f3f6e-6f0e-4a4b-9a1e-2f3c5d1a7b01
status: experimental
logsource:
    category: file_event
    product: windows
detection:
    selection:
        Image|endswith:
            - '\python.exe'
            - '\pythonw.exe'
        TargetFilename|contains: '\Start Menu\Programs\Startup\'
        TargetFilename|endswith: '.vbs'
    condition: selection
falsepositives:
    - Python-based tools that install their own startup launchers (rare)
level: high
```

![Chainsaw output on the Sysmon log](FPM_img_12.png)
_Figure 12. Chainsaw on the Sysmon log: five detections from three Sigma rules._

## Hunting with the YARA rules

A one-year VirusTotal Retrohunt with the five YARA rules returned 46 unique files, first submitted between 2026-10-07 and 2026-12-20. The same rules had no matches on the VirusTotal goodware corpus.

| Group | Files | First submitted | Rules matched | What they look like |
| --- | --- | --- | --- | --- |
| This chain | 4 | 2026-11-17 to 2026-11-24 | Four of the five between them (not `CH_Builder_NetSupport_INI_Hunt`) | `wp1.mp4`, stage 3, `worker.py`, the PE |
| Builder scripts with a NetSupport INI match | 11 | 2026-10-07 to 2026-12-20 | `CH_Builder_Python`, `CH_Builder_NetSupport_INI_Hunt` | About 14.6 MB (one 34.7 MB); named `chk_<16 hex>.py`, `agent.py`, `host.py`, `runtime.py`, `worker.py`; 4 to 6 detections |
| Other builder script | 1 | 2026-12-17 | `CH_Builder_Python` | 18.7 MB, `%TEMP%\chk_<16 hex>.py`, 2 detections |
| Second PE with the same crypter | 1 | 2026-11-24 | `Crypter_Nov2026_Hunt` | 2.4 MB, `C:\Windows\2cf5xpt.exe`, 39/67 detections |
| Automated variants of stage 3 and `worker.py` | 29 | 2026-11-18 to 2026-11-25 | `CH_Builder_Python` | About 8 MB; `<parent hash prefix>_<method>_g<1-3>.py` |

**The builder is older than this chain, and its earlier builds drop NetSupport Manager.** The earliest match is a builder script first submitted on 2026-10-07, six weeks before the MP4. All 11 scripts from October to December also match the NetSupport hunting rule. Extracting the newest one (2026-12-20) with `ch_extract.py` confirms it. Its `_CH_FILES` holds 21 files with randomized letter case, among them the NetSupport Manager client files (`pcicl32.dll`, `pcichek.dll`, `pcicapi.dll`, `htctl32.dll`, `tcctl32.dll`, `remcmdstub.exe`, `nsm.ini`, `nsm.lic`, `nskbfltr.inf`). The file it launches is a 34 KB `MIseN.exE`, likely a renamed `client32.exe`. `_CH_INI_PACKED` names `hGigd.inI`, which `_ch_restore_client32` copies as `client32.ini`. The configuration also differs from the MP4 build: Run value `EdgeUpdateTask`, drop root `documents`, 28 settings instead of 33, and no Startup VBS option.

`MIseN.exE` is the NetSupport client: VirusTotal lists its original name as `client32.exe`, product NetSupport Manager, signed by NetSupport Ltd (the certificate is flagged as revoked). Extracting all 11 NetSupport builds the same way gives five gateway pairs:

| First submitted | Builds | Primary gateway | Secondary gateway | Builder version | Run value |
| --- | --- | --- | --- | --- | --- |
| 2026-10-07 to 2026-11-03 | 4 | `bikaloffff[.]com:4333` | `otaiakkkkd[.]com:4333` | 28 settings, 44 functions | `WidgetRuntime` |
| 2026-10-19 | 1 | `mlodif[.]net:443` | `gerokao[.]net:443` | 28 / 44 | `DefenderPlatformSvc` |
| 2026-10-26 to 2026-10-30 | 2 | `pixychecky[.]com:4333` | `loppypuppy[.]com:4333` | 33 / 48 | `EdgeUpdateTask`, `WidgetRuntime` |
| 2026-11-06 to 2026-11-13 | 2 | `dasiiiitt[.]com:443` | `piuifoasf[.]com:443` | 33 / 48 | `OneDriveSyncHelper` |
| 2026-11-06 to 2026-12-20 | 2 | `subelins[.]net:443` | `uferolib[.]net:443` | 33 / 48 and 28 / 44 | `SecurityHealthCheck`, `EdgeUpdateTask` |

Some things never change across the 11 builds: licensee `NSM1234` with `maxslaves=9999`, and the client renamed to `misen.exe` in random letter case (one build uses `app.exe`). The Run value, data folder and gateways rotate. Both builder versions are in use at the same time from October to December, and the MP4 build is the 33-setting one. A shared licence, client name and builder point to one operator or one builder kit rotating infrastructure, but this data cannot tell the two apart. A web search on 2026-12-29 found no public reporting on `subelins[.]net` or `uferolib[.]net`.

The twelfth builder script (2026-12-17, 33 / 48) carries no NetSupport files. Its only payload, `fiREfox iNSTaller (1).EXe` (14.7 MB, 22/70 detections, first submitted 2026-12-17), has the same imphash as the PE in this chain (`5914536373585f48e6861675aef5b33f`). Its version info claims “Realtek LAN Driver” instead of “Intel USB 3.0 Driver”. So the same builder delivers both NetSupport and payloads wrapped in the same crypter. What that crypter wraps here is not confirmed until it is unpacked. `StormStealer_Crypter_Nov2026_Hunt` missed this file in the Retrohunt, because the rule requires the Intel version info: a lure that changes per build. A wider rule, below, fixes that.

**An earlier chain looks related.** On August 28, 2026, Censys documented a PowerShell chain that hid a NetSupport Manager installer in the `uuid` box of a fake MP4, with infrastructure built around August 21. That is about seven weeks before the oldest CH script found here. Several details match these builds:

| Detail | Censys, August 2026 | CH builds, October to December 2026 |
| --- | --- | --- |
| Carrier | Fake MP4, one `uuid` box with the XOR key inside | Same technique in `wp1.mp4` |
| Marker | `%ProgramData%\.ch_<12 hex>` | Same path and format |
| NetSupport licence | `NSM1234` | `NSM1234` in all 11 NetSupport builds |
| Companion files | Vulkan, SwiftShader and WebView2 file names in mixed case | Same kind of files in the build extracted in full |
| Script stage | PowerShell | Python |
| Run value | `SecurityHealth` | Rotates, one build uses `SecurityHealthCheck` |
| Gateways | Two other domains | Five pairs, none shared with that report |

The marker format and the companion files point to the same toolkit or a shared code base, with the script stage moved from PowerShell to Python. The licence name alone is weak evidence, because Censys calls that license block common. This is a comparison with a published report, not with its samples, so the link is likely but not confirmed.

**Same naming, no other carrier.** Stage 3 was submitted as `/tmp/chk_202be3e3ac54fbfa.py`. Six of the NetSupport builds and the December script use the same `chk_<16 hex>.py` pattern, which suggests the same kind of loader wrote them. The MP4 rules matched only `wp1.mp4`, so how those scripts were delivered is not confirmed. An MP4 carrier like the one Censys described is possible.

**The variants were generated, not deployed.** The 29 variants appeared in batches between 2026-11-18 and 2026-11-25, after stage 3 and `worker.py` reached VirusTotal. Each name starts with the first 12 hex characters of its parent’s SHA-256, then one of three methods (`instruction_polymorph`, `genetic_polymorph`, `promptflux_genai`) and a generation number. Some names repeat with different hashes, so the generator is not deterministic. This fits a researcher or a testing pipeline better than the operator, but that is an inference. The variants scored 6 to 18 detections; `CH_Builder_Python` matched all 29.

| Rule | Matches, main corpus (1 year) | First and last submitted | Matches, goodware |
| --- | --- | --- | --- |
| `StormStealer_MP4_Carrier_UUID` | 1 | 2026-11-18 | 0 |
| `StormStealer_MP4_Carrier_Magic_Hunt` | 1 | 2026-11-18 | 0 |
| `StormStealer_CH_Builder_Python` | 43 | 2026-10-07 to 2026-12-20 | 0 |
| `StormStealer_CH_Builder_NetSupport_INI_Hunt` | 11 | 2026-10-07 to 2026-12-20 | 0 |
| `StormStealer_Crypter_Nov2026_Hunt` | 2 | 2026-11-17 to 2026-11-24 | 0 |
| `StormStealer_Crypter_Imphash_Hunt` | 5 | 2026-11-16 to 2026-12-17 | 0 |

`StormStealer_Crypter_Imphash_Hunt` replaces the version info check with the imphash plus a large high-entropy `.rsrc` or a large overlay. Locally it matches all three crypter PEs, including the Realtek one the older rule missed.

Over one year it matched five PEs and nothing in the goodware corpus. Three are already covered above. The other two are about 17 MB each, named `cpsetup_<13 digits>_<n>.exe`, and were first submitted on 2026-11-16 and 2026-11-18. The earliest one predates the PE in this chain by a day.

Those two point to other loaders. VirusTotal lists one execution parent for each: a 1.28 MB `worker.js` (JavaScript, first submitted 2026-11-14) and a 61 MB `VoclaSetup.exe` installer (first submitted 2026-11-16, ten minutes before its child). So the same crypter sits behind at least three delivery vehicles: the Python CH dropper, a JavaScript worker and a fake installer. That fits a crypter shared across campaigns, or one operator with several loaders; this data cannot tell the two apart.

The version info is the part that rotates. Across the five PEs it claims “Intel USB 3.0 Driver”, “Realtek LAN Driver”, “Audio” and “Energy Manager and Flight Mode Driver”, and the signed ones carry an invalid signature from Lenovo. That fits metadata and signatures copied from Lenovo driver installers, one per build. A rule tied to one of those strings ages with that build; the imphash and the encrypted resource stay.

The CH builder and its NetSupport infrastructure get their own follow-up post, with passive pivoting on the ten gateway domains and a timeline of the five waves.

## MITRE ATT&CK

The Evidence column says how each technique is supported: seen in traffic or in the defanged run, read in code, or reported by Point Wild and not re-checked here.

| Tactic | Technique | Evidence |
| --- | --- | --- |
| Execution | T1059.001 PowerShell | Point Wild |
| Execution | T1059.006 Python | Observed: the dropper is a Python script |
| Execution | T1204 User Execution | Point Wild (fake verification page) |
| Persistence | T1547.001 Registry Run Keys / Startup Folder | Observed: VBS in the Startup folder. Run key fallback read in code |
| Stealth | T1027.003 Steganography | Observed: stage 3 inside the MP4 `uuid` box |
| Stealth | T1140 Deobfuscate/Decode Files or Information | Observed: XOR and gzip, then Base64 |
| Stealth | T1036.001 Invalid Code Signature | Observed: Authenticode copied from a Lenovo installer, invalid |
| Stealth | T1564.003 Hidden Window | Observed: `CREATE_NO_WINDOW`, `SW_HIDE`, VBS `Run ..., 0` |
| Stealth | T1070.004 File Deletion | Observed: the dropper deletes itself |
| Stealth | T1202 Indirect Command Execution | Code only: `forfiles` and `explorer /root`, disabled in this build |
| Discovery | T1082 System Information Discovery | Observed: `SysInfo.txt` |
| Discovery | T1057 Process Discovery | Observed: `processes.txt` |
| Discovery | T1518.001 Security Software Discovery | Observed: AV field in `SysInfo.txt` |
| Discovery | T1016 System Network Configuration Discovery | Observed: network adapters in `SysInfo.txt` |
| Collection | T1113 Screen Capture | Observed: `Screen.jpg` |
| Credential Access | T1555.003 Credentials from Web Browsers | Configured: targets in the C2 configuration, no upload observed |
| Command and Control | T1071.001 Web Protocols | Observed: HTTP on port 2356 |
| Command and Control | T1571 Non-Standard Port | Observed: 2356 (2358 listed by VT) |
| Command and Control | T1219 Remote Access Tools | Other CH builds: NetSupport Manager client (Hunting) |
| Exfiltration | T1041 Exfiltration Over C2 Channel | Observed: `/upload/<session ID>` |

## IOCs

| Type | Value | Description | Source |
| --- | --- | --- | --- |
| SHA-256 | `a9d7a8a62c271f9c0de20dd056abc219952f0c31618877d60a47885e8650070a` | `wp1.mp4`, MP4 carrier | Point Wild |
| SHA-256 | `ca2aded1a7dac224c3043680e42b1b506dbc306cf539b3737c5acf03db3edf53` | Stage 3, CH dropper decrypted from the MP4 | This post |
| SHA-256 | `171975f3d51e05fbb291729f1203525063e8861821bd500669bfe85050aaea68` | `worker.py`, persisted copy of stage 3 | VirusTotal |
| SHA-256 | `031f6de77e27b282f11f74564acff3c64145315bfbac25820e822bdbeb97e03e` | `cF2PROTEctION.Exe`, crypter-wrapped payload | Point Wild |
| IP:port | `98.142.253[.]227:2356` | C2, answered on 2026-11-17 | Sandbox PCAP |
| IP:port | `196.251.122[.]23:2356` | C2 | Point Wild |
| IP:port | `2.26.224[.]149:2358` | C2, listed by VT as embedded in the PE | VirusTotal |
| URL | `hxxp://13.143.167[.]42/wp1.mp4` | MP4 download | Point Wild |
| User-Agent | `0.0.0.1-spectre` | Configuration request | Sandbox PCAP |
| User-Agent | `FileUploader/1.0` | Uploads | Sandbox PCAP |
| URL path | `/upload/<60 hex characters>` | Uploads | Sandbox PCAP |
| File name | `-_-_<Module>-_-_<file>` | Multipart upload names | Sandbox PCAP |
| Path | `%LOCALAPPDATA%\.jd09ead98a0d\runtime\worker.py` | Persisted dropper | Code and defanged run |
| Path | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\<10 lowercase letters>.vbs` | Persistence | Code and defanged run |
| Path | `C:\ProgramData\.ch_d3a67089e1a0` | Empty marker file | Code and defanged run |
| Path | `C:\Users\Public\{Documents,Downloads,Music,Pictures,Videos}\cF2PROTEctION.Exe` | Dropped payload | Code and defanged run |
| Registry | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DefenderPlatformSvc` | Fallback persistence | Code |
| Imphash | `5914536373585f48e6861675aef5b33f` | Crypter around the payload | VirusTotal |

From the Retrohunt (CH builder builds and NetSupport infrastructure):

| Type | Value | Description | Source |
| --- | --- | --- | --- |
| SHA-256 | `b3f40b6fe17f027545b5542c844dfda0476328091410a323577fb99df0d58474` | `fiREfox iNSTaller (1).EXe`, same crypter (Realtek version info) | This post |
| SHA-256 | `cc81327113714ba8139f58d2bba428c017fce68e5edce97d3117436d705216ef` | Second PE with the same crypter | VirusTotal Retrohunt |
| SHA-256 | `c7042862b7c90901a4ff60e36a0f31b72d5e075198838704254dd349f06ad7c1` | CH builder script delivering `b3f40b6f…` | VirusTotal Retrohunt |
| SHA-256 | `84710eac64acd0ec146542353895d2ca656f7cd29bd955bf2a5c0ea87d0b229d` | CH builder script delivering NetSupport | VirusTotal Retrohunt |
| SHA-256 | `b6730d8fc238a4c41970f1465977bde3156db540dd4afd47ffc0b39fb0a0a7fe` | CH builder script delivering NetSupport | VirusTotal Retrohunt |
| SHA-256 | `72f3c247bbb35fdb43c77de0d019566b091661b7a98d2f0f1764b7748ca52692` | CH builder script delivering NetSupport | VirusTotal Retrohunt |
| SHA-256 | `18319a4d717789478114d5720f26ca23e2b3366b15f47d83e42eb05df3c26b3a` | CH builder script delivering NetSupport | VirusTotal Retrohunt |
| SHA-256 | `63d08e537e8599b1beda1a8656528ce2cb3b3f12e5d11b36a7443bfd2c3aad4c` | CH builder script delivering NetSupport | VirusTotal Retrohunt |
| SHA-256 | `2277d7fc381806b5b838e6ef5450c2722f74bb08227fbd6dfe8d31c96cc71d70` | CH builder script delivering NetSupport | VirusTotal Retrohunt |
| SHA-256 | `b3a8749e366ad57afda58b9adc977ce84ef7e0e1a4ec0ae437a67d39b0a71bb5` | CH builder script delivering NetSupport | VirusTotal Retrohunt |
| SHA-256 | `4260f1bcffbcb1a2e3ecac59c84dbc26508cda23e58478dac1b1ec159bbef6e7` | CH builder script delivering NetSupport | VirusTotal Retrohunt |
| SHA-256 | `a906d2878d2e9338dbff50bb414130a794f5501a3186e8634e4cb4188ad7e9d6` | CH builder script delivering NetSupport | VirusTotal Retrohunt |
| SHA-256 | `91d91ac99f1fc9a95cbf121bda705c750488319b964253d564630d562284cfba` | CH builder script delivering NetSupport | VirusTotal Retrohunt |
| SHA-256 | `cb59936f7192521d0d448a6e87f2fe0fc14d13e362eb50f957bc6b090b8ca36a` | CH builder script delivering NetSupport | VirusTotal Retrohunt |
| Domain:port | `subelins[.]net:443` | NetSupport gateway | Extracted `client32.ini` |
| Domain:port | `uferolib[.]net:443` | NetSupport secondary gateway | Extracted `client32.ini` |
| Domain:port | `dasiiiitt[.]com:443` | NetSupport gateway | Extracted `client32.ini` |
| Domain:port | `piuifoasf[.]com:443` | NetSupport secondary gateway | Extracted `client32.ini` |
| Domain:port | `pixychecky[.]com:4333` | NetSupport gateway | Extracted `client32.ini` |
| Domain:port | `loppypuppy[.]com:4333` | NetSupport secondary gateway | Extracted `client32.ini` |
| Domain:port | `mlodif[.]net:443` | NetSupport gateway | Extracted `client32.ini` |
| Domain:port | `gerokao[.]net:443` | NetSupport secondary gateway | Extracted `client32.ini` |
| Domain:port | `bikaloffff[.]com:4333` | NetSupport gateway | Extracted `client32.ini` |
| Domain:port | `otaiakkkkd[.]com:4333` | NetSupport secondary gateway | Extracted `client32.ini` |
| Config value | `licensee=NSM1234` | NetSupport licence in all 11 builds | Extracted `NSM.lic` |
| SHA-256 | `ce2088ede2697a9eece6a0d0f8a103b9810729c1610e0b14f0c2bcd28c95c0b8` | `cpsetup_*.exe`, same crypter | VirusTotal Retrohunt |
| SHA-256 | `1eafb6cb2698a43e317c9c3c0a386d70581089cb7e5993a61d086407ed1f64a9` | `cpsetup_*.exe`, same crypter | VirusTotal Retrohunt |
| SHA-256 | `e8d489c3086496ee53c43349f84b099863d8d92ab5336be320d32577e39573d0` | `worker.js`, execution parent of `1eafb6cb…` | VirusTotal relations |
| SHA-256 | `25765837482fd6127c05cdcae7f468e53dab46bed16fffa35d20d9295459bb1f` | `VoclaSetup.exe`, execution parent of `ce2088ed…` | VirusTotal relations |

## Behavior worth hunting

These patterns hold beyond this build’s hashes and addresses:

- `python.exe` or `pythonw.exe` writing a `.vbs` file into a Startup folder.
- `python.exe` starting an executable from `C:\Users\Public` or one of its standard subfolders.
- A Python script written under a dot-prefixed folder in `%LOCALAPPDATA%`, with a `runtime` subfolder.
- An empty `.ch_<hex>` file appearing in `%ProgramData%`.
- Media files where a `uuid` box holds almost the whole file.
- HTTP `POST` requests to a bare IP on an uncommon port, with a `multipart` file name that starts with `-_-_`.
- A short JSON body with exactly two keys, a 20-digit number and a 40-character hex string, sent before a burst of uploads to the same host.
- Python scripts larger than a few megabytes that carry a Base64 PE in a list variable.

## Wrap-up

The MP4 is a container trick, not a new capability: one `uuid` box, a 24-byte XOR key and gzip. Behind it sits a configurable Python dropper with options this campaign did not use, including NetSupport support and indirect launch through `forfiles` and `explorer`.

The stealer’s protocol is plain. Its configuration arrives in cleartext, every artifact travels as its own upload with a telling file name, and the stealer even sends its debug log to the C2. That makes it easy to detect on the network once the shape is known. Six Suricata rules caught every session in the capture and stayed quiet on the negative test.

The Retrohunt also showed that the CH builder is not tied to this stealer. Since October 2026 it has delivered NetSupport Manager to five pairs of gateways, and in December a second PE wrapped in the same crypter. That builder gets its own post.

Part 2 will unpack the PE, confirm the protocol in code, check the App-Bound Encryption handling against Varonis’ server-side decryption claim, and weigh the “Storm” attribution.

## Lessons learned

- A sandbox PCAP can be the best evidence available. A live C2 answered once, on 2026-11-17, and that capture holds the whole protocol without any new contact with the infrastructure.
- A 714-byte size difference was the CRLF conversion of a Windows write, not a variant. Checking it by hash turned a guess into a fact.
- Defanging the dropper, with the payload swapped for `hostname.exe`, gave real telemetry for the Sigma rules without running the stealer.
- Near-miss traffic is a better negative test than a large capture of HTTPS: four plaintext requests in 78 MB would have proven nothing.
- The builder options matter as much as the observed run. Rules for the disabled options will catch the next build that turns them on.
- Key a hunting rule on what the operator cannot cheaply change. The first crypter rule used fake version info, which rotates per build, and missed a sample within a month; the imphash and the encrypted resource held.

## References

- Point Wild, Lat61 Threat Intelligence Team, [Hidden in Plain Sight: StormStealer’s MP4 Steganography Infection Chain](https://www.pointwild.com/threat-intelligence/hidden-in-plain-sight-stormstealers-mp4-steganography-infection-chain/), 2026-12-08.
- Censys ARC, [The Video That Plays You: Fake MP4 File Carries Malicious Payload](https://censys.com/blog/fake-mp4-file-carries-malicious-payload/), 2026-08-28.
- Varonis Threat Labs, [A Quiet “Storm”: Infostealer Hijacks Sessions, Decrypts Server-Side](https://www.varonis.com/blog/storm-infostealer), 2026-04-01.
- WithSecure Labs, [Chainsaw](https://github.com/WithSecureLabs/chainsaw).
- [MITRE ATT&CK](https://attack.mitre.org/).
