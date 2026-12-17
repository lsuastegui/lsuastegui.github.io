---
title: Bringing WailsLoader Back Without Its C2
description: Reconstructing the C2 protocol of a dormant WailsLoader build and emulating it in a lab to run its full infection chain, with detections built from what it revealed.
date: 2026-12-15
pin: true
categories:
  - Malware Analysis
tags:
  - c2-emulation
  - wailsloader
media_subpath: /assets/img/posts/2026-12-15-BringingWailsLoaderBackWithoutItsC2
image:
  path: wl_cover.png
  alt: Bringing WailsLoader Back Without Its C2
---
## Introduction

This post takes a dormant WailsLoader build disguised as a TOTP authenticator, 2FA Code Engine, and makes it run its full infection chain again in a lab, without any of the actor's infrastructure.

The sample (`65bb68bc…`) is available on [MalwareBazaar](https://bazaar.abuse.ch/sample/65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25/), first seen there on October 15, 2026. It is a signed Go application built with the Wails framework. By the time I analysed it, the Telegram invite it uses as a dead drop had been revoked. Run as-is, the loader shows a working authenticator and nothing else happens.

Public reporting already covers what WailsLoader is and how its earlier waves were delivered. This post focuses on what is left when the C2 is gone: recovering symbols from a Go 1.27 binary, reconstructing the C2 protocol from code, building an emulator for it, and confirming each step with a full execution in the lab. The last part turns what the emulation showed into detections.

A second post will follow the family across its waves using the hunting rules built here.

## Tools used

| Tool                             | Use                                                                             |
| -------------------------------- | ------------------------------------------------------------------------------- |
| Binary Ninja 6.0 + Sidekick      | Static analysis; targeted AI questions on single functions and type descriptors |
| gopclntab (own)                  | Go 1.27 symbol and build info recovery where GoReSym failed                     |
| `wails_embedfs_extract.py` (own) | Extraction of the embedded Wails frontend                                       |
| `wailsloader_tools.py` (own)     | Key derivation, decryption and dead-drop parsing                                |
| `wailsloader_c2_emu.py` (own)    | Emulated Telegram dead drop and C2                                              |
| x64dbg                           | Confirming where config parsing failed                                          |
| Procmon, tcpdump, sigcheck       | Process tree, PCAP, signature details                                           |
| Linux router with dnsmasq        | Redirecting `t.me` and the C2 name to the emulator                              |
| YARA, pySigma                    | Building and validating detections                                              |

The tools used and the detection rules from this post are on [GitHub](https://github.com/lsuastegui/wailsloader-research).

The sample only ran inside a Windows VM with a snapshot, on a host-only network whose only gateway is the Linux router. The router resolved `t.me` and the C2 name to the emulator and captured all traffic with tcpdump. The loader's own requests only reached the emulator; the only external traffic in the capture was Windows and WebView2 telemetry to Microsoft endpoints.

## WailsLoader in brief

Unit 42 has already described this campaign, so this section only summarises its note.

Unit 42 has also published [a report](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-11-29-Trojanized-applications-in-app-store.txt) (November 29, 2026) that places 2FA Code Engine v93.11.1 in Wave 1 of the campaign, from September 22 to October 15, 2026. According to that note, the Wave 1 loader was a Go/Wails app installed under `%LOCALAPPDATA%\Notonlycode\2FA Code Engine\`, signed by FILIP KOZJAK, and launched a PowerShell stager for Stage 2. Wave 2 moved to MSIX/Electron lures, a dead-drop marker `h4y5`, and AV gating that only lets Windows Defender hosts through.

What the note does not cover for this build is the C2 protocol itself: the dead-drop marker, how the C2 path and key are derived, the response format, and the telemetry codes. That is the gap this post fills, by rebuilding the protocol and running the chain end to end.

## Recovering Go 1.27 symbols when GoReSym fails

The loader is built with Go 1.27.1, and GoReSym v3.4.1 stops with "no valid pclntab found". The GoReSym repository is now archived, so support for newer toolchains is unlikely to arrive.

The symbols were still there. Go keeps function names in the pclntab even with `-trimpath -s -w`, and the standard library can parse it. I wrote a small tool, gopclntab, that does three things:

1. Scans the PE sections for the pclntab header signature and validates candidates (function count and offsets in order) to drop false positives.
2. Parses the table with `debug/gosym`, patching an unknown magic value to the newest known one if needed (not needed for this sample).
3. Reads the embedded build info with `debug/buildinfo` and writes everything to JSON, split into user and standard-library functions.

![gopclntab build profile of the 2FA Code Engine loader](wl_img_1.png)
_Figure 1. Build profile recovered with gopclntab: Go 1.27.1, module `authenticator`, Wails and WebView2, go-ethereum, two WMI libraries, and a `-trimpath` build without CGO._

The build info alone gives a useful profile: module `authenticator`, Wails v2.11.0, go-webview2 v1.0.22, go-ethereum v1.17.5, yusufpapurcu/wmi and gopsutil, built with `-trimpath` and CGO disabled. A short Binary Ninja script then imports the names and flags any symbol with non-ASCII characters, which is how the homoglyph method stands out.

## Anatomy of the loader

A Wails v2 app is a Go backend with a WebView2 frontend. The frontend is a bundled web app stored in an `embed.FS`, and it calls Go methods through bindings named `window.go.main.App.<Method>`. Anything malicious has to be either in the Go backend or reachable through one of those bindings.

### The homoglyph dispatcher

The method that does the work is `main.(*App).Dо`. The second character is U+043E, Cyrillic small letter o, so the name reads as `Do` in most fonts. It sits at `0x140457cc0` and is 10,784 bytes long, by far the largest function in `main`.

![Largest main functions and the homoglyph check in the terminal](wl_img_2.png)
_Figure 2. `Dо` is the largest function in `main` (10,784 bytes). It renders as `Do`, but its second character is U+043E._

`Dо` is a dispatcher. It reads the `type` field of the C2 config and picks one of five delivery modes:

| Mode           | What it does                                                 |
| -------------- | ------------------------------------------------------------ |
| `exe`          | Downloads an executable to `%APPDATA%\cmd.exe` and runs it   |
| `msi`          | Downloads `%APPDATA%\w.msi` and installs it                  |
| `ps1`          | Pipes a PowerShell script to `powershell.exe` on stdin       |
| `dll_mi_main`  | Downloads `%APPDATA%\lib.dll` and calls an exported function |
| `dll_rundll32` | Downloads `%APPDATA%\lib.dll` and runs it with rundll32      |

> **Scope.** Only the `ps1` mode was executed in the lab. The other four are described from static analysis.
{: .prompt-info }

### The frontend and the exit survey

I extracted the embedded frontend with a small script that walks the `embed.FS` entries. The React bundle is a working TOTP authenticator, so the decoy holds up to a quick look. The binding for the malicious method is called in two places: when the user presses START on the first screen, and when the user closes the app. `beforeClose` on the Go side also calls `Dо` before letting the window close.

![2FA Code Engine start screen](wl_img_3.png)
_Figure 3. The decoy start screen. Pressing START calls `Dо` through the Wails binding._

Closing the app opens a short survey with the text "The window stays put until this is answered". This is consistent with a way to keep the process alive while the payload is fetched and launched. In my runs, submitting the survey produced no network traffic.

![Exit survey shown when closing the app](wl_img_4.png)
_Figure 4. The exit survey that keeps the window open after Close._

## Reconstructing the C2 protocol

Everything the emulator needs comes from the binary: where to find the C2, how to build the path, how to encrypt replies, and what each request expects back.

### Startup sequence

The Wails `startup` hook runs before the user touches anything:

1. `GetCont` resolves the dead drop and sends telemetry code 100.
2. `IsE` requests `/faq` and only continues on HTTP 200.
3. `GetConfig` requests `/config`. On failure it sends code 244 and the config stays empty.
4. If `enable_uac` is set, `RunMeElevated` relaunches the app elevated (213 on success; 212 and exit on failure).

If `GetCont` or `IsE` fail, the config is cleared and `Dо` later does nothing. This is why the sample looks clean when its infrastructure is down.

### The Telegram dead drop

`GetCont` fetches `hxxps://t[.]me/+n_A3yiwNZa5kZmRi`, a Telegram invite page, and runs the regex `fa2af.*fa2af` over the HTML. The value between the markers becomes the C2 base URL. The invite page puts the channel description in an `og:description` meta tag, so the actor only has to edit that text to move the C2. This is MITRE T1102.001, Dead Drop Resolver.

The code then calls `strings.Trim(value, "fa2af")`. `Trim` treats its second argument as a set of characters, not a prefix, so it also strips any leading or trailing `f`, `a` or `2` from the URL itself. The emulator has to serve a base URL that does not start or end with those characters.

> **Not recovered.** When I visited the invite on December 8, 2026, it showed a generic "group chat" page with no description. The invite had been revoked, so the real C2 value is unknown.
{: .prompt-warning }

![Revoked Telegram invite page](wl_img_5.png)
_Figure 5. The dead-drop invite on December 8, 2026: a generic group chat page with no description._

### Path and key derivation

The binary embeds a 64-character hex string, `866869b2…d9a53b83`. It is used twice:

- As an Ethereum private key. `AddrFromKey` calls go-ethereum's `HexToECDSA`, `PubkeyToAddress` and EIP-55 checksumming to produce `0xEb5D490443cDEd405360745C027B4d8D849b3A1E`.
- As key material. `deriveKey` trims spaces, drops the `0x` prefix, hex-decodes the string and hashes it with SHA-256. The result is the AES-256 key.

The C2 base path is the dead-drop value, a second hardcoded address, and the derived one:

```text
<dead-drop value>/0xa560979152cd0584a1902271b0B0FD11C017a8B0/0xEb5D490443cDEd405360745C027B4d8D849b3A1E
```

In this build go-ethereum is only used to build that path; there is no wallet functionality. Unit 42 describes the Wave 2 ID as a hash of a WMI host fingerprint. In this build both addresses are static, so every victim of this build requests the same path.

### Encryption and config

C2 replies are AES-256-GCM with the 12-byte nonce first and the 16-byte tag at the end, no additional data. The decrypted `/config` is JSON with seven fields:

| Field             | Effect                                        |
| ----------------- | --------------------------------------------- |
| `type`            | Delivery mode for `Dо`                        |
| `enable`          | Master switch                                 |
| `enable_uac`      | Relaunch elevated at startup                  |
| `check_av`        | Run the AV gate before delivery               |
| `trigger_process` | Wait for a named process before delivery      |
| `dll_cap_func`    | Export to call in `dll_mi_main` mode          |
| `enable_ex`       | Extra behaviour flag; not traced in this post |

With `check_av` set, `Dо` first requests `/changelog`, which returns a WMI query and namespace chosen by the C2. If any AV product other than Windows Defender reports real-time protection, delivery stops. This is consistent with the AV gating Unit 42 describes for Wave 2, but here the query itself comes from the C2.

### Endpoints and telemetry

In `ps1` mode the sequence after START is `/changelog` (the AV query; requested even with `check_av` off in my runs), the base path (the payload), `/uptime` (a script prefix and suffix), and `/brand` (the PowerShell command line). `Dо` also references `/roadmap`, `/templates`, `/themes`, `/beta`, `/quests`, `/forums` and `/comp` for the other modes.

Progress is reported with GET requests to `/expect` and a custom header `Expectd` holding a three-digit code. The misspelling is in the binary. The codes most relevant to this post:

| Code          | Meaning                      |
| ------------- | ---------------------------- |
| 100           | Dead drop resolved           |
| 244           | `/config` failed to parse    |
| 212 / 213     | Elevation failed / succeeded |
| 198           | Delivery disabled by config  |
| 200, 201, 223 | Payload stage                |
| 202, 207      | `ps1` mode started           |
| 204, 206      | `exe` mode                   |
| 225, 226, 227 | `msi` mode                   |
| 216, 217, 218 | `dll_mi_main` mode           |
| 219, 220, 221 | `dll_rundll32` mode          |
| 230           | App shutting down            |

Two details matter for detection. `/changelog`, `/uptime` and `/brand` are lowercased before the request, while the other paths keep the mixed-case EIP-55 addresses. And only the Telegram request uses the default TLS transport; the C2 client sets `InsecureSkipVerify`, which suggests the real C2 used HTTPS with a certificate the actor did not care to make valid.

## The missing envelope

The first emulator served the encrypted config as raw Base64. The loader resolved the dead drop, sent code 100, passed `/faq`, requested `/config`, and then sent code 244. Delivery never started, and `Dо` later reported 198 (disabled).

![Emulator log of the first run ending in code 244](wl_img_6.png)
_Figure 6. First emulator run: `/config` is followed by telemetry code 244, and later 198._

The decryption was not the problem: the same key and blob decrypted correctly offline. Something before decryption was rejecting the body.

I set breakpoints along the parsing path of `GetConfig` in x64dbg. Execution stopped at `0x140456E75`, where the response body is handed to the JSON decoder, and never reached the next breakpoints on the path to decryption, starting at `0x140456F17`. `RBX` held `0xDA`, which matched the body length. So the body arrived intact and the JSON unmarshal failed.

![x64dbg stopped at the JSON decoder call in GetConfig](wl_img_7.png)
_Figure 7. x64dbg at `0x140456E75`: `RBX` holds the body length (`0xDA`) and `RDI` points to the destination type at `0x140A496E0`._

The missing piece was the type the decoder writes into. I asked Sidekick a narrow question about one Go type descriptor, the destination type at `0x140A496E0`, instead of having it read the whole program. It resolved it as a pointer to an anonymous struct at `0x140A79080`:

```go
struct {
    Enc string `json:"enc"`
}
```

![GetConfig unmarshalling the C2 response into the enc struct](wl_img_8.png)
_Figure 8. `GetConfig` at `0x140456E75`: the body is unmarshalled into the struct at `0x140A79080` through the pointer type `0x140A496E0`, then the `Enc` field is trimmed and Base64-decoded at `0x140456F17`._

The config and the other text responses (`/changelog`, `/uptime`, `/brand`) are wrapped as `{"enc": "<base64>"}`. `Dо` unwraps its responses with the same struct, at `0x140457f44`. The payload itself is served as raw encrypted bytes. Once the emulator wrapped its replies this way, `GetConfig` succeeded and the rest of the chain ran.

This is the kind of question where an AI assistant saves time without costing much. One type descriptor is a small, checkable question; the struct tag is in the binary and can be confirmed by hand.

## Running the full chain

With the protocol rebuilt, the loader ran its `ps1` mode end to end against the emulator on December 8, 2026, and dropped a harmless proof file.

### Lab setup

The Linux router that serves DNS to the analysis VM also runs the emulator:

- dnsmasq resolves `t.me` and a lab C2 name (`c2.lab`) to the router.
- `t.me` is served over HTTPS with a certificate from a lab CA installed in the VM. This is needed because the Telegram request uses the default TLS transport, which validates certificates.
- The emulated invite page carries `fa2afhttp://c2.labfa2af` in its `og:description`, so the C2 itself runs over plain HTTP. The base URL was chosen so that `Trim` does not eat any of its characters.
- The C2 handler matches `/0xa560…/0xEb5D…` case-insensitively and routes by suffix. It encrypts each reply with the derived key and wraps text replies in `{"enc": …}`.
- The payload is a PowerShell one-liner that writes the date and `whoami` to `%TEMP%\wl_emu_proof.txt`.

![Emulated Telegram invite page fetched with curl from the VM](wl_img_9.png)
_Figure 9. The emulated invite page seen from the VM: the C2 base sits between the `fa2af` markers in `og:description`._

### What the loader did

The emulator log and the PCAP show the full sequence:

1. At launch: the Telegram invite, then `/expect` with code 100, `/faq`, and `/config`.
2. After START: `/changelog`, the base path (the payload), `/uptime`, `/brand`, and `/expect` with code 207.
3. On close: `/expect` with code 230.

![The loader running against the emulator](wailsloader_emulator_crop.gif)
_Figure 10. The loader running against the emulator, from dead-drop resolution through the exit survey to shutdown._

Each telemetry request in the PCAP looks like this:

```text
GET /0xa560979152cd0584a1902271b0B0FD11C017a8B0/0xEb5D490443cDEd405360745C027B4d8D849b3A1E/expect HTTP/1.1
Host: c2.lab
User-Agent: Go-http-client/1.1
Expectd: 100
Accept-Encoding: gzip
```

`Expectd` is the canonicalised form Go's HTTP client produces from the `expectd` key in the binary.

### The PowerShell chain

`/uptime` returns a prefix and suffix that wrap the payload in a Base64 decode and `Invoke-Expression`. `/brand` returns the command line. `Dо` splits that command line on spaces and starts the process in a way consistent with `exec.Command(parts[0], parts...)`, then writes the script to its stdin.

That call passes the executable name twice, once as the program and again as the first argument. Procmon shows the result:

```text
powershell.exe powershell.exe -NoProfile -NonInteractive -NoLogo -Sta -ExecutionPolicy Bypass -Command -
  └─ "C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile ... 
       └─ whoami.exe
```

The outer PowerShell treats the second `powershell.exe` as a command and starts a nested PowerShell, which reads the script from stdin and runs it. The chain still works, but it leaves a distinctive command line. That bug comes from the loader code, not from the C2, so it is a good detection anchor.

![Procmon process tree with the duplicated powershell.exe](wl_img_10.png)
_Figure 11. Procmon process tree: the outer PowerShell (PID 6332) carries the duplicated `powershell.exe`, and the nested one runs `whoami`._

![wl_emu_proof.txt written by the payload](wl_img_11.png)
_Figure 12. Proof of execution written by the harmless payload._

> **Scope.** This run covers the loader's own chain, from dead drop to payload execution. It does not cover the later stages Unit 42 describes, which depend on payloads I do not have.
{: .prompt-info }

## Same family, new build

The 2FA Code Engine loader shares its toolkit with the earlier Go/Wails builds, but its marker, invite, key and Go version are new. I compared it with two earlier Go/Wails builds that share the same toolkit, a PDF editor (`9714e527…`) and a paycheck calculator called AdPayWorks (`603264cb…`), using the same gopclntab output.

The two comparison builds were also covered in [a report](https://shreethaar.github.io/malware-analysis/posts/wailsloader-fake-pdf-editor-homoglyph-backdoor-microsofts-cdn/) by shreethaar; the comparison below is based on my own analysis of the samples.

|                  | PDF-Editor            | AdPayWorks            | 2FA Code Engine     |
| ---------------- | --------------------- | --------------------- | ------------------- |
| SHA-256 prefix   | `9714e527`            | `603264cb`            | `65bb68bc`          |
| Go version       | 1.26.4                | 1.26.5                | 1.27.1              |
| Go module        | `pdf-editor-ui`       | `paycheck-calculator` | `authenticator`     |
| Homoglyph method | `GеtStаts`            | `Dо` (4,352 bytes)    | `Dо` (10,784 bytes) |
| `main` functions | 19                    | 35                    | 54                  |
| Dead-drop marker | `i1il`                | `i1il`                | `fa2af`             |
| Signer           | Osauhing Karusoftware | Code Beyond d.o.o.    | FILIP KOZJAK        |

`Decrypt` (576 bytes), `AddrFromKey` (160 bytes) and `sendNotify` (448 bytes) are identical in size between AdPayWorks and 2FA Code Engine, and AdPayWorks already carries the `expectd` and `enc` strings. Each build has its own key and its own Telegram invite. The newer build adds `/changelog` and `/faq` and replaces `CheckCompatibilities` with `failureIF` and `checkup`.

The Telegram invite, the `fa2af` marker, the hardcoded address and the key are not listed in the Unit 42 note. [The next post](/posts/FollowingWailsLoader/) follows these differences across more builds found with the hunting rules.

## Detections

The emulation made it possible to write detections from observed behaviour, not only from strings. The YARA and Sigma rules below were validated against the lab artefacts; the broader hunting rules are covered in the next post.

### YARA for this build

The static key, the hardcoded address, the invite and the marker are unique to this build. Two of them are enough.

```text
rule WailsLoader_2FACodeEngine_Build
{
    meta:
        description = "WailsLoader build distributed as 2FA Code Engine: static key, path address, dead drop, marker"
        author      = "Luis Suastegui"
        date        = "2026-12-09"
        hash1       = "65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25"
    strings:
        $key  = "866869b20feeb5f73692cf38de51759c6d3051b92c7048dc7fc5ebdcd9a53b83" ascii
        $addr = "0xa560979152cd0584a1902271b0B0FD11C017a8B0" ascii
        $tg   = "t.me/+n_A3yiwNZa5kZmRi" ascii
        $mark = "fa2af*fa2af" ascii
        $name = "2fa_code_engine-authenticator" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}
```

### Sigma for the duplicated argv[0]

The nested PowerShell launch is the strongest behavioural signal. It comes from how `Dо` builds the process, so it should survive changes to the command line the C2 sends.

```yaml
title: WailsLoader PowerShell Launch With Duplicated argv[0]
id: ad63fa70-3e8c-4288-8b77-2146bc835776
status: experimental
description: PowerShell started with its own name repeated as the first argument, as WailsLoader does in ps1 mode
author: Luis Suastegui
date: 2026-12-09
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith:
        - '\powershell.exe'
        - '\pwsh.exe'
    - OriginalFileName:
        - 'PowerShell.EXE'
        - 'pwsh.dll'
  selection_dup:
    CommandLine|re: '(?i)^\s*"?(?:[a-z]:\\[^"]*\\)?(powershell|pwsh)(\.exe)?"?\s+"?(?:[a-z]:\\[^"]*\\)?(powershell|pwsh)(\.exe)?"?\s'
  condition: all of selection_*
falsepositives:
  - Other launchers with the same argv bug; expected to be rare
level: high
```

It fires on the outer process from the lab run and not on the nested child or on a normal PowerShell launch. A second Sigma rule covers the fixed file names in `%APPDATA%` (`cmd.exe`, `w.msi`, `lib.dll`) for the modes I did not execute.

### Network hunting

Network rules only help where the C2 traffic is decrypted, because the real C2 probably used HTTPS. Where proxy logs or TLS inspection are available, three indicators are worth hunting:

- A URL path of two Ethereum-style addresses: `(?i)/0x[0-9a-f]{40}/0x[0-9a-f]{40}(/[a-z]+)?/?$`.
- A request header named `Expectd` with a three-digit value, sent with GET to `.../expect`.
- User-Agent `Go-http-client/1.1`, useful only as a filter.

## MITRE ATT&CK

"Observed" means seen in the lab run. "Static" means found in code but not executed. Techniques from other reports are marked with their source.

The same mapping is available as an ATT&CK Navigator layer: [open it in Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Flsuastegui.github.io%2Fassets%2Fattack%2F2026-12-15-wailsloader-layer.json) or [download the JSON](/assets/attack/2026-12-15-wailsloader-layer.json).

| Technique                                       | ID                   | Evidence                                                      | Source   |
| ----------------------------------------------- | -------------------- | ------------------------------------------------------------- | -------- |
| User Execution: Malicious File                  | T1204.002            | Delivery starts when the user presses START or closes the app | Observed |
| Dead Drop Resolver                              | T1102.001            | C2 base read from a Telegram invite between `fa2af` markers   | Observed |
| Application Layer Protocol: Web Protocols       | T1071.001            | HTTP C2 with `/expect` telemetry                              | Observed |
| Encrypted Channel: Symmetric Cryptography       | T1573.001            | AES-256-GCM replies wrapped in `{"enc"}`                      | Observed |
| Ingress Tool Transfer                           | T1105                | Payload fetched from the C2 base path                         | Observed |
| Command and Scripting Interpreter: PowerShell   | T1059.001            | Nested PowerShell reading the script from stdin               | Observed |
| Subvert Trust Controls: Code Signing            | T1553.002            | Loader and installer signed by FILIP KOZJAK                   | Observed |
| Security Software Discovery                     | T1518.001            | C2-supplied WMI query against `AntiVirusProduct`              | Static   |
| Windows Management Instrumentation              | T1047                | Same WMI query                                                | Static   |
| Masquerading: Match Legitimate Name or Location | T1036.005            | Payload written as `%APPDATA%\cmd.exe`                        | Static   |
| System Binary Proxy Execution: Rundll32         | T1218.011            | `dll_rundll32` mode                                           | Static   |
| Scheduled Task, Registry Run Keys               | T1053.005, T1547.001 | Stage 2 persistence                                           | Unit 42  |

## IOCs

| Type                               | Value                                                                                                          | Source                                                                                                                                     |
| ---------------------------------- | -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| SHA-256 (loader)                   | `65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25`                                             | This analysis; sample on [MalwareBazaar](https://bazaar.abuse.ch/sample/65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25/) |
| SHA-256 (installer)                | `e27d133c3b29c1a0c0eca19b56dbb1db2f731db5c7b6dd3e7acacfdf49615cd3`                                             | This analysis; public report on [Triage](https://tria.ge/261017-asanrsfy3s)                                                                |
| Dead drop                          | `hxxps://t[.]me/+n_A3yiwNZa5kZmRi` (revoked as of 2026-12-08)                                                  | This analysis                                                                                                                              |
| Dead-drop marker                   | `fa2af`                                                                                                        | This analysis                                                                                                                              |
| C2 path address (static)           | `0xa560979152cd0584a1902271b0B0FD11C017a8B0`                                                                   | This analysis                                                                                                                              |
| C2 path address (derived)          | `0xEb5D490443cDEd405360745C027B4d8D849b3A1E`                                                                   | This analysis                                                                                                                              |
| Embedded key                       | `866869b20feeb5f73692cf38de51759c6d3051b92c7048dc7fc5ebdcd9a53b83`                                             | This analysis                                                                                                                              |
| AES-256 key (SHA-256 of the above) | `b0e206f6eafeef1c1c51e133794324e49bee66e90144458fdd9a510af1902f72`                                             | This analysis                                                                                                                              |
| Signer                             | FILIP KOZJAK, serial `2F593037D00B5679008051871A365CA4`, thumbprint `213E6698E8B0964934908DDA361E085CE4D0E102` | This analysis; signer also in Unit 42                                                                                                      |
| File paths                         | `%APPDATA%\cmd.exe`, `%APPDATA%\w.msi`, `%APPDATA%\lib.dll`                                                    | This analysis (static)                                                                                                                     |
| Install path                       | `%LOCALAPPDATA%\Notonlycode\2FA Code Engine\`                                                                  | Unit 42                                                                                                                                    |
| Stage 2 domain                     | `lodercheck[.]xyz`                                                                                             | Unit 42                                                                                                                                    |

The C2 base domain for this build is unknown, because the dead drop was revoked before analysis.

## Behavior worth hunting

- **PowerShell launched with its own name repeated.** A command line starting with `powershell.exe powershell.exe` is rare in legitimate software and comes from the loader's code.
- **A GUI app spawning PowerShell that reads from stdin.** `-Command -` with no script on the command line, parented by a signed desktop app in `%LOCALAPPDATA%`, is worth a look.
- **Executables with system names in the root of `%APPDATA%`.** `cmd.exe` outside System32 is suspicious on its own.
- **Desktop apps fetching Telegram invite pages.** A non-browser process requesting `t.me/+...` and then contacting a new domain is consistent with a dead-drop resolver.
- **HTTP paths made of two Ethereum-style addresses** and a header named `Expectd`, where traffic is decrypted.
- **Go method names mixing Latin and Cyrillic letters.** In Go/Wails apps this survives stripping and is a cheap static triage check.

## Wrap-up

With its dead drop revoked, the 2FA Code Engine loader looks like a working authenticator and nothing more. Everything needed to wake it up was in the binary: a Telegram dead drop with a new `fa2af` marker, a C2 path built from two Ethereum-style addresses, an AES-256-GCM key derived from the same embedded constant, and a JSON envelope that was only visible in a Go type descriptor. Rebuilding those pieces in an emulator let the loader run its full `ps1` chain in the lab, which exposed a nested PowerShell launch that static analysis alone would not have shown.

[The next post](/posts/FollowingWailsLoader/) uses the hunting rules from this analysis to follow the family across its builds.

## Lessons learned

- A dormant sample is not a dead end. When the protocol is in the code, an emulator turns "nothing happens" into a full execution trace.
- When a parser fails, check the envelope before the crypto. Here the key was right from the start; the problem was a one-field JSON wrapper.
- Ask an AI assistant small, checkable questions. One type descriptor cost little and unblocked the emulation.
- Detections built from execution are sturdier. The duplicated argv[0] comes from a coding bug, and that is harder for the actor to change than a domain.
- Tool gaps are temporary. When GoReSym could not parse Go 1.27, the standard library could.

## References

- Unit 42, Trojanized applications in app store (IOC note, 2026-11-29): [GitHub](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-11-29-Trojanized-applications-in-app-store.txt)
- shreethaar, WailsLoader fake PDF editor analysis (2026-09-13): [blog](https://shreethaar.github.io/malware-analysis/posts/wailsloader-fake-pdf-editor-homoglyph-backdoor-microsofts-cdn/)
- Wails project (v2 source and documentation): [GitHub](https://github.com/wailsapp/wails)
- Mandiant, Ready, Set, Go — Golang internals and symbol recovery: [Google Cloud blog](https://cloud.google.com/blog/topics/threat-intelligence/golang-internals-symbol-recovery/)
- Mandiant, GoReSym: [GitHub](https://github.com/mandiant/GoReSym)
- MITRE ATT&CK, T1102.001 Dead Drop Resolver: [attack.mitre.org](https://attack.mitre.org/techniques/T1102/001/)
