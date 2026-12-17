---
title: Following WailsLoader From Test Build to Live C2
description: Hunting 12 WailsLoader builds with Retrohunt, tracking renamed code across generations, and following a live Telegram dead drop to its C2 servers.
date: 2026-12-17
categories:
  - Threat Research
tags:
  - wailsloader
  - threat-hunting
media_subpath: /assets/img/posts/2026-12-17-FollowingWailsLoader
image:
  path: wl2_cover.png
  alt: Following WailsLoader From Test Build to Live C2
---
## Introduction

In Part 1 I rebuilt the C2 of one dormant WailsLoader build, 2FA Code Engine, and ran its full chain in a lab. This post starts from the hunting rules built there and follows the family across twelve builds, from a test build in July 2026 to a dead drop that was still live on December 10, 2026.

The result is a picture of how the actor works rather than of one sample:

- A test build, two generations of the loader and a thinner variant running in parallel.
- A dispatcher that keeps the same code but changes its name in every build, and eventually drops the Cyrillic homoglyph that the family was known for.
- Static C2 path identifiers shared across unrelated lures.
- A live Telegram dead drop that publishes two servers, a configuration server and a separate telemetry collector, and the distribution domain behind the PDF lure.

If you have not read Part 1, start with [Bringing WailsLoader Back Without Its C2](https://lsuastegui.github.io/posts/BringingWailsLoaderBackWithoutItsC2/).

## Tools used

| Tool                                       | Use                                                                                              |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------ |
| VirusTotal Retrohunt and Intelligence      | Hunting with the Part 1 YARA rules; first-seen dates; passive DNS, WHOIS and certificate history |
| gopclntab (own tool)                       | Go build info and function tables for every build                                                |
| `wl_triage.py` (own)                       | Static batch triage of all builds into one table                                                 |
| Binary Ninja 6.0 + `wl_bn_checks.py` (own) | Callee comparison and Go string header lookups                                                   |
| Sidekick                                   | One targeted question on how the thin build uses its two servers                                 |
| FOFA, Shodan, ipinfo, Etherscan, urlscan.io | Passive enrichment of servers and addresses                                                     |

No sample was executed for this post, and I did not connect to any C2 server. The tools and rules are on [GitHub](https://github.com/lsuastegui/wailsloader-research).

## Hunting with Retrohunt

The Part 1 rules were written in tiers, from build-specific to family-wide. For Retrohunt I used the two family rules that do not depend on a single build:

- `WailsLoader_Hunt_Toolkit`: a Go/Wails PE with `main.maskToRegex` and at least four functions of the loader toolkit (`GetCont`, `AddrFromKey`, `deriveKey`, `IsE`, `checkup`, and others).
- `WailsLoader_Hunt_ConfigProtocol`: a Go/Wails PE with a `t.me/+` invite and at least four strings of the config protocol (`trigger_process`, `dll_cap_func`, `enable_uac`, `expectd`, `json:"enc"`, and others).

The job returned 22 hits for 12 unique files. Ten matched both rules. Two matched only the toolkit rule: the test build (`e8ee48d5`) and the thin PDF-Editor build (`9ba0779e`), which have the toolkit but not the full config protocol.

![Retrohunt matches for the two family rules](wl2_img1.png)
_Figure 1. Excerpt of the Retrohunt results. Each build shown here matches both `WailsLoader_Hunt_ConfigProtocol` and `WailsLoader_Hunt_Toolkit`._

Five of the twelve builds were already public: four in shreethaar's report and 2FA Code Engine from Part 1. The other seven do not appear in the reports I reviewed. Three builds from shreethaar's set did not match (`9714e527`, `e203208a` and `f1711b81`). I had `9714e527` locally, so I checked it: it carries `main.maskToRegex` but only two of the toolkit functions (`checkup` and `CheckCompatibilities`), below the rule's threshold of four, and it does not match the protocol rule either. It does match the homoglyph rule, which I did not run in Retrohunt. So the family rules have a real gap for this thin build; the other two may share it or fall outside the Retrohunt window.

## Static triage at scale

Opening twelve 12 MB Go binaries one by one is slow, so I wrote `wl_triage.py`. It never runs the samples. For each file it collects the Go build info and the `main` functions (through gopclntab), Cyrillic homoglyphs and their code points, the largest function in `main`, the Authenticode signer, the version info, and the protocol strings: dead-drop marker, Telegram invite, keys and Ethereum-style addresses.

The first run got several of these wrong, and the reason is worth knowing for any Go triage. Go stores string literals back to back, with no terminator between them. A regex that expects a boundary after a string fails, and one that does not expect it over-reads into the next string:

- The invite came out as `t.me/+n_A3yiwNZa5kZmRicalled`: the 16-character invite hash glued to the next literal. Invite hashes are 16 characters, so the fix is to cut there.
- The marker `i1il` was missed because it sits inside `…encodingi1il*i1ilJHud…`.
- Keys and addresses were missed for the same reason. Without the boundary check, every key came out with one glued character in front, for example `e866869b2…` for the key confirmed in Part 1.

The tool works around this, but the exact start and length of a string can only be settled in the disassembler. Go references a global string through a header of two words, pointer and length, and that header gives both. A small Binary Ninja script, `wl_bn_checks.py`, follows the header from the string to the code that uses it. With it, the keys of five builds were confirmed as 64 characters used by `GetConfig`, `GetCont` and the dispatcher, exactly as in Part 1.

![wl_bn_checks.py resolving the key and static address of PDF Municipal](wl2_img2.png)
_Figure 2. Go string headers give the exact start and length of PDF Municipal's key (64) and static address (42), and the functions that use them._

## A test build, two generations and a thin variant

Sorted by first submission to VirusTotal, the twelve builds fall into four groups by code. First-seen is not the distribution date, but the order matches the Go toolchain and the certificate dates.

![Timeline of the 12 builds by group](wl2_img3.png)
_Figure 3. The 12 builds by first-seen date on VirusTotal and by group. PDF-Editor, the only build with a live dead drop in December, is one of the oldest._


| First seen | Build      | Lure                | Group      | Go     | Dispatcher (bytes)           | Signer                         | Marker         |
| ---------- | ---------- | ------------------- | ---------- | ------ | ---------------------------- | ------------------------------ | -------------- |
| 2026-07-07 | `e8ee48d5` | "App"               | Test build | 1.26.4 | `Dо` (3,488)                 | HORECA tech d.o.o.             | `as423`        |
| 2026-09-04 | `89c1bb04` | T2Auth Bastion      | Gen 1      | 1.26.5 | `Dо` (4,416)                 | PROGRAMVARE PARTNER ANS        | `twfa`         |
| 2026-09-05 | `9ba0779e` | PDF-Editor          | Thin       | 1.26.5 | `GеtStаts` (3,008)           | Fast Home Group LLC            | `i1il`, `i2il` |
| 2026-09-06 | `603264cb` | AdPayWorks          | Gen 1      | 1.26.5 | `Dо` (4,352)                 | Code Beyond d.o.o.             | `i1il`         |
| 2026-09-06 | `660f1a38` | Signature Nib       | Gen 1      | 1.26.5 | `Dо` (4,352)                 | CODE LOFTS d.o.o.              | `dcms`         |
| 2026-09-07 | `a66c01c5` | PDF Municipal       | Gen 1      | 1.26.5 | `Dо` (4,352)                 | Darko Parun                    | `pdf`          |
| 2026-09-20 | `52710eb4` | PLCleaner           | Gen 1      | 1.26.5 | `Dо` (4,416)                 | Pelican Finland Holding Oy     | `clnr`         |
| 2026-09-21 | `cbe79643` | Office RDP Manager  | Gen 2      | 1.27.1 | `Dо` (10,784)                | Pelican Finland Holding Oy     | `rdpp`         |
| 2026-09-26 | `65bb68bc` | 2FA Code Engine     | Gen 2      | 1.27.1 | `Dо` (10,784)                | FILIP KOZJAK                   | `fa2af`        |
| 2026-10-10 | `675971cc` | QR2 Auth            | Gen 2      | 1.27.1 | `Dо` (10,784)                | Adelise Zoe Hernandez Melendez | `qr412`        |
| 2026-10-15 | `7169885e` | RDP OfficeX Manager | Gen 2      | 1.27.1 | `Dо` (10,784)                | Pelican Finland Holding Oy     | `rdpp`         |
| 2026-10-21 | `13737885` | My 2FA KeyX         | Gen 2      | 1.27.1 | `GenerateTwoFAcode` (10,784) | YOUR CHANCE j.d.o.o.           | `my2fa`        |

**Test build.** Module `test-install`, product "App", 14 functions in `main`, and the `Greet` method from the default Wails template. It has the homoglyph dispatcher and the dead drop, but no config decryption. Its signing certificate (June 18) is the oldest in the set.

**Gen 1** (September 4 to 20) is the full loader: Go 1.26.5, a 4.3 to 4.4 KB dispatcher, `CheckCompatibilities` and a `RunDLLMiMain` delivery mode.

**Gen 2** (September 21 to October 21) moves to Go 1.27.1. The dispatcher grows to 10,784 bytes in every build, and `CheckCompatibilities` and `RunDLLMiMain` disappear as named functions. 2FA Code Engine, the Part 1 sample, belongs here.

**Thin variant.** PDF-Editor has no config decryption, no go-ethereum and no `json:"enc"` wrapper. It was first seen on September 5, in the middle of Gen 1, so it is a parallel branch, not an earlier stage. It hides its homoglyph method among decoys with ASCII names: `GetStatus`, `GetStatistic`, `GetInformation` and `GetStats`.

The lures are functional apps, not empty shells. The authenticators have working TOTP vaults and QR import, Signature Nib signs and verifies documents, and the two RDP managers implement X.224/RDP authentication.

The marker changes with every build and is usually an abbreviation of the lure: `twfa`, `dcms`, `pdf`, `clnr`, `rdpp`, `qr412`, `my2fa`. Eleven different signing certificates cover the twelve builds. The two RDP managers are the same build under two names, with the same certificate, invite and key. Pelican Finland Holding Oy signs three builds with two different certificates.

## Same code, new names

In Gen 2 the function sizes stay the same from build to build, but several names change. The dispatcher is 10,784 bytes in all five builds, and three helpers keep their sizes under different names:

| Role                                       | 2FA Code Engine | QR2 Auth  | RDP managers | My 2FA KeyX         |
| ------------------------------------------ | --------------- | --------- | ------------ | ------------------- |
| Dispatcher (10,784 bytes)                  | `Dо`            | `Dо`      | `Dо`         | `GenerateTwoFAcode` |
| Helper next to `maskToRegex` (736 bytes)   | `cancelF`       | `hexF`    | `authorize`  | `change`            |
| Former `CheckCompatibilities` (768 bytes)  | `failureIF`     | `CMP`     | `update`     | `Compare`           |
| Helper next to `RunMeElevated` (736 bytes) | `checkfunc`     | `Confirm` | `selected`   | `getCode`           |

The toolkit functions that carry the protocol keep their names in every build: `GetCont`, `GetConfig`, `IsE`, `AddrFromKey`, `deriveKey`, `Decrypt`, `sendNotify`.

The last build, My 2FA KeyX (first seen October 21), drops the homoglyph. Its dispatcher is called `GenerateTwoFAcode`, a name that fits a 2FA app. To check that it is the same code, I listed the functions each dispatcher calls in Binary Ninja and compared the lists:

```text
$ diff ~/wl_bn/65bb68bc_callees_*.txt ~/wl_bn/13737885_callees_*.txt
5a6
> main.Compare
9,11c10
< main.cancelF
< main.checkfunc
< main.failureIF
---
> main.change
12a12
> main.getCode
```

The other 26 callees are identical, from `net/http.(*Client).Get` and `encoding/json/v2.Unmarshal` to `main.Decrypt`, `os.WriteFile` and `os/exec.Command`, and Binary Ninja measures both functions at 10,755 bytes (the 10,784 in the table is the size from the Go function table). The only differences are the three renamed helpers. `GenerateTwoFAcode` is `Dо` rebuilt under a new name.

![Callee diff of the two dispatchers](wl2_img4.png)
_Figure 4. The dispatchers of 2FA Code Engine and My 2FA KeyX differ only in the names of three helpers._

This matters for detection. A rule keyed on the homoglyph would have missed this build. The toolkit rule caught it, because the actor renames the dispatcher and some helpers but not the functions that implement the protocol.

## Keys, static path addresses and clusters

Part 1 showed that the C2 path of 2FA Code Engine has two Ethereum-style segments: a static address hardcoded in the binary, used by `GetCont`, and an address derived from the embedded key with go-ethereum. Every Gen 1 and Gen 2 build follows the same scheme with its own key, so each build requests its own path.

| Build           | Static address (first path segment)          | Derived address (second segment)             | Status                               |
| --------------- | -------------------------------------------- | -------------------------------------------- | ------------------------------------ |
| 2FA Code Engine | `0xa560979152cd0584a1902271b0B0FD11C017a8B0` | `0xEb5D490443cDEd405360745C027B4d8D849b3A1E` | Confirmed in the lab (Part 1)        |
| PLCleaner       | `0xa560979152cd0584a1902271b0B0FD11C017a8B0` | `0x05b8DFcC99594F70301e8c133f3f4450A7154201` | Static from strings; key very likely |
| AdPayWorks      | `0x9a6570C6d4a34C30ab1E0E1E206834aEBEe15275` | `0x7f582563Bd3701c06b0217310147dE6B719a3d0e` | Confirmed in Binary Ninja            |
| Signature Nib   | `0x9a6570C6d4a34C30ab1E0E1E206834aEBEe15275` | `0xB343F23e7fB9ccbB09931f84C3F087AE89E55A0f` | Confirmed in Binary Ninja            |
| PDF Municipal   | `0x4E8A988873843f2443eeE6C1523a58A223f1f77C` | `0x9AFb785CA90a2179C32c2F56eEfb50d1c41f2261` | Confirmed in Binary Ninja            |
| My 2FA KeyX     | `0xda37dD401c5A5192250811915D4129505989A5f8` | `0x524be39A4260f6f7A1089De0c40A0f1499Cb8850` | Confirmed in Binary Ninja            |
| T2Auth Bastion  | `0x83caB64A8Bb6aEE36DdE6e9f8e6eD666eb396efd` | `0xd7735A82434327392487A1a70B38a038Bb8222f7` | Very likely                          |
| QR2 Auth        | `0xF449f4f587B5149431F169Cc808E318C6a25d987` | `0xB22e4F599Ad59f880981624122c8641ef246B401` | Very likely                          |
| RDP managers    | `0x07537e2e3d6DD58E8Bd7942b5b184368729486A9` | `0xCC1a5A65a6667cCE81612714DCD5Efdd8bD93c09` | Very likely                          |

"Confirmed" means the key and the static address were followed through their Go string headers to `GetConfig`, `GetCont` and the dispatcher. "Very likely" means the same extraction rule, which held in all five confirmed builds.

The key changes in every build, but the static address does not always. Two pairs of builds share it:

- 2FA Code Engine and PLCleaner share `0xa560…a8B0`.
- AdPayWorks and Signature Nib share `0x9a65…5275`.

The builds in each pair have different lures, signers, keys and Telegram invites. What they have in common is the first segment of the C2 path. My reading is that the static address identifies something more stable than the build, such as an operator, a panel or a C2 deployment. I have not confirmed that.

The addresses are not used on-chain. On December 10, 2026, Etherscan showed both shared addresses as externally owned accounts with no balance, no transactions on any of the 29 chains it lists, and no labels. In the Gen 1 and Gen 2 builds, go-ethereum is there to produce identifiers with an Ethereum address format, not to interact with a blockchain.

## A live dead drop

I checked all eleven distinct Telegram invites on December 10, 2026. Ten returned the generic "Join group chat on Telegram" page with an empty description: revoked or emptied. One was still live, the invite of the thin PDF-Editor build (`+YqZP3uv-e1A3MWYy`). The group, named "Bdhrhdhddhd" with one member, publishes two servers between two pairs of markers.

![The live PDF-Editor invite page](wl2_img5.png)
_Figure 5. The PDF-Editor dead drop on December 10, 2026, around 19:45 UTC._

![Page source with og:description highlighted](wl2_img6.png)
_Figure 6. The og:description field, the same field the Part 1 emulator served._

Defanged, the description reads:

```text
i1il hxxps://69.48.229[.]97:9091 i1il    i2il hxxps://64.94.85[.]16:9090 i2il
```

This is the same field that the emulator in Part 1 served with `fa2af` markers. Here it is real, and it lists two servers. The triage had already found both markers in this build, so the next question was what each server is for.

### Two servers, two roles

In Binary Ninja, both masks (`i1il*i1il` and `i2il*i2il`) are used by the same function, `main.(*App).GetTarget`. It downloads the invite page, builds a regex from each mask, extracts both values and returns both. I asked Sidekick one question: how are the two values used, and does the second one only come into play if the first fails? Its answer pointed to specific instructions, which I then checked in the disassembly:

```nasm
; sendNotify (telemetry)
0x1403e24c1  mov  rbx, qword [rel 0x140cd2540]   ; i2il value, pointer
0x1403e24c8  mov  rcx, qword [rel 0x140cd2548]   ; i2il value, length
0x1403e24d1  lea  rdi, [rel 0x140545891]         ; "/expect"
0x1403e24d8  mov  esi, 0x7
0x1403e24e0  call runtime.concatstring2

; GеtStаts (main C2)
0x1403e441b  mov  rbx, qword [rel 0x140cd2530]   ; i1il value, pointer
0x1403e4422  mov  rcx, qword [rel 0x140cd2538]   ; i1il value, length
0x1403e442b  lea  rdi, [rel 0x1405437a6]         ; "/test"
0x1403e4432  mov  esi, 0x5
0x1403e4437  call runtime.concatstring2
```

![Console output of the disassembly check](wl2_img7.png)
_Figure 7. The `i1il` value is joined with `/test` and the `i2il` value with `/expect`._

`startup` stores each value in its own global. The main requests (`/test` in `GеtStаts`, `/type` in `getPayloadType`) use the `i1il` value. `sendNotify` uses only the `i2il` value, with `/expect` and the `Expectd` header, the same telemetry protocol as in Part 1. No condition switches the main requests to the second server.

So the second server is not a backup:

| Marker | Server                | Role                      | Paths            |
| ------ | --------------------- | ------------------------- | ---------------- |
| `i1il` | `69.48.229[.]97:9091` | Configuration and payload | `/test`, `/type` |
| `i2il` | `64.94.85[.]16:9090`  | Telemetry collector       | `/expect`        |

In Gen 1 and Gen 2, telemetry goes to the same C2 base as the configuration. The thin build moves it to a separate host.

`GеtStаts` also has the thin-build version of the antivirus gate from Part 1. If `getCompabilityType` returns the string `true` (compared as `0x65757274` at `0x1403e4320`), it runs `CheckCompatibilities`, and if that check fails it reports through `sendCompatibility` and stops.

## The infrastructure behind the PDF lure

Everything in this section comes from passive sources: VirusTotal history, FOFA, Shodan and ipinfo. I did not connect to either server.

### The two servers

Both IPs belong to AS399629 (BL Networks), a hosting ASN. Geolocation disagrees between sources for the first IP, so I only rely on the ASN.

|             | `69.48.229[.]97` (configuration)   | `64.94.85[.]16` (telemetry)                                       |
| ----------- | ---------------------------------- | ----------------------------------------------------------------- |
| Ports seen  | 22 (OpenSSH 9.9p1 Ubuntu), 3389    | 22, 443, 3389 (RDP, Windows 10 2004), 9090                        |
| C2 port     | 9091, never seen by FOFA or Shodan | 9090, HTTPS, seen on 2026-08-21 and 2026-09-01                    |
| Passive DNS | None                               | `pdf-editore[.]com` from 2026-08-18, plus older unrelated tenants |

On August 21, 2026, FOFA recorded this response from `64.94.85[.]16:9090`:

```text
HTTP/2.0 404 Not Found
Content-Length: 19
Content-Type: text/plain; charset=utf-8
X-Content-Type-Options: nosniff
```

That is the default `http.NotFound` response of Go's `net/http` (`404 page not found` plus a newline is 19 bytes). It is consistent with a collector written in Go that only answers `/expect` and returns the default 404 to anything else, such as a scanner requesting `/`.

### The distribution domain

The passive DNS of the telemetry server leads to `pdf-editore[.]com`, which fits the PDF lure:

- Registered on June 28, 2026 at 20:35 UTC through Key-Systems GmbH.
- Resolved first to `92.246.139[.]246` (AS210644, Aeza Group), then from August 18 to `64.94.85[.]16`, the telemetry server. Each move came with a new TLS certificate.
- VirusTotal holds URLs for the site that a third party scanned on December 5, 2026, including the download path `/download/1.0.1/pdf_editor.exe`. The site root returned HTTP 200 that day. The `1.0.1` in the path does not match the `1.0.0` of the PDF-Editor builds I have, so a later build may exist.
- On December 10, a urlscan.io scan could not load the site. That does not prove it was taken down.

Aeza Group was designated by the US Treasury's OFAC on July 1, 2025 as a bulletproof hosting provider ([press release](https://home.treasury.gov/news/press-releases/sb0185)). That is a fact about the host. It does not attribute this campaign to anyone.

Both IPs also have older passive DNS entries for phishing domains: Facebook Marketplace lookalikes on the telemetry server (August 2025) and Vinted lookalikes on the Aeza IP (April 2025). These are a year older than the campaign and most likely belong to previous tenants of reused hosting IPs. I do not link them to this actor.

### Timeline

![Timeline of the infrastructure and the builds, June to December 2026](wl2_img8.png)
_Figure 8. Infrastructure and builds on one timeline, with the source of each event. The signing certificate and the domain predate the first build, and the infrastructure was still up after the last one._

The infrastructure for the PDF lure was ready weeks before the PDF-Editor build appeared, and the dead drop was still pointing to it more than three months later.

![Diamond Model of the observed WailsLoader activity](wl2_img9.png)
_Figure 9. Diamond Model of the observed activity. Only the capability–infrastructure link is established; the adversary and victim vertices are not confirmed._

## Detections

Twelve builds give a fair test of the Part 1 rules against an actor that changes things between builds.

| Rule                                   | What it keys on                                               | Result on the 12 builds                                                             |
| -------------------------------------- | ------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `WailsLoader_Hunt_Homoglyph_AppMethod` | A `main.(*App)` method name mixing Latin and Cyrillic letters | Matches `9714e527`, which both family rules miss; would miss My 2FA KeyX, which dropped the homoglyph (tested locally, not run in Retrohunt) |
| `WailsLoader_Hunt_Toolkit`             | `maskToRegex` plus toolkit function names                     | 12 of 12 Retrohunt hits; misses `9714e527` (2 of the 4 required toolkit functions)  |
| `WailsLoader_Hunt_ConfigProtocol`      | `t.me/+` invite plus config protocol strings                  | 10 of 12 (not the test build or the thin build)                                     |
| `WailsLoader_2FACodeEngine_Build`      | Key, address, invite and marker of one build                  | 1 of 12, by design                                                                  |

The homoglyph was the most visible trait of the family, and the actor dropped it. The toolkit rule kept working because it relies on the functions the actor does not rename: the ones that implement the protocol. The reverse also holds: `9714e527`, a thin build with too few toolkit functions, is caught only by the homoglyph rule. Neither rule covers the family on its own, which is why the rules are tiered.

I added one rule for clustering. It matches the confirmed static path addresses and notes in its metadata which builds share each one, so a new build that reuses an address is linked to a known cluster:

```text
rule WailsLoader_Hunt_StaticPathCluster
{
    meta:
        description = "WailsLoader build carrying a known static C2 path address (first path segment, used by main.GetCont)"
        author = "Luis Suastegui"
        date = "2026-12-10"
        cluster_a560 = "2FA Code Engine 65bb68bc, PLCleaner 52710eb4"
        cluster_9a65 = "AdPayWorks 603264cb, Signature Nib 660f1a38"
    strings:
        $a560 = "0xa560979152cd0584a1902271b0B0FD11C017a8B0" ascii
        $9a65 = "0x9a6570C6d4a34C30ab1E0E1E206834aEBEe15275" ascii
        $4e8a = "0x4E8A988873843f2443eeE6C1523a58A223f1f77C" ascii
        $da37 = "0xda37dD401c5A5192250811915D4129505989A5f8" ascii
        $83ca = "0x83caB64A8Bb6aEE36DdE6e9f8e6eD666eb396efd" ascii
        $f449 = "0xF449f4f587B5149431F169Cc808E318C6a25d987" ascii
        $0753 = "0x07537e2e3d6DD58E8Bd7942b5b184368729486A9" ascii
    condition:
        WailsLoader_Go_Wails_PE and any of them
}
```

The full rule set, including the private `WailsLoader_Go_Wails_PE` rule, is in the repository. The Sigma rule from Part 1 for the duplicated `powershell.exe` argument should also apply to other Gen 1 and Gen 2 builds when their C2 selects the `ps1` mode; I did not execute the other builds to confirm it on each.

## MITRE ATT&CK

This post adds techniques seen across the builds and the infrastructure. Part 1 covers the execution chain observed in the lab. Here, "Static" means found in code and "Passive" means found in infrastructure records.

| Technique                                      | ID        | Evidence                                                  | Source           |
| ---------------------------------------------- | --------- | --------------------------------------------------------- | ---------------- |
| Dead Drop Resolver                             | T1102.001 | Telegram invites in all builds; one live with two servers | Static, Telegram |
| Acquire Infrastructure: Domains                | T1583.001 | `pdf-editore[.]com` registered for the PDF lure           | Passive          |
| Acquire Infrastructure: Virtual Private Server | T1583.003 | Configuration and telemetry servers on AS399629           | Passive          |
| Obtain Capabilities: Code Signing Certificates | T1588.003 | Eleven certificates for twelve builds                     | Static           |
| Subvert Trust Controls: Code Signing           | T1553.002 | Every build is signed                                     | Static           |
| Masquerading                                   | T1036     | Functional lure apps; Cyrillic homoglyph method names     | Static           |
| Obfuscated Files or Information                | T1027     | Per-build renaming of the dispatcher and helpers          | Static           |
| Application Layer Protocol: Web Protocols      | T1071.001 | HTTPS C2 and separate `/expect` telemetry host            | Static, passive  |
| Security Software Discovery                    | T1518.001 | Compatibility/AV gate before delivery                     | Static           |

## IOCs

All from this analysis unless noted. The static and derived path addresses are in the table of the clusters section.

### Builds

| SHA-256                                                            | Lure                | Telegram invite                                         | Signer (serial)                                                     |
| ------------------------------------------------------------------ | ------------------- | ------------------------------------------------------- | ------------------------------------------------------------------- |
| `e8ee48d5a7c6f7773aafa2350ec4c07502efc5201ac6a2949f505d243f7308da` | Test build          | `hxxps://t[.]me/+LHzy5EOD3ypkYjRi`                      | HORECA tech d.o.o. (`2D6873822EEB8CAC36592A8F3C3FD634`)             |
| `89c1bb04e296b0084b118a07f80316b5f694d7460ab13afc216c5bacc787d236` | T2Auth Bastion      | `hxxps://t[.]me/+iIoD9gfWUFU4NzAy`                      | PROGRAMVARE PARTNER ANS (`184AF3D177711EAC2C281DE26E44F41B`)        |
| `9ba0779e868f29ffb1738ff2f95b9bb18951527ff3283b8dff20ef2896448259` | PDF-Editor          | `hxxps://t[.]me/+YqZP3uv-e1A3MWYy` (live on 2026-12-10) | Fast Home Group LLC (`56259CB3A6446C770938D076`)                    |
| `603264cbf503d230902ee89324431bf3b81aebbdb31ca3cafe2deef0652405fc` | AdPayWorks          | `hxxps://t[.]me/+3KxzpB3tzKgyMDA6`                      | Code Beyond d.o.o. (`19DBCE4E308A2479A8796E6AFAB9B7D8`)             |
| `660f1a38bb5772fd54838a3d86d17fbe9b223f31f768eb1b1519e35f5f3f1684` | Signature Nib       | `hxxps://t[.]me/+WUiDcN4CU_tjMzdi`                      | CODE LOFTS d.o.o. (`269E0446274BE9FB84A828EFA3DB84F8`)              |
| `a66c01c55a294a773c5a98b9f286b6ad32055668eb9fe8d77f1f0f55f1a481b1` | PDF Municipal       | `hxxps://t[.]me/+rCbFZ9RIdmQ5M2Iy`                      | Darko Parun (`106DB41DF2381F3858ACD9809B904F02`)                    |
| `52710eb4130d4b17337153bece8c7c9b3ef168038abc30544f874bddb12b7031` | PLCleaner           | `hxxps://t[.]me/+PXnulwbY41ljMzky`                      | Pelican Finland Holding Oy (`5B3B0290D22D9D181DD3183AAB39ACBE`)     |
| `cbe79643f6a370fe0850bf5bf35bb15f19a727044fa85e9e671fc57b2db2afaa` | Office RDP Manager  | `hxxps://t[.]me/+yxuLqpii3H42YTU6`                      | Pelican Finland Holding Oy (`1575AA28624E4EE4704303DD356D8ED1`)     |
| `65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25` | 2FA Code Engine     | `hxxps://t[.]me/+n_A3yiwNZa5kZmRi`                      | FILIP KOZJAK (`2F593037D00B5679008051871A365CA4`)                   |
| `675971cc1e2c889b2804336626f4e2d1489b7878c15817b57847d1d88347b76c` | QR2 Auth            | `hxxps://t[.]me/+P80BUB3VtLhhMmUy`                      | Adelise Zoe Hernandez Melendez (`1F2F4DDC5D24A208DF6D068654F265BB`) |
| `7169885e9230836cf829ee86035864806a8720cb644e5a1d7f53f914b330cab2` | RDP OfficeX Manager | `hxxps://t[.]me/+yxuLqpii3H42YTU6`                      | Pelican Finland Holding Oy (`1575AA28624E4EE4704303DD356D8ED1`)     |
| `137378852febadf6ad9db67eb5a1dd4255611c7f82465d6a9e182a3373636a3d` | My 2FA KeyX         | `hxxps://t[.]me/+rBnS8m_co1hjYjgy`                      | YOUR CHANCE j.d.o.o. (`433B32C5980C90C05916CF25EB0DC7A5`)           |

### Network

| Type                          | Value                                                     | Note                                              |
| ----------------------------- | --------------------------------------------------------- | ------------------------------------------------- |
| C2 (configuration, payload)   | `hxxps://69.48.229[.]97:9091`                             | From the live PDF-Editor dead drop, marker `i1il` |
| C2 (telemetry)                | `hxxps://64.94.85[.]16:9090`                              | From the live PDF-Editor dead drop, marker `i2il` |
| Distribution domain           | `pdf-editore[.]com`                                       | Registered 2026-06-28                             |
| Download URL                  | `hxxps://pdf-editore[.]com/download/1.0.1/pdf_editor.exe` | Seen in VirusTotal, 2026-12-05                    |
| Earlier hosting of the domain | `92.246.139[.]246`                                        | AS210644, Aeza Group, 2026-06-28 to 2026-08-18    |

## Behavior worth hunting

- **Signed Go/Wails desktop apps that fetch `t.me/+` invite pages.** Every build in this set carries the call in its startup code; in 2FA Code Engine (Part 1) it ran before any user interaction.
- **HTTPS to a bare IP on an unusual port right after a Telegram request**, such as 9090 or 9091, from a non-browser process.
- **Requests to `/expect` with an `Expectd` header.** In the thin build they go to a different host than the main C2, so look for the header, not only for one destination.
- **Two Ethereum-style addresses as consecutive path segments** in proxy logs, where traffic is decrypted.
- **Go binaries whose largest `main` function is a ~10 KB method on `App`** with a generic or misleading name. Size is harder to change than names, as the renamed Gen 2 helpers show.
- **New code-signing certificates on desktop utilities** (2FA, PDF, RDP, cleaners) from small companies, used within weeks of issuance.

## Wrap-up

Starting from one dormant build, two family rules found twelve. Seen together, they show an actor that iterates quickly: a test build in July, a full loader in early September, a rebuilt loader on a new Go toolchain from late September, and a thin variant running alongside. Between builds the actor changes the lure, the signer, the marker, the key and some function names, and in the last build drops the homoglyph. What stays the same is the protocol and the toolkit that implements it, and that is what the hunting rules key on.

One dead drop was still live on December 10, 2026. It published a configuration server and a separate telemetry collector, and their roles were confirmed in the binary, not guessed from the order. Behind the PDF lure sits a distribution domain registered in June, first hosted on an IP of a sanctioned bulletproof hosting provider, and moved to the telemetry server in August.

## Lessons learned

- Hunt for what the actor needs, not what they show. The homoglyph was the family's signature, and it was dropped. The protocol functions were never renamed.
- In Go, string boundaries come from the header, not from the bytes. Regex extraction over packed strings both misses and over-reads; the pointer and length settle it.
- Compare functions by what they call, not by their name. A callee diff showed that a renamed dispatcher was the same code.
- Check every dead drop, not just the one you started with. Ten of eleven were dead; the eleventh gave real infrastructure.
- An order is not a role. Two servers in one description looked like primary and backup; the code said configuration and telemetry.
- Separate the campaign from the IP's history. Both servers had older phishing tenants that have nothing to do with this actor.

## References

- Part 1, [Bringing WailsLoader Back Without Its C2](https://lsuastegui.github.io/posts/BringingWailsLoaderBackWithoutItsC2/)
- Unit 42, Trojanized applications in app store (IOC note, 2026-11-29): [GitHub](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-11-29-Trojanized-applications-in-app-store.txt)
- shreethaar, WailsLoader fake PDF editor analysis (2026-09-13): [blog](https://shreethaar.github.io/malware-analysis/posts/wailsloader-fake-pdf-editor-homoglyph-backdoor-microsofts-cdn/)
- US Department of the Treasury, OFAC designation of Aeza Group (2025-07-01): [press release](https://home.treasury.gov/news/press-releases/sb0185)
- MITRE ATT&CK, T1102.001 Dead Drop Resolver: [attack.mitre.org](https://attack.mitre.org/techniques/T1102/001/)
- Tools and rules for this series: [GitHub](https://github.com/lsuastegui/wailsloader-research)

