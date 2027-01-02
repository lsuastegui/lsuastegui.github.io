---
title: A Local LLM as Sandbox Triage, Not as Analyst
description: How I added a local gpt-oss:20b triage step to CAPEv2, what stopped its hallucinations, and where it still needs an analyst.
date: 2026-12-26
categories:
  - Malware Analysis
tags:
  - capev2
  - llm
  - sandbox
media_subpath: /assets/img/posts/2026-12-26-ALocalLLMasSandbox
image:
  path: cover.png
  alt: A Local LLM as Sandbox Triage, Not as Analyst
---
xcx## Introduction

A 20-billion-parameter model running on a laptop with 4 GB of VRAM is not a malware analyst. It can still be a useful first pass over a sandbox report, as long as code checks every claim it makes and it is allowed to say “I don’t know”.

This post describes how I added a local LLM to my CAPEv2 sandbox to triage every analysis. The model runs in Ollama on a separate laptop, so the sample never leaves my network, and neither does its report. Enrichment works by hash on purpose: VirusTotal and Kesakode are queried with hashes, never with the file. That confidentiality is the whole point of running it locally.

On ten real samples, gpt-oss:20b got the verdict right in 9 of 10 cases, the family in 4 of 10, and recalled about 37 % of the published IoCs. Those numbers are not good enough to trust the model alone. They are good enough for triage, if the code around it validates what it says and forces `ANALYST REVIEW REQUIRED` when the evidence is thin.

The post covers the architecture, how I treat the sample as hostile input to the model, what stopped the hallucinations, the benchmark, two real reports, a detour into anti-evasion, and what all this costs on consumer hardware.

## Lab setup

The lab has two machines on an isolated network. Neither the guest nor the model has internet access during an analysis.

| Role | Hardware and software |
| --- | --- |
| Sandbox host | CAPEv2 on a headless laptop, KVM/QEMU 9.2.2 (rebuilt, see the anti-evasion section), INetSim for simulated network services |
| Guest | Windows 10 x64, 4 vCPU, 8 GB RAM, 1920×1080, clean snapshot restored after every task |
| Model host | Lenovo ThinkPad P16 Gen 1, Intel i7-12800HX (16 cores), 64 GB RAM, NVIDIA RTX A1000 Laptop with 4 GB VRAM |
| Model runtime | Ollama, gpt-oss:20b by default; qwen3:14b and qwen3:30b-a3b also tested |
| Static tools | Malcat (Kesakode), capa (Mandiant), YARA Forge rules |

Samples are never uploaded anywhere. Lookups by hash are a deliberate part of the design: the sample’s SHA-256 goes to VirusTotal (no file upload, no URL submission), and Malcat’s Kesakode lookup sends code hashes. The report itself leaves only when I pick Claude for a task.

With 4 GB of VRAM, most of a 20B model runs on the CPU. That shapes everything else in this post, from the time per sample to the temperatures in the cost section.

## How the AI module fits in CAPE

CAPE never waits for the model. A reporting module builds a compact summary of the report and drops it in a queue; it makes no network call and adds a few seconds to processing.

A separate service drains the queue and calls Ollama. If the model laptop is off, it retries every 10 minutes, and a job expires after 7 days. The result is written back as `ia/resumen.json`, a Markdown summary, a key in `report.json` and MongoDB, an “AI summary” tab in the web UI and a PDF report.

![Pipeline: CAPE processing, reporting module, queue, AI service, Ollama or Claude, validation in code, outputs](img_1.png)
_Figure 1. How the AI triage fits in CAPE. The sandbox only enqueues, and nothing reaches the analyst before validation._

The PDF comes in two editions. The internal one is complete. The public one redacts the sandbox user, host name, internal IPs, credentials and tokens in URLs; the two reports shown later are public editions.

Each task can override the defaults from the Submit page: skip the AI step, pick the engine (Figure 2), or turn reasoning on or off. The second engine is Claude, used only on demand for samples worth it. It runs as its own service, with no tools, no MCP servers, an empty working directory and a firewall that only allows local DNS and Anthropic’s API.

![CAPE Submit page with the AI engine selector open, showing Local gpt-oss:20b, Claude and None](img_2.png)
_Figure 2. The AI engine selector on CAPE’s Submit page._

This is not the same thing as CAPE’s MCP server. The [CAPE MCP](https://capev2.readthedocs.io/en/latest/usage/mcp.html) lets an external AI client drive and query CAPE. Here CAPE calls a model after every analysis, and with Ollama the report never leaves the network. The two are complementary.

## Treating the sample as hostile input

Everything the model reads was chosen by the malware author. Command lines, file names, mutexes, HTTP bodies and strings all reach the prompt, so prompt injection is part of the threat model, not a hypothetical.

The design assumes the injection will sometimes work and limits what it can achieve:

- **No tools.** Neither engine can run commands, read files or browse. The worst a successful injection can do is write a misleading summary.
- **Literal validation.** Every indicator the model returns must appear verbatim in the CAPE report, or it is discarded. Sections it cites must exist.
- **No fetching while rendering.** WeasyPrint builds the PDF with a URL fetcher that only accepts `data:` URIs, so a URL planted in the report cannot make the server fetch anything.
- **Escaped output.** The web tab renders the summary through Django autoescaping, so model output cannot become stored XSS.
- **Hardened processing.** The CAPE processing service runs with `NoNewPrivileges` and related systemd restrictions; the Claude service has no tools, an empty directory and network access only to its API.

The model is treated like any other untrusted parser. Its output is data to be checked, never an instruction.

## Stopping the hallucinations

What removed the hallucinations was the code around the model, not a better model. I tuned the pipeline on task 23, a harmless batch script I wrote that downloads a file with `curl`, so the ground truth was fully known.

The first runs were bad in instructive ways. Without reasoning, qwen3:30b-a3b reported the INetSim address as an IoC despite an explicit rule, added ATT&CK techniques “just in case” and called the script an infostealer. Every run also listed registry keys that were plain Windows noise.

### Give the model a way to say benign

Two baseline tasks fixed most of the noise: one with no network and one with harmless network activity. Their registry keys, mutexes and processes became a noise list that is removed before the prompt is built. I also made “benign” and “insufficient evidence” valid answers instead of implying that every sample is malicious.

| Task 23, qwen3:30b-a3b with reasoning | Before | After |
| --- | --- | --- |
| Verdict | malicious, downloader | benign, test script, high confidence |
| Noise keys and mutexes reported | 13 + 5 | 0 |
| ATT&CK techniques | 5 (1 wrong) | 0 |
| Model time | 28 min | 45 min |

The cost was twice as much reasoning. The list has a known blind spot: a pattern that hides Edge Update noise would also hide persistence written to those same keys.

### Validate everything in code

The next step was to stop trusting the output at all. The prompt asks for JSON with evidence for every claim, at low temperature (0.1 for gpt-oss; Qwen recommends about 0.6 in thinking mode, and lower values made it reason much longer). Then code checks each item:

- An IoC must appear literally in the report, and it is tagged SAMPLE or NOISE.
- INetSim’s addresses and the guest network are never IoCs or C2 (details in the simulated-network section).
- A cited report section must exist.
- An ATT&CK technique is kept only if a CAPE signature or capa supports it. Techniques whose signatures also fire on the clean VM are moved to a “generic” line.
- If there is no activity, the verdict is forced to “insufficient evidence”.

On task 23, with commands included in the ground truth, the three local models ended with no surviving hallucinations:

| Model | IoC precision, model → validated | IoC recall | Surviving hallucinations |
| --- | --- | --- | --- |
| gpt-oss:20b | 89 % → 100 % | 50 % | 0 % |
| qwen3:14b | 82 % → 90 % | 56 % | 0 % |
| qwen3:30b-a3b | 70 % → 78 % | 44 % | 0 % |

Validation does not make the model more complete. It only guarantees that what reaches the analyst exists in the report. That trade is the right one for triage.

## Benchmark with 10 real samples

The local model is good at the verdict and poor at the family. I ran ten recent samples with published reports (listed at the end), from stealers and loaders to ransomware and an IIS backdoor, and scored each engine against the same input.

The ground truth for IoCs was the published indicators that actually appear in the CAPE report, plus the sample hash and the executed commands. An indicator the sandbox never saw cannot count against the model.

| Engine | Verdict | Family | IoC recall | Discarded by validation | Time per sample |
| --- | --- | --- | --- | --- | --- |
| gpt-oss:20b (local) | 9/10 | 4/10 | 37 % | 10 of 291 items | ~26 min |
| qwen3:14b (local) | 10/10 | 4/10 | 32 % | 31 of 259 items | ~32 min |
| Claude (on demand) | 10/10 | 4/10 | 47 % | 0 of 247 items | ~19 s |

Figure 3 puts the two numbers that matter for triage side by side: how much each engine finds and how long it takes.

![Bar chart of IoC recall and model time per sample for gpt-oss:20b, qwen3:14b and Claude](img_3.png)
_Figure 3. IoC recall and model time per sample in the benchmark._

The only verdict gpt-oss missed was TOLLBOOTH, an IIS module that cannot run outside IIS. With only static data it answered “insufficient evidence”, which is defensible.

The three engines got the same four families right: XLoader (Formbook), CASTLESTEALER, TOLLBOOTH and The Gentlemen. In the other six they copied a label from VirusTotal or a generic YARA rule, such as Whisperer, Bypassuac, Snake, Mallox or Astraea. A stronger model did not fix this.

I rewrote the family prompt to forbid copying labels. Both engines then answered “unknown” for five of the six, which is honest but not useful, and gpt-oss still called the Vidar sample CoinMiner02. CAPE extracted no configuration from any of the ten samples, so there was nothing better to anchor on.

The conclusion is to take the family away from the model. In triage mode the model does not name the family. The report shows YARA hits, Kesakode similarity and VirusTotal labels as hints, each with where it matched, and the analyst decides.

Times are indicative. The model laptop throttled during most runs, and for part of the benchmark I disabled turbo, which cost 20 to 55 % per sample.

## Triage mode and ANALYST REVIEW REQUIRED

After the benchmark I stopped asking the model to be an analyst. The default local mode is now triage: tell me how urgent this is, what I can act on, and whether I need to look myself.

A triage report has a fixed shape:

1. **Priority**, set by the model.
2. **Status**: either “Triage complete” or `ANALYST REVIEW REQUIRED`, with the reason and who raised it.
3. **Actionable indicators**, all validated literally and tagged SAMPLE or NOISE, with the report field each came from.
4. **Context** in a few paragraphs, each ending with the report sections that support it.
5. **Where to look first**: up to three processes, files or connections.
6. **Family and hints**: “unidentified” unless a CAPE configuration or a CAPE family rule supports it; YARA Forge hits, Kesakode and VirusTotal labels are shown as hints.
7. **ATT&CK** from CAPE signatures only, generic techniques listed apart, then capa and Malcat results.

In the web UI the same report appears in its own tab, with every indicator next to the report field it came from (Figure 4).

![AI triage tab in the CAPE web UI for task 35, with priority, status, validated IoCs and context](img_4.png)
_Figure 4. The triage tab in CAPE’s web UI, task 35._

The review flag can come from the model or be forced by code. The code forces it when the evidence is thin: the sample barely ran, hit the hard timeout, or validation discarded more than 30 % of the model’s items. The model is no longer allowed to fill a gap with a confident guess.

In the batch of tasks 30 to 39, seven of ten reports came out as `ANALYST REVIEW REQUIRED`. The model itself asked for review in five of them. The code added its own reasons: two hard timeouts from evasive samples, low activity, a static-only sample and two discard rates above 30 %. That sounds like a failure, but it is the intended behaviour. The triage value is in ordering the queue and handing over validated indicators, not in closing tickets on its own.

The OXLoader run shows why the flag matters. Before triage mode, gpt-oss called the evasive sample “malicious” with high confidence and never mentioned evasion, while Claude said “suspicious” with low confidence. Neither said benign, but only one was honest about what it did not see.

## Two real reports

Both reports below are the public PDF editions produced by gpt-oss:20b. One asked for a human, the other closed on its own, and both contain mistakes that validation could not catch.

You can download both reports as they came out of the pipeline, unedited and mistakes included: [task 30 (PDF)](/assets/img/posts/2026-12-26-ALocalLLMasSandbox/task-30-triage-report.pdf) and [task 35 (PDF)](/assets/img/posts/2026-12-26-ALocalLLMasSandbox/task-35-triage-report.pdf). Only the public redaction described above was applied.

### Task 30, a stealer that also mines

The sample is the Vidar core payload from Unit 42’s report on a Vidar and XMRig campaign (cluster D). The model set priority High and raised the review flag itself: “Evasion techniques, shellcode extraction, and incomplete network data make automated triage unreliable” (Figure 5).

![First page of the task 30 triage report, priority High and ANALYST REVIEW REQUIRED](img_5.png)
_Figure 5. Task 30, first page of the public triage report._

The indicators are the useful part. All 34 items survived validation, and they include:

- DNS lookups for `ip-api[.]com`, `api.telegram[.]org` and the mining pool `pool.supportxmr[.]com`.
- A Telegram Bot API `sendMessage` call to `bot8789669183:[REDACTED]` with the text “X3D MINER • NEW LOG”. I redacted the token.
- A connection attempt to `136.243.203[.]109`. The guest has no internet, so it never reached the real server.
- Persistence through a scheduled task, `SystemAgentService`, that runs a dropped `NisSrv.exe -s` at logon, plus a Run key with the same name.
- `WinRing0x64.sys`, a driver commonly dropped by XMRig-based miners, next to a process started with `--config=...mgwthmc2.dat`.

The narrative has errors that literal validation cannot see. It calls `MicrosoftUpdate.exe` the miner, but the CoinMiner YARA hit is on `MicrosoftEdgeUpdate.exe`, the process started with `--config`. The Vidar strings rule matched the unpacked payload of `MicrosoftUpdate.exe`, which points to the stealer, not the miner (Figure 6). It also describes the IP as used “for telemetry and command execution”, which the run does not show.

![Family and hints section of the task 30 report with YARA hits per file](img_6.png)
_Figure 6. Task 30, family hints and where each YARA rule matched._

The family stays “unidentified” by design. The code assigns a family only from a configuration CAPE extracted or from one of CAPE’s own family rules (those with a `cape_type`) on a payload or memory dump. The Vidar rule comes from YARA Forge, so it is shown as a hint. CAPE’s CoinMiner02 rule did match, but on a dropped file, which the family logic does not consider.

Every value was real; the relationships between them were not always right. That is the limit of this kind of validation and the reason a human still reviews.

### Task 35, The Gentlemen

The second sample is a Go build of The Gentlemen ransomware from Microsoft’s report. It encrypts only when given its password argument, so in the sandbox it printed its banner through two PowerShell `Write-Host` calls and stopped. In both runs below the model set priority High and marked the triage complete (Figure 7).

The first triage, on 19 December, showed a failure I had not planned for. The model called a destination address a “simulated INetSim IP, not a real C2” and, in the same sentence, said the connections confirmed a command-and-control channel. After the fix described in the next section, I reprocessed the task with the same model.

| Task 35, gpt-oss:20b | Before (19 Dec) | After (21 Dec) |
| --- | --- | --- |
| Model time | 2,085 s | 938 s |
| Priority and status | High, triage complete | High, triage complete |
| IPs among the IoCs | none (2 removed by validation) | none (the model proposed none) |
| Sentence about the network | “simulated INetSim IP, not a real C2 … confirming a command-and-control channel” | no sentence calls the IP a C2 |
| Limitations | network not mentioned | “Network activity is simulated by InetSim; no real C2 communication was observed.” |
| Items discarded by validation | 4 of 21 (2 unsupported) | 3 of 23 (3 unsupported) |

![First page of the new task 35 triage report, priority High and triage complete](img_7.png)
_Figure 7. Task 35, first page of the public triage report after the fix._

The useful parts did not change: the sample hash, the four payloads CAPE dumped, the PowerShell commands with “The Gentlemen” banner and the YARA hint `SIGNATURE_BASE_MAL_RANSOM_Gentlemen_Jun26_1` on the sample. The family stays “unidentified” and the rule is shown as a hint; the analyst confirms it in seconds.

The fix removed one error, not all of them. The new run still tags Windows WMI performance-counter activity (`Global\ADAP_WMI_ENTRY`, `Global\RefreshRA_Mutex`, `WmiApRpl` keys) as SAMPLE and reads it as an attempt to “manipulate WMI performance counters and avoid detection”; it is consistent with Windows refreshing its WMI performance adapters. It points to `powershell.exe` as “execution of malicious payloads”, when PowerShell only printed a banner. It also claims that the dropped files and payloads are listed in VirusTotal as Gentlemen, and cites a real report field for it. The sandbox only looks up the sample’s own hash, so that part is invented, and literal validation cannot catch it because the cited field exists. Unsupported items went from 2 to 3, which on a single run per prompt says nothing either way.

“Triage complete” here means the priority and indicators are usable, not that the report is right in every line. For a known ransomware family that did not execute its payload, that is enough to route it.

## Filtering the simulated network in code

The prompt already said that INetSim’s address is never an IoC, and on task 35 the model even repeated it. It still wrote “command-and-control channel” in the same sentence. A rule in the prompt is a request; the same rule in code is a guarantee.

The stakes are concrete. INetSim answers every DNS query with one fixed address, and in my lab that address belongs to Cloudflare. A triage report that lists it as a C2 invites someone to block it, and blocking a Cloudflare address can break unrelated sites. I do not publish the address here for the same reason.

### Before the model

- On every analysis, the code reads what counts as simulated from the configuration: INetSim’s default DNS answer and bind address, the INetSim server in CAPE’s routing settings and the guest’s virtual network.
- Connections to those addresses move out of the normal TCP and UDP lists into a separate `simulated_connections` field. The input carries a note that the simulated network is never C2 and never an IoC.
- Fake DNS answers and Suricata alerts toward those addresses are tagged the same way. Domains the sample asks for still count as IoCs.
- The prompt tells the model to call any mention “simulated by InetSim”.

### After the model

- Simulated addresses, and URLs built on them, are removed from the IoCs. That removal does not count as a hallucination.
- If free text calls a simulated address a C2 or an IoC without negating it, the sentence is corrected and the triage switches to `ANALYST REVIEW REQUIRED`, with the reason stated.

I replayed the old task 35 triage through the new check without asking the model again. “Confirming a command-and-control channel” became “confirming a server simulated by InetSim (not a real C2/IoC)”, and the triage moved to review. That replay also caught a bug: the old text used a Unicode hyphen in “command‑and‑control”, and the regular expression only matched the ASCII one.

One trace of the simulated network remains, and it is not the model’s. The ATT&CK table still lists T1071 Application Layer Protocol, because CAPE’s `network_cnc_http` and `network_http` signatures fire on the HTTP traffic that INetSim answers. That row comes from CAPE, so the correction leaves it alone; read it as “the sample tried to talk HTTP”, not as proof of a live C2.

## Anti-evasion detour

A model can only triage what the sample does, so a sample that detects the sandbox wastes the whole pipeline. Hardening the guest cut al-khaser’s detections from 22 to 6, but one benchmark sample still evades.

I rebuilt QEMU so the guest presents itself as a Dell machine: Intel HD 630 graphics with a Dell subsystem ID at 1920×1080, real-looking SMBIOS and ACPI tables, plus the audio, sensor and WMI hardware classes a laptop would have. Then I took a new clean snapshot and ran the same tests before and after.

| Test | Before | After |
| --- | --- | --- |
| al-khaser v1.1.0 x64 | 22 detections | 6 detections |
| pafish v0.6 x64 | 3 (RDTSC, no click, no double click) | 4 (same 3 + implausible dialog confirmation) |
| OXLoader sample | 2 processes, 232 API calls, hard timeout | 4 processes, 265 API calls, hard timeout |

The 16 al-khaser checks that disappeared were all hardware: QEMU strings in ACPI, small SMBIOS tables, missing temperature, fan and voltage sensors, and empty WMI classes such as `Win32_CacheMemory` and `CIM_Slot`.

After the rebuild, the QEMU, SMBIOS, ACPI and KVM checks all pass; in this part of the output only the Hyper-V global objects check still fails (Figure 8).

![al-khaser console after hardening, QEMU, SMBIOS, ACPI and KVM checks GOOD, Hyper-V global objects BAD](img_8.png)
_Figure 8. al-khaser after hardening (task 47), virtualization checks._

Of the six that remain, three are caused by CAPE’s own monitor (`SeDebugPrivilege`, `VirtualAlloc` write watch and `GetModuleInformation`), not by the VM. The others are a generic ACPI string check that also fails on real PCs, Hyper-V global objects, and the lack of user input. Figure 9 shows the full list. pafish added one detection, so the human-interaction side still needs work.

![al-khaser checks reported as BAD before and after hardening, 6 still detected and 16 fixed](img_9.png)
_Figure 9. al-khaser detections before (task 45) and after (task 47) hardening._

The test has limits worth stating:

- **Version.** Both runs used the official al-khaser v1.1.0 x64 release. Its console banner still prints “version 0.82”, a string the source never updated, so Figure 8 shows the same binary.
- **Timing attacks were not measured.** al-khaser’s timing section starts with a 600-second sleep, longer than the 420-second analysis timeout, so CAPE ended both runs there.
- **CAPE’s monitor is visible regardless.** In the “before” run, al-khaser filled the console with `Injected library` lines pointing at CAPE’s monitor DLL. Hardening the VM does not hide the sandbox’s own instrumentation.
- **No “before” screenshot of the VM checks.** CAPE took no screenshot of that screen in task 45, so the before column of Figure 9 comes from al-khaser’s log.

OXLoader queries memory and CPU information, and about 10 seconds later CAPE’s agent stops responding until the hard timeout. Elastic documents checks on CPU count, memory and screen refresh rate. I have not confirmed which check it still trips.

### The Microsoft Store red herring

Early screenshots showed the Microsoft Store open during analyses, whatever the sample was. No sample caused it. Windows had prelaunched the Store as a UWP app before I saved the snapshot, so every restore brought it back. Disabling UWP prelaunch and retaking the snapshot removed it.

The lesson is to inspect the clean snapshot the same way you inspect a detonation. Anything running in it shows up in every report and, without a baseline, in the model’s summary too.

## The cost

Privacy is paid in time and heat. A local triage takes between half an hour and an hour per sample, against about 19 seconds for Claude.

In the benchmark gpt-oss:20b averaged about 26 minutes per sample. The two triage reports above took 59 minutes (task 30) and 35 minutes (task 35, first run) of model time; the task 35 rerun took 16 minutes.

The laptop was not built for this load. During a qwen3:30b-a3b run, HWiNFO showed the CPU package at 98–100 °C with a 102 °C peak, thermal throttling 100 % of the time, about 61 W of package power and an average effective clock of 2.1–2.3 GHz (Figure 10). The power limit was 109 W, so heat, not power, was the limit. The GPU sat at 53 °C, using 2.6 of its 4 GB.

![nvidia-smi and HWiNFO during inference, CPU package at 98 to 100 degrees with thermal throttling](img_10.png)
_Figure 10. GPU and CPU sensors during a qwen3:30b-a3b run._

A later capture during a reprocess showed the same picture, with a 105 °C peak. Disabling turbo brought temperatures down but made each sample 20 to 55 % slower, so I left turbo on.

The cooling ended up improvised: the laptop on a metal stand on top of a pile of books, with a desk fan blowing at its underside (Figure 11). I added the fan while also changing turbo settings, so I cannot say how much the fan alone helped.

![ThinkPad on a metal stand on a stack of books with a desk fan aimed at its underside](img_11.jpg)
_Figure 11. Consumer-grade cooling for a 20B model._

The cloud engine is the opposite trade. It is about 80 times faster and had the best IoC recall (47 % against 37 %) with nothing discarded by validation. It tied with the local models on family (4/10), the report leaves the network and it uses my subscription quota. I use it only for samples where speed or depth matters more than confidentiality.

## Tested samples

All ten hashes were copied from the linked reports. CAPE task numbers are from the benchmark run.

| Family | Type | SHA-256 | Source |
| --- | --- | --- | --- |
| XLoader 8.7 (Formbook) | Stealer | `316fee57d6004b1838576bb178215c99b56a0bd37a012e8650cd2898041f6785` | [Zscaler ThreatLabz](https://www.zscaler.com/blogs/security-research/latest-xloader-obfuscation-methods-and-network-protocol) |
| CASTLESTEALER | Stealer (.NET) | `4ec9d9d4d10ad78fc6d7bda7cb17d52984878ccd2dd4302fd1cef152313b9741` | [Elastic Security Labs](https://www.elastic.co/security-labs/oxloader-malware-loader-infostealer) |
| Vidar (task 30) | Stealer, drops a miner | `7ed4a256e1d281cb4f194d13ff554fd4fb280dafde0a67a18115ea038ea6c87d` | [Unit 42](https://unit42.paloaltonetworks.com/vidar-stealer-xmrig-miner-campaign-analysis/) |
| WinWatchdog side-load package | EDR killer, loader | `f7ad94dd80c54168eb486024dd143143543c0e930e4d6789d37b49c3d4088579` | [Acronis TRU](https://www.acronis.com/en/tru/posts/nemesiis-48-hours-in-who-is-exploiting-cve-2026-142748-and-what-they-want/) |
| WinWatchdog implant | Implant, EDR killer | `958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e` | [Acronis TRU](https://www.acronis.com/en/tru/posts/nemesiis-48-hours-in-who-is-exploiting-cve-2026-142748-and-what-they-want/) |
| TOLLBOOTH | IIS backdoor module | `915441b7d7ddb7d885ecfe75b11eed512079b49875fc288cd65b023ce1e05964` | [Elastic Security Labs](https://www.elastic.co/security-labs/tollbooth) |
| Agent Tesla | Stealer, RAR dropper | `948c8c69fe02eda9231aebfa5c626335307058ac74a5c3c40b346179a1bfc982` | [ANY.RUN](https://any.run/cybersecurity-blog/agent-tesla-latam-enterprise/) |
| The Gentlemen (task 35) | Ransomware (Go) | `22b38dad7da097ea03aa28d0614164cd25fafeb1383dbc15047e34c8050f6f67` | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/05/28/the-gentlemen-ransomware-dissecting-a-self-propagating-go-encryptor/) |
| Weaxor | Ransomware | `0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7` | [Sophos](https://www.sophos.com/en-us/blog/nemesiis-leads-to-multiple-strains-of-ransomware) |
| OXLoader | Loader | `c85f2765a6c3c3f3907c17e57df12f8f68826f74bff3bbfd272af50666d065fe` | [Elastic Security Labs](https://www.elastic.co/security-labs/oxloader-malware-loader-infostealer) |

## Wrap-up

A small local model is a usable triage layer for a private sandbox. It gets the verdict right most of the time, hands over indicators that are guaranteed to exist in the report and says when a human must look.

It is not an analyst. It names families poorly, it misreads relationships between real artefacts and it takes up to an hour per sample on a laptop. Everything that makes it useful lives in the code around it.

## Lessons learned

- Validation, not model size, removed the hallucinations. Check every value against the source and drop what does not match.
- Let the model say benign, insufficient evidence or “I need a human”. A model forced to choose will guess.
- Take family attribution away from the model. YARA, configs and code similarity do it better and say where they matched.
- Literal validation cannot catch wrong relationships between real values. Keep a human on the narrative.
- Treat the sample as an attacker talking to your model: no tools, escaped output, no fetching during rendering.
- Baseline the clean snapshot. Windows noise, and even a prelaunched Store app, end up in every report and every summary.
- Anti-evasion is never finished. al-khaser went from 22 detections to 6, and OXLoader still times out.
- A rule that must always hold belongs in code, not only in the prompt. The model can repeat a rule and break it in the same sentence.

## References

- [CAPEv2](https://github.com/kevoreilly/CAPEv2) and its [MCP documentation](https://capev2.readthedocs.io/en/latest/usage/mcp.html)
- [Ollama](https://ollama.com) and [gpt-oss](https://github.com/openai/gpt-oss)
- [Malcat](https://malcat.fr), used under a personal non-commercial license. Kesakode is a code-similarity lookup, not a verdict, and only sends code hashes, never the sample.
- [capa](https://github.com/mandiant/capa) by Mandiant
- [YARA Forge](https://yarahq.github.io)
- [al-khaser](https://github.com/ayoubfaouzi/al-khaser) and [pafish](https://github.com/a0rtega/pafish)
- [INetSim](https://www.inetsim.org) and [WeasyPrint](https://weasyprint.org)
- Sample reports linked in the table above
