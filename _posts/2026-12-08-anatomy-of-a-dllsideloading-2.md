---
title: "Anatomy of a DLL Sideloading Attack (Part 2): Unpacking a garbled Sliver implant"
description: "A step-by-step teardown of a DLL sideloading loader: how a harmless-looking DLL decrypts an AES-256 payload hidden in ccache.dat, and how to recover it without running anything."
date: 2026-12-08
categories:
  - Malware Analysis
tags:
  - ConfigExtraction
  - DLLSideloading
media_subpath: /assets/img/posts/2026-12-08-anatomy-of-a-dllsideloading-2
---
The 23 MB blob we decrypted in Part 1 turns out to be three more layers deep: self-decrypting SGN shellcode, a reflective loader, and a Sliver implant written in Go and obfuscated with garble. This part peels all three without ever running the malware on a real machine.

Part 1 ended with `payload.bin`: the output of decrypting `ccache.dat` with AES-256-CBC. It had the right size and some structure, but its entropy was still 7.99997, and its first bytes were junk instructions followed by a `call` to a stub 66 bytes before the end of the file. That stub is where we pick up.

Tools used in this part: Malcat and Binary Ninja for disassembly, Python with Unicorn and Capstone for emulation, GoReSym and GoStringUngarbler for the Go binary.

## Layer 3: self-decrypting SGN shellcode

**Figure 1.** The first bytes of `payload.bin` in Malcat (x64 mode). After two junk instructions, the `call` at 0x07 jumps to offset 0x16DD68E, 66 bytes before the end of the file.

![[img_2.png]]

The `call` at offset 0x07 (Figure 1) lands on a 51-byte stub near the end of the file. Stripped of junk, it patches 16 bytes of the code it came from and jumps back:

**Figure 2.** The SGN stub at the end of `payload.bin`, in Malcat's linear disassembly.

![[img_1.png]]

The screenshot also shows the stub's anti-disassembly trick at work. The `jmp 0x16DD699` at 0x16DD696 skips a single junk byte, but a linear disassembler decodes that byte anyway. That throws it out of step: it shows `jbe` at 0x16DD698 and `in al, 0x41` at 0x16DD69A, neither of which ever runs. The `in` swallows the `41` prefix of the next instruction, so the `rol` appears to target `[rcx+0x0B]`. The CPU, following the jump, actually executes:

```
0x16dd699  ftst                             ; junk
0x16dd69b  rol  dword [r9+0x0b], 0x12       ; patches bytes 0x17-0x1a
```

Stripped of junk, the stub does five things:

1. `mov r9, [rsp]` reads the return address pushed by the `call`, which is offset 0x0c of the payload.
2. `rol dword [r9+0x0b], 0x12` patches bytes 0x17 to 0x1a.
3. `not dword [r9+0x0f]` patches bytes 0x1b to 0x1e.
4. `xor dword [r9+0x13], 0x2bc7e796` and `add dword [r9+0x17], 0x624c1965` patch bytes 0x1f to 0x26.
5. `push r9; ret` jumps back to offset 0x0c, where the freshly patched code now runs.

The classic `call`/`pop` trick gives the stub its own location: the `call` pushes the return address, and the stub reads it from the stack. Each round decodes the next small piece of the decoder, which then decodes the next one, until a decryption loop processes the whole 23 MB body.

Applying the first two patches by hand already produces sensible code: `41 b5 1e` (`mov r13b, 0x1e`) and `48 c7 c1 ...` (`mov rcx, imm32`), a one-byte seed and a counter for the main loop.

### Which encoder is this?

The pattern matches **SGN**, [Ege Balci's Go port of Shikata Ga Nai](https://github.com/EgeBalci/sgn), and not Metasploit's original `shikata_ga_nai`, which only produces 32-bit code. The evidence:

| SGN feature                                      | What we see in `payload.bin`                                                          |
| ------------------------------------------------ | ------------------------------------------------------------------------------------- |
| 64-bit support                                   | The shellcode is x64                                                                  |
| Decoder stub encoded with a pseudo-random schema | The stub applies ROL, NOT, XOR and ADD to dwords of the decoder                       |
| No visible loop condition in the stub            | The stub patches 16 bytes and returns with `push r9; ret`                             |
| LFSR key reduced to 1 byte                       | `mov r13b, 0x1e` loads a one-byte seed                                                |
| Random garbage instructions                      | `jmp +1` over junk bytes, `cmova r14, r14`, `ftst`, `ror`/`rol` pairs that cancel out |

This is a strong match rather than proof: other tools borrow SGN's garbage-instruction logic. Encoding a test payload with `sgn -a 64` and comparing the layout would settle it.

## Unpacking by emulation

Decoding SGN by hand, round after round, is slow and error-prone. It is easier to let the shellcode decrypt itself inside a CPU emulator and stop it at the right moment.

The right moment is when the decoded code first touches the operating system. Shellcode has no imports, so it finds Windows APIs by walking the Process Environment Block (PEB), starting with a read of `gs:[0x30]` or `gs:[0x60]`. In a bare emulator with no Windows memory mapped, that read is an invalid access. That makes it a natural breakpoint: by then, every decryption layer has finished.

A first attempt with Speakeasy worked but crawled, because its tracing hooks fire on every memory access across 23 MB. Plain Unicorn with no hooks except invalid memory runs in seconds. This script goes from `payload.bin` to `inner.exe` in one step: it emulates the shellcode, finds the decrypted PE in memory and saves it.

```
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_MEM_INVALID, UcError
from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_RIP

BASE, STACK = 0x10000000, 0x7FF00000
data = open("payload.bin", "rb").read()
size = ((len(data) + 0xFFF) & ~0xFFF) + 0x100000

# 1. Emulate until the decoded code tries to touch Windows (the PEB walk)
mu = Uc(UC_ARCH_X86, UC_MODE_64)
mu.mem_map(BASE, size)
mu.mem_write(BASE, data)
mu.mem_map(STACK - 0x200000, 0x400000)
mu.reg_write(UC_X86_REG_RSP, STACK)
mu.hook_add(UC_HOOK_MEM_INVALID, lambda *a: False)
try:
    mu.emu_start(BASE, BASE + size, timeout=600 * 1_000_000)
except UcError:
    pass
print("stopped at", hex(mu.reg_read(UC_X86_REG_RIP) - BASE))

# 2. Find a PE in the decrypted memory: an MZ whose e_lfanew points to "PE\0\0"
d = bytes(mu.mem_read(BASE, len(data)))
i = d.find(b"MZ")
while i != -1 and d[i + int.from_bytes(d[i+0x3c:i+0x40], "little"):][:4] != b"PE\0\0":
    i = d.find(b"MZ", i + 1)
print("PE at", hex(i))

# 3. Save it for static analysis
open("inner.exe", "wb").write(d[i:])
```

Run against the real sample, it finishes in about 3 seconds:
```
stopped at 0x16d8f86
PE at 0xe8b
```

The instructions at the stop offset show why the emulator stopped there:
```
mov rax, qword ptr gs:[rax]       ; rax = 0x30 -> TEB
mov qword ptr [rbp - 0x30], rax
mov rax, qword ptr [rbp - 0x30]
mov rax, qword ptr [rax + 0x60]   ; TEB+0x60 -> PEB
mov qword ptr [rbp - 0x18], rax
mov rax, qword ptr [rbp - 0x18]
mov rax, qword ptr [rax + 0x18]   ; PEB+0x18 -> PEB_LDR_DATA
```

That is a textbook PEB walk: TEB, then PEB, then the loader's module list. By that point, about 99% of the memory pages had changed, so the whole body was decrypted, and the second half of the script found a complete executable at offset 0xE8B.

The saved **`inner.exe`** is the file we analyze for the rest of this article. It keeps the loader code appended at the end as an overlay, which analysis tools tolerate. That also means its hash will not match anything in public databases.

## Layer 4: the reflective loader

Once decrypted, the blob has three parts: about 3.7 KB of header data, a full PE executable starting at 0xE8B, and the loader code after it, where emulation stopped. The loader's job is to run that executable without Windows ever loading it.

A question that comes up naturally: how does `CreateThread` in Part 1 end up running an `.exe`? It does not, directly. `CreateThread` only starts a function inside the DLL, which calls the shellcode. From there, the loader rebuilds by hand what the Windows loader normally does:

1. **Find the APIs it needs.** It walks the PEB to locate `kernel32` and `ntdll`, then resolves `LoadLibraryA`, `GetProcAddress` and `VirtualAlloc`, typically by comparing name hashes.
2. **Allocate memory** of the PE's `SizeOfImage`.
3. **Copy the headers and each section** to its virtual address, turning the on-disk layout into the in-memory layout.
4. **Apply relocations** from `.reloc`, since the image does not sit at its preferred base.
5. **Resolve the import table**, loading each DLL and filling in every function address.
6. **Set per-section permissions** and run TLS callbacks.
7. **Jump to the entry point** of the PE, in the same thread `CreateThread` started.

The result: a full Go program runs inside `wksprt.exe`. No new process is created and no executable is written to disk. For the operating system, a signed Microsoft binary is doing everything.

## Layer 5: first look at the Go binary

Malcat's first pass on `inner.exe` gave a mix of useful facts and one misleading lead.

**Figure 3.** Malcat's summary of `inner.exe`: Go structures, the misleading Kesakode matches and the XorInLoop anomalies.

![[img_3.png]]

The useful facts:

- **It is Go.** Malcat parsed Go runtime structures (`GO.PcLnHeader`, `GO.LayoutTable`), and a YARA rule flagged the Golang compiler.
- **It hides its strings.** Anomaly checks reported 93,366 `XorInLoop` hits and `StackArrayInitialisation`: strings built and decoded byte by byte at runtime.
- **It runs silently.** The PE uses the GUI subsystem with no window, and its compile date is zeroed (1970).

The misleading lead was **code similarity**. Malcat's Kesakode engine matched the binary 29% to HackBrowserData, a credential-stealing tool, and only about 1% to Sliver. That first impression pointed to a stealer. It turned out to be wrong: large Go binaries share a lot of library code (protobuf, crypto, HTTP), and similarity scores pick that up. Treat them as hints, not as identification.

To see what the binary is really made of, the next step is to recover its Go metadata.

## Recovering structure with GoReSym

[GoReSym](https://github.com/mandiant/GoReSym), from Mandiant, reads the metadata the Go compiler always leaves in a binary, even a stripped one: the `pclntab` function table, module data and type information. Running it on `inner.exe`:

```
GoReSym.exe -t -p inner.exe > goresym.json
```

**Figure 4.** GoReSym output for `inner.exe`. Left: `BuildInfo` is empty, with no Go version, module path or dependencies. Right: random package and function names such as `KHHTlY0sI.AOEFgJV1CNA`, while interface methods like `String`, `NumMethod` and `PkgPath` keep their real names.

![[img_4.png]]

The output immediately explains what Malcat hinted at (Figure 4). `BuildInfo` was empty, and most function and package names were random strings such as  
`.AOEFgJV1CNA`, while Go runtime packages like `internal/chacha8rand` kept their real names. That is the signature of [garble](https://github.com/burrowers/garble), an obfuscating Go compiler:

- It **renames** packages and functions, both the author's and third-party ones.
- It **strips** build information: module path, dependencies and Go version.
- It cannot rename what the runtime needs by name, nor methods that implement standard interfaces, so those survive.
- With the `-literals` flag, it **encrypts every string literal** and wraps each in its own decryption routine. That explains the XOR loops, and why plain `strings` or FLOSS find almost nothing useful.

The Go version can still be pinned down from the runtime files listed in the binary. `internal/chacha8rand` first appeared in Go 1.22, and the `runtime/trace2*.go` files were renamed in Go 1.23. So the implant was built with **Go 1.22.x**.

- **The boundaries of all 8,763 functions**, spread across 242 renamed packages.
- **About 1,550 method names that garble could not rename**, because protobuf-generated code and interface methods need them at runtime. These turned out to identify the malware, as the Sliver section shows.
- **The list of source files**, which confirmed the Go version.

## Decrypting strings with GoStringUngarbler

With garble's `-literals` flag, the strings that matter (URLs, keys, commands) only exist in memory for the instant they are used. [GoStringUngarbler](https://github.com/mandiant/gostringungarbler), another Mandiant FLARE tool, solves exactly this. It finds each garble decryption routine, emulates it with Unicorn, and writes out the result. Nothing is executed on the host.

```
python GoStringUngarbler -i inner.exe -o inner_ungarbled.exe -s strings.txt
```

It produces two outputs:

- **`strings.txt`:** every decrypted string. On this sample, almost 7,000 of them.
- **`inner_ungarbled.exe`:** a copy of the binary with each decryption routine patched to return its plain string, so a disassembler shows the strings directly in the code.

The tool is tested on binaries built with Go 1.21 to 1.23, so this Go 1.22 implant is in range. Keep the original `inner.exe` as the reference copy: the patched file is an analysis aid, and its hash means nothing as an IOC.

Most of the output is library noise: Go runtime errors, TLS and HTTP/2 internals, a WebAssembly compiler's opcode names, Kerberos error codes. The handful of strings that matter are in the next section.

## It's Sliver

The final payload is an implant of [Sliver](https://github.com/BishopFox/sliver), the open-source command-and-control framework from Bishop Fox. Two independent sources of evidence point there: the method names that survived garble, and the decrypted strings. Sliver also obfuscates its implants with garble by default, which fits everything above.

### Evidence 1: method names that garble could not hide

Sliver's implant talks to its server using protobuf messages, and the generated getters keep their names:

| Surviving method names                                                                                         | What they reveal                                           |
| -------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| `GetActiveC2`, `GetBeaconID`, `GetBeaconInterval`, `GetBeaconJitter`, `GetNextCheckin`, `GetReconnectInterval` | A C2 beacon with interval and jitter                       |
| `GetAmsiBypass`, `GetEtwBypass`, `GetRuntimeHost`, `GetAppDomain`, `GetAssembly`                               | In-memory .NET assembly execution with AMSI and ETW bypass |
| `GetPivots`, `GetPivotSessionID`, `GetRportfwd`, `GetTunnelID`, `AddTunnel`                                    | Pivoting, port forwarding and tunnels                      |
| `GetUseToken`, `GetNetOnly`, `GetLogonType`, `GetProcessIntegrity`, `GetRWXPages`                              | Token manipulation, injection and process migration        |
| `GetWasmGz`, `CompileModule`, `InstantiateModule`                                                              | WebAssembly extensions, run with the wazero runtime        |
| `DecryptTicket`, `GetKDCs`, `GetKrb5Conf`, `GetPACType`                                                        | The gokrb5 Kerberos library                                |

### Evidence 2: the decrypted configuration

The C2 address appears in clear text in the GoStringUngarbler output (defanged here):

```
hxxps://www[.]technikzwerg[.]de?driver=wininet
```

**Figure 5.** The C2 configuration in GoStringUngarbler's `strings.txt`: the URL (highlighted), the URL options around it, two of the durations, and the `namedpipe` and `tcppivot` pivot transports.

![[img_5.png]]

- **`?driver=wininet`** is a Sliver C2 URL option: the implant talks HTTPS through the Windows WinINet API rather than Go's own HTTP client, so it inherits the system's proxy settings and looks more like normal browser traffic.
- Nearby strings list the other options Sliver accepts in that URL: `poll-timeout`, `force-http`, `proxy-username`, `tls-timeout`, `net-timeout`, `disable-upgrade-header`.
- Three durations sit with them: `60000000000`, `55000000000` and `30000000000` nanoseconds, so **60 s, 55 s and 30 s**. They are likely the beacon interval, jitter and a timeout; which is which still needs confirming in the disassembly.
- `javascripts` and `assets/english.gz` belong to Sliver's HTTP profile: generated request paths and an encoder that disguises data as English words.

This matches what Cyble observed on the wire: requests to paths such as `/auth/auth/authenticate/samples.html` and `samples.php` on the same domain. Sliver generates those paths per request from its HTTP profile; the implant only stores the base URL.

### Evidence 3: the implant's keys

Sliver uses [age](https://age-encryption.org/) for the key exchange with its server, and each implant build embeds its own key pair. Both values sit in the decrypted strings:

| Key                 | Value                                                                        |
| ------------------- | ---------------------------------------------------------------------------- |
| Implant private key | `AGE-SECRET-KEY-1NZSP3M8443WTWJENC2QDVTGQG2YXUA790KEVY8DAR22NU5VY0TFSKZMHD0` |
| Server public key   | `age186hqshc7mhlkrp7ce235e24udut3g3fy4kgdvuqgwmp59alawe0sxezrcn`             |

**Figure 6.** The implant's age private key in `strings.txt` (highlighted), next to error messages from the age and signature-verification code that uses it.

![[img_6.png]]

Because they are unique to this build, they make high-fidelity IOCs. The implant's private key may also allow decrypting the key exchange in captured C2 traffic, which is worth trying if a PCAP from an incident is available.

### What the operator can do

The strings confirm the usual Sliver feature set:

- **Run .NET assemblies in memory**, with the AMSI (`AmsiScanBuffer`) and ETW (`EtwEventWrite`) bypasses.
- **Dump credentials**: `MiniDumpWriteDump` for process memory such as LSASS, and `RegSaveKeyW` for registry hives.
- **Steal and impersonate tokens**: `LogonUserW`, `ImpersonateLoggedOnUser`, `DuplicateTokenEx`, `SeDebugPrivilege`.
- **Inject into other processes**: `CreateRemoteThread`, `QueueUserAPC`, `WriteProcessMemory`.
- **Pivot** through named pipes and TCP, and run a SOCKS5 proxy and an SSH client.
- **Execute commands** through `cmd.exe` and `powershell.exe -Command`, take screenshots, and manage services and the registry.

In short, this is not a stealer but full remote access: once it connects, the operator controls the machine.

## The full chain

![[img_7.png]]

Everything in the first row is a file on disk; everything in the second row exists only in the memory of `wksprt.exe`.

## MITRE ATT&CK mapping

The whole chain, from delivery to the implant's capabilities. Delivery and persistence come from Cyble's report; everything else was observed in this analysis.

| Tactic                       | Technique                                          | ID        | Where                                                                        |
| ---------------------------- | -------------------------------------------------- | --------- | ---------------------------------------------------------------------------- |
| Initial Access               | Spearphishing Attachment                           | T1566.001 | 7z archive with a lure (Cyble)                                               |
| Execution                    | User Execution: Malicious File                     | T1204.002 | LNK disguised as a PDF (Cyble)                                               |
| Persistence                  | Boot or Logon Autostart: Startup Folder            | T1547.001 | `wksprt.lnk` in Startup (Cyble)                                              |
| Persistence, Defense Evasion | Hijack Execution Flow: DLL                         | T1574.001 | `wksprt.exe` loads the fake `IPHLPAPI.dll`, which proxies to `IPHLPLAPI.dll` |
| Defense Evasion              | Masquerading: Match Legitimate Name or Location    | T1036.005 | `IPHLPAPI.dll` name and copied Microsoft version info                        |
| Defense Evasion              | Obfuscated Files: Encrypted/Encoded File           | T1027.013 | `ccache.dat`, AES-256-CBC                                                    |
| Defense Evasion              | Obfuscated Files: Dynamic API Resolution           | T1027.007 | CryptoAPI looked up by name; PEB walk in the loader                          |
| Defense Evasion              | Deobfuscate/Decode Files or Information            | T1140     | `CryptDecrypt`, SGN decoder, garble string decryption                        |
| Defense Evasion              | Virtualization/Sandbox Evasion: Time Based Evasion | T1497.003 | Three `Sleep` calls, about 40 s                                              |
| Defense Evasion              | Reflective Code Loading                            | T1620     | Loader maps the Go PE in memory                                              |
| Defense Evasion              | Obfuscated Files or Information                    | T1027     | SGN-encoded shellcode; garble-compiled implant                               |
| Command and Control          | Application Layer Protocol: Web Protocols          | T1071.001 | HTTPS C2 through WinINet                                                     |
| Command and Control          | Encrypted Channel: Asymmetric Cryptography         | T1573.002 | age key exchange with the Sliver server                                      |
The implant also gives the operator capabilities that map to more techniques, such as Process Injection (T1055), LSASS Memory dumping (T1003.001) and Impair Defenses for AMSI and ETW (T1562.001). They are available, but this analysis did not observe them being used.

## IOCs and detection

### Indicators

| Type                                          | Value                                                                         | Source                          |
| --------------------------------------------- | ----------------------------------------------------------------------------- | ------------------------------- |
| C2 URL                                        | `hxxps://www[.]technikzwerg[.]de?driver=wininet`                              | This analysis                   |
| C2 paths                                      | `/auth/auth/authenticate/samples.html`, `/auth/auth/authenticate/samples.php` | Cyble                           |
| Sliver implant age private key                | `AGE-SECRET-KEY-1NZSP3M8443WTWJENC2QDVTGQG2YXUA790KEVY8DAR22NU5VY0TFSKZMHD0`  | This analysis                   |
| Sliver server age public key                  | `age186hqshc7mhlkrp7ce235e24udut3g3fy4kgdvuqgwmp59alawe0sxezrcn`              | This analysis                   |
| `IPHLPAPI.dll` SHA-256 (malicious proxy)      | `9b613f6942c378a447c7b75874a8fff0ef7d7fd37785fdb81b45d4e4e2d9e63d`            | Cyble                           |
| `ccache.dat` SHA-256                          | `86f8a979bd887955f0491a0ed5e00de2f3fe53e6eb5856fb823115ce43b7c0ca`            | Cyble                           |
| Decrypted `ccache.dat` SHA-256                | `d30b0e783fd7eb29ad75f3e02fbdcf4ac8ad1afd20db31e58b77b045b209da66`            | This analysis                   |
| Embedded key in the DLL                       | `c3b8ecae3a0e2b09cfd91fcda8d0b077`                                            | This analysis                   |
| Derived AES-256 key                           | `89c5964f35565916342b452e02ec2f983c49277f1b92f9a58f2fd2695418ce7a`            | This analysis                   |
| Staging folder                                | `%LOCALAPPDATA%\InteI` (capital i, not lowercase L)                           | Cyble                           |
| Renamed legitimate DLL                        | `IPHLPLAPI.dll`                                                               | This analysis and Cyble         |
| `wksprt.exe` SHA-256 (legitimate, not an IOC) | `4ad50b88528d2a50366fe0ece32dd57f4ed2a8e4564cc593debec073efc5d135`            | Microsoft build 10.0.26100.5074 |

### YARA rule for the loader DLL
```
rule DLL_Sideload_IPHLPAPI_ccache_Loader
{
    meta:
        description = "Proxy IPHLPAPI.dll that decrypts ccache.dat with AES-256 (SHA-256-derived key)"
    strings:
        $key  = { C3 B8 EC AE 3A 0E 2B 09 CF D9 1F CD A8 D0 B0 77 }
        $fwd  = "IPHLPLAPI." ascii
        $file = "ccache.dat" ascii wide
        $api1 = "CryptDeriveKey" ascii
        $api2 = "CryptDecrypt" ascii
    condition:
        uint16(0) == 0x5A4D and ($key or ($fwd and ($file or all of ($api*))))
}
```

The embedded key is specific to this build; the `IPHLPLAPI.` forwarder string catches rebuilds that reuse the same proxy trick. Test the rule against your own samples before deploying it.

### Behavior worth hunting

- `wksprt.exe` running from anywhere other than `C:\Windows\System32`, especially from `%LOCALAPPDATA%`.
- An `IPHLPAPI.dll` outside System32, or any DLL whose exports all forward to a similarly named file.
- A signed process allocating RWX memory and running code from a region not backed by any module.
- Outbound HTTPS beacons on a fixed interval from a process that normally makes no network connections.
- A shortcut in the Startup folder that points at a system binary in a user-writable folder.

The Sliver implant itself is hard to catch on disk because it never touches it. Memory scanning, for example with [PE-sieve or HollowsHunter](https://github.com/hasherezade/hollows_hunter), is the most reliable way to find the mapped Go PE inside `wksprt.exe`.

## Wrap-up

Five layers in, the chain reads in one line: a signed Microsoft binary sideloads a proxy DLL, which AES-decrypts a file, which runs SGN-encoded shellcode, which reflectively loads a garbled Go build of Sliver that beacons over HTTPS through WinINet. None of the malicious code ever sits on disk in a form a scanner can read.

### Lessons learned

- **Let the malware unpack itself, in an emulator.** Twenty lines of Unicorn replaced hours of hand-decoding SGN, and the PEB access made a natural breakpoint.
- **Pick tools that fit the target.** Speakeasy's tracing crawled on a 23 MB blob; plain Unicorn finished in seconds.
- **Similarity scores are hints, not verdicts.** The 29% match to HackBrowserData pointed at a stealer. The surviving protobuf getters and the decrypted strings told the real story.
- **Obfuscators leave fingerprints.** Garble hid names and strings, but its random package names, empty `BuildInfo` and XOR loops identified it, and Mandiant's tools undid most of the work.
- **Check the host binary instead of assuming.** `wksprt.exe` looked unsigned, but its hash matched Microsoft's catalog-signed build on Winbindex.

### References

- [Cyble: Sliver Implant Targets German Entities with DLL Sideloading and Proxying Techniques](https://cyble.com/blog/sliver-implant-targets-german-entities-with-dll-sideloading-and-proxying-techniques/)
- [Part 1 of this series](https://claude.ai/artifact/7kvUmmzW6JYY5g1AHgsQhR)
- [Mandiant: GoStringUngarbler, deobfuscating strings in garbled binaries](https://cloud.google.com/blog/topics/threat-intelligence/gostringungarbler-deobfuscating-strings-in-garbled-binaries)
- [GoReSym](https://github.com/mandiant/GoReSym) and [GoStringUngarbler](https://github.com/mandiant/gostringungarbler)
- [SGN, Ege Balci's Shikata Ga Nai port](https://github.com/EgeBalci/sgn)
- [garble](https://github.com/burrowers/garble)
- [Sliver](https://github.com/BishopFox/sliver)
- [Winbindex](https://winbindex.m417z.com/)
- [MITRE ATT&CK T1574.001, Hijack Execution Flow: DLL](https://attack.mitre.org/techniques/T1574/001/)