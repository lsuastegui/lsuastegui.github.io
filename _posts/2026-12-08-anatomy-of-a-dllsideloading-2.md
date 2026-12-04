---
title: "Anatomy of a DLL Sideloading Attack (Part 2): Unpacking a garbled Sliver implant"
description: "Peeling the rest of the chain: SGN shellcode unpacked by emulation, a reflective loader, and a garble-obfuscated Sliver implant whose C2 address is traced through the code and confirmed at runtime."
date: 2026-12-08
categories:
  - Malware Analysis
tags:
  - DLLSideloading
  - Sliver
  - Unpacking
media_subpath: /assets/img/posts/2026-12-08-anatomy-of-a-dllsideloading-2
image:
  path: cover.png
  alt: "Anatomy of a DLL Sideloading Attack, Part 2: unpacking a garbled Sliver implant"
---
**
Borrar

**Antes de publicar (hasta el 7):**

1. Guardar el Markdown como `_posts/2026-12-08-anatomy-of-a-dllsideloading-2.md`.
2. Subir las imágenes (`img_1.png`–`img_17.png`, no hay `img_7`) y `cover.png` a `assets/img/posts/2026-12-08-anatomy-of-a-dllsideloading-2/`.
3. Difuminar "Tyler Johnson" en `img_14.png` (API Monitor) y revisar que no aparezca en ninguna otra captura.
4. Confirmar que tu `_config.yml` no tenga `future: true` y que `timezone:` esté bien.
5. Si quieres que se publique solo, añadir el `schedule` (cron) al `pages-deploy.yml`.
6. Hacer push y comprobar que el build pasa y que el post **no** aparece todavía.

**El día 8:**

1. Si no programaste el cron, lanzar el workflow a mano: Actions → _Build and Deploy_ → **Run workflow**.
2. Revisar el post publicado: imágenes, pies de figura, tablas, bloques de código y la portada.
3. Cambiar en la parte 1 la línea _"coming soon"_ por el enlace a la parte 2 y hacer push. Antes del 8 no, porque si la parte 2 aún no existe, htmlproofer falla.
```
Part 2, [*Unpacking a garbled Sliver implant*](/posts/anatomy-of-a-dllsideloading-2/), is out now.
```
1. Refrescar la vista previa en LinkedIn con Post Inspector.
2. Publicar el post de LinkedIn de la parte 2. Si quieres, te ayudo a redactarlo, siguiendo la línea del primero y con el crédito a Anuj Soni y The Malware Lab.

```
Part 2 of my DLL sideloading analysis is out.

The encrypted payload from Part 1 turned out to be a Sliver implant, hidden under three more layers.

🔹 SGN-encoded shellcode, unpacked by emulation with Unicorn
🔹 A reflective loader that runs a Go binary without touching disk
🔹 A garble-obfuscated Sliver implant, its C2 URL traced through the code in Binary Ninja and confirmed in a lab

The lesson I liked most is that a URL in a string dump is only a lead until you see the code actually use it.

The sample comes from The Inner Lab by Anuj Soni (The Malware Lab).

https://lsuastegui.github.io/posts/anatomy-of-a-dllsideloading-2/

#MalwareAnalysis #ReverseEngineering
```

**

The 23 MB blob we decrypted in Part 1 turns out to be three more layers deep: self-decrypting SGN shellcode, a reflective loader, and a Sliver implant written in Go and obfuscated with garble. This part peels all three without running the malware, follows the C2 address through the implant's code in Binary Ninja, and only then confirms it by running the sample in an isolated VM.

[Part 1](https://lsuastegui.github.io/posts/anatomy-of-a-dllsideloading-1/) ended with `payload.bin`: the output of decrypting `ccache.dat` with AES-256-CBC. It had the right size and some structure, but its entropy was still 7.99997, and its first bytes were junk instructions followed by a `call` to a stub 66 bytes before the end of the file. That stub is where we pick up.

Tools used in this part: Malcat for disassembly, Python with Unicorn and Capstone for emulation, GoReSym and GoStringUngarbler for the Go binary, Binary Ninja to follow the C2 address through the code, and API Monitor with FakeNet-NG to confirm it at runtime.

## Layer 3: self-decrypting SGN shellcode

![Malcat x64 disassembly of payload.bin highlighting the call to 0x16DD68E](img_2.png)
_Figure 1. The first bytes of `payload.bin` in Malcat (x64 mode). After two junk instructions, the `call` at 0x07 jumps to offset 0x16DD68E, 66 bytes before the end of the file._

The `call` at offset 0x07 (Figure 1) lands on a 51-byte stub near the end of the file. Stripped of junk, it patches 16 bytes of the code it came from and jumps back:

![SGN decoder stub disassembled in Malcat](img_1.png)
_Figure 2. The SGN stub at the end of `payload.bin`, in Malcat's linear disassembly._

The screenshot also shows the stub's anti-disassembly trick at work. The `jmp 0x16DD699` at 0x16DD696 skips a single junk byte, but a linear disassembler decodes that byte anyway. That throws it out of step: it shows `jbe` at 0x16DD698 and `in al, 0x41` at 0x16DD69A, neither of which ever runs. The `in` swallows the `41` prefix of the next instruction, so the `rol` appears to target `[rcx+0x0B]`. The CPU, following the jump, actually executes:

```nasm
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

```python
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

```text
stopped at 0x16d8f86
PE at 0xe8b
```

The instructions at the stop offset show why the emulator stopped there:

```nasm
mov rax, qword ptr gs:[rax]       ; rax = 0x30 -> TEB
mov qword ptr [rbp - 0x30], rax
mov rax, qword ptr [rbp - 0x30]
mov rax, qword ptr [rax + 0x60]   ; TEB+0x60 -> PEB
mov qword ptr [rbp - 0x18], rax
mov rax, qword ptr [rbp - 0x18]
mov rax, qword ptr [rax + 0x18]   ; PEB+0x18 -> PEB_LDR_DATA
```

That is a textbook PEB walk: TEB, then PEB, then the loader's module list. By that point about 99% of the memory pages had changed, so the whole body was decrypted, and the second half of the script found a complete executable at offset 0xE8B.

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

![Malcat summary of inner.exe](img_3.png)
_Figure 3. Malcat's summary of `inner.exe`: Go structures, the misleading Kesakode matches and the XorInLoop anomalies._

The useful facts:

- **It is Go.** Malcat parsed Go runtime structures (`GO.PcLnHeader`, `GO.LayoutTable`), and a YARA rule flagged the Golang compiler.
- **It hides its strings.** Anomaly checks reported 93,366 `XorInLoop` hits and `StackArrayInitialisation`: strings built and decoded byte by byte at runtime.
- **It runs silently.** The PE uses the GUI subsystem with no window, and its compile date is zeroed (1970).

The misleading lead was **code similarity**. Malcat's Kesakode engine matched the binary 29% to HackBrowserData, a credential-stealing tool, and only about 1% to Sliver. That first impression pointed to a stealer. It turned out to be wrong: large Go binaries share a lot of library code (protobuf, crypto, HTTP), and similarity scores pick that up. Treat them as hints, not as identification.

To see what the binary is really made of, the next step is to recover its Go metadata.

## Recovering structure with GoReSym

[GoReSym](https://github.com/mandiant/GoReSym), from Mandiant, reads the metadata the Go compiler always leaves in a binary, even a stripped one: the `pclntab` function table, module data and type information. Running it on `inner.exe`:

```powershell
GoReSym.exe -t -p inner.exe > goresym.json
```

![GoReSym JSON showing an empty BuildInfo and garbled package names](img_4.png)
_Figure 4. GoReSym output for `inner.exe`. Left: `BuildInfo` is empty, with no Go version, module path or dependencies. Right: random package and function names such as `KHHTlY0sI.AOEFgJV1CNA`, while interface methods like `String`, `NumMethod` and `PkgPath` keep their real names._

The output immediately explains what Malcat hinted at (Figure 4). `BuildInfo` was empty, and most function and package names were random strings such as `KHHTlY0sI.AOEFgJV1CNA`, while Go runtime packages like `internal/chacha8rand` kept their real names. That is the signature of [garble](https://github.com/burrowers/garble), an obfuscating Go compiler:

- It **renames** packages and functions, both the author's and third-party ones.
- It **strips** build information: module path, dependencies and Go version.
- It cannot rename what the runtime needs by name, nor methods that implement standard interfaces, so those survive.
- With the `-literals` flag, it **encrypts every string literal** and wraps each in its own decryption routine. That explains the XOR loops, and why plain `strings` or FLOSS find almost nothing useful.

The Go version can still be pinned down from the runtime files listed in the binary. `internal/chacha8rand` first appeared in Go 1.22, and the `runtime/trace2*.go` files were renamed in Go 1.23. So the implant was built with **Go 1.22.x**.

Even with the names scrambled, GoReSym recovered:

- **The boundaries of all 8,763 functions**, spread across 242 renamed packages.
- **About 1,550 method names that garble could not rename**, because protobuf-generated code and interface methods need them at runtime. These turned out to identify the malware, as the Sliver section shows.
- **The list of source files**, which confirmed the Go version.

## Decrypting strings with GoStringUngarbler

With garble's `-literals` flag, the strings that matter (URLs, keys, commands) only exist in memory for the instant they are used. [GoStringUngarbler](https://github.com/mandiant/gostringungarbler), another Mandiant FLARE tool, solves exactly this. It finds each garble decryption routine, emulates it with Unicorn, and writes out the result. Nothing is executed on the host.

```powershell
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

```text
hxxps://www[.]technikzwerg[.]de?driver=wininet
```

![strings.txt showing the Sliver C2 URL and its options](img_5.png)
_Figure 5. The C2 configuration in GoStringUngarbler's `strings.txt`: the URL (highlighted), the URL options around it, two of the durations, and the `namedpipe` and `tcppivot` pivot transports._

- **`?driver=wininet`** is a Sliver C2 URL option: the implant talks HTTPS through the Windows WinINet API rather than Go's own HTTP client, so it inherits the system's proxy settings and looks more like normal browser traffic.
- Nearby strings list the other options Sliver accepts in that URL: `poll-timeout`, `force-http`, `proxy-username`, `tls-timeout`, `net-timeout`, `disable-upgrade-header`.
- Three durations sit with them: `60000000000`, `55000000000` and `30000000000` nanoseconds, so **60 s, 55 s and 30 s**. They are likely the beacon interval, jitter and a timeout; I did not confirm which is which.
- `javascripts` and `assets/english.gz` belong to Sliver's HTTP profile: generated request paths and an encoder that disguises data as English words.

This matches what Cyble observed on the wire: requests to paths such as `/auth/auth/authenticate/samples.html` and `samples.php` on the same domain. Sliver generates those paths per request from its HTTP profile; the implant only stores the base URL. My own run showed the same behaviour (see *Confirming it at runtime*).

### Evidence 3: the implant's keys

Sliver uses [age](https://age-encryption.org/) for the key exchange with its server, and each implant build embeds its own key pair. Both values sit in the decrypted strings:

| Key                 | Value                                                                        |
| ------------------- | ---------------------------------------------------------------------------- |
| Implant private key | `AGE-SECRET-KEY-1NZSP3M8443WTWJENC2QDVTGQG2YXUA790KEVY8DAR22NU5VY0TFSKZMHD0` |
| Server public key   | `age186hqshc7mhlkrp7ce235e24udut3g3fy4kgdvuqgwmp59alawe0sxezrcn`             |

![strings.txt showing the AGE-SECRET-KEY string](img_6.png)
_Figure 6. The implant's age private key in `strings.txt` (highlighted), next to error messages from the age and signature-verification code that uses it._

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

## Following the C2 URL through the code

A URL in `strings.txt` only proves that the string exists. To show that the implant actually uses it, I followed it through the code in Binary Ninja, then confirmed it at runtime in an isolated VM.

### Loading GoReSym's names into Binary Ninja

The binary to open is `inner_ungarbled.exe`: its decryption routines already return plain strings, and since GoStringUngarbler patches in place, every address matches GoReSym's output for `inner.exe`. Binary Ninja does not read GoReSym's JSON on its own, so I used a short script (File > Run Script) that creates each function GoReSym knows about and gives it a name when it has one:

```python

# Binary Ninja: import function names from GoReSym's JSON
import json
from binaryninja import Symbol, SymbolType, interaction

def load_json(path):
    raw = open(path, "rb").read()
    # PowerShell's ">" redirection writes UTF-16 with a BOM
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return json.loads(raw.decode("utf-16"))
    return json.loads(raw.decode("utf-8-sig"))

path = interaction.get_open_filename_input("GoReSym JSON", "*.json")
data = load_json(path)
funcs = (data.get("UserFunctions") or []) + (data.get("StdFunctions") or [])
created = renamed = 0
for fn in funcs:
    addr, name = fn["Start"], fn.get("FullName") or ""
    if bv.get_function_at(addr) is None:   # create it even when garble blanked the name,
        bv.create_user_function(addr)      # or its calls are never analysed
        created += 1
    f = bv.get_function_at(addr)
    if name and f and f.name.startswith("sub_"):   # never overwrite my own names
        bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, addr, name))
        renamed += 1
bv.update_analysis()
print(f"renamed {renamed}, created {created}")
```

Three things I learned on the way:

- **Encoding.** `GoReSym.exe ... > out.json` in PowerShell writes UTF-16, and Python's `json` module rejects it. The script checks for the byte-order mark.
- **Standard packages need `-d`.** By default GoReSym leaves out the standard library. With `-t -d -p` the JSON grew from 8,763 to about 26,000 functions.
- **Most of the runtime stays nameless anyway.** Of the standard-library entries, only about 1,165 had a name; garble left the rest blank, including runtime helpers such as `slicebytetostring` and `mallocgc`. Those I identified by their structure and renamed by hand with an `ls_rt_` prefix, to keep my guesses apart from recovered names. Creating the nameless functions still matters: without them Binary Ninja never analyses their calls, and the functions they call show no cross-references.

The result was about 9,900 recovered names, mostly obfuscated package names with readable method names, which turned out to be enough.

### Why the import table shows no networking

The obvious first move, looking for WinINet in the imports, finds nothing: the import table lists a single DLL, `kernel32.dll`, with 47 functions. That is normal for Go on Windows, not a trick of this sample. The Go runtime imports only what it needs to start (`LoadLibraryW`, `GetProcAddress` and friends) and loads everything else at runtime through `syscall.LazyDLL` and `LazyProc`. The WinINet functions show up only as strings: `InternetOpenW`, `InternetConnectW`, `HttpOpenRequestW`, `HttpSendRequestW`, `InternetReadFile`.

The obvious second move, cross-references to the protobuf getter `GetActiveC2`, finds nothing either. Go inlines trivial getters like this one, so the standalone copy is only reached through interfaces or reflection, which leave no direct reference.

The string itself is a better starting point.

### Step 1: the decrypted string

Searching the Strings view for `technikzwerg` leads to the routine at `0xcce1c0`. Originally this was one of garble's decryption routines; GoStringUngarbler rewrote its start so it hands the plain text straight to the runtime function that turns a byte array into a Go string. The `0x2a` argument is 42, the exact length of the URL.

![Binary Ninja pseudo-C of the patched routine returning the C2 URL](img_8.png)
_Figure 7. The patched decryption routine at `0xcce1c0`: a single call that returns the C2 URL (0x2a = 42 bytes). The callee is the runtime's `slicebytetostring`._

The callee had no name, but its shape gives it away as `runtime.slicebytetostring`: an empty string for length 0, a lookup in the runtime's static one-byte table for length 1, a small stack buffer up to 32 bytes, otherwise an allocation followed by a copy. I renamed the routine `ls_str_C2URL`, and the 32-byte function in front of it, which only does Go's stack check before calling it, `ls_get_C2URL`.

It is not the only URL decrypted this way. The routine at `0xbb7f00` has the same shape and returns `https://protobuf.dev/reference/go/faq#namespace-conflict` (`0x38` = 56 bytes). That one is harmless: it belongs to Go's protobuf library, which prints it in a warning when two `.proto` files register the same name, and it ends up in any Go binary that uses protobuf, as Sliver does for all its C2 messages. Both URLs look the same in `strings.txt`; what tells them apart is where the code takes them. The protobuf link goes into an error message, while the technikzwerg URL, as the next steps show, goes into the implant's list of C2 servers. A large Go binary carries plenty of legitimate URLs from its libraries, so pulling URLs out of a string dump is only where the work starts.

### Step 2: a function pointer in .rdata

`ls_get_C2URL` has no callers in the code. It has a single data reference, at `0x14ad628` in `.rdata`. When Go uses a function as a value (stores it in a variable or a slice) the compiler emits a small read-only object holding its address, and the code loads that object instead of calling the function directly. I named it `ls_fv_get_C2URL` and followed its own references: a `lea` and a `mov` into freshly allocated memory, inside a function GoReSym calls `B1e902K1.CbMmFU`.

![The function value ls_fv_get_C2URL in .rdata and its cross-references](img_9.png)
_Figure 8. The function value for `ls_get_C2URL` in .rdata, and its two code references in `B1e902K1.CbMmFU`._

Both the package and the function name are garbled, but garble cannot rename methods that satisfy interfaces, and those identify the packages:

| Garbled package | Surviving methods                                                                                                                                                           | Real package                                          |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| `B1e902K1`      | `URL`, `ProxyURL`, `Tunnel`, `AddTunnel`, `RemoveTunnel`, `RequestResend` on one type; `ReadSequence`, `WriteSequence`, `IncReadSequence` on another; `Duration` on a third | Sliver's `transports` (connections, tunnels, beacons) |
| `aV139kspNSk`   | `Hostname`, `Port`, `Query`, `RequestURI`, `EscapedPath`, `ResolveReference`; `Username`, `Password`; `Get`, `Set`, `Add`, `Del`, `Encode`                                  | Go's `net/url` (`URL`, `Userinfo`, `Values`)          |

### Step 3: the C2 server list

`B1e902K1.CbMmFU` is consistent with Sliver's `C2Generator`, which, per Sliver's documentation, creates a stream of C2 URLs based on a connection strategy and returns them on a channel. Read with that in mind, the decompiled code (Figure 9) maps cleanly:

- When it receives no temporary C2 servers, it grows an empty slice to one element and stores `&ls_fv_get_C2URL` in it. The list of C2 servers has exactly one entry: our URL.
- It creates an unbuffered channel, packs the channel, the server list and an abort channel into a closure, and starts that closure as a goroutine.
- It returns the channel.

Roughly, in Go:

```go
c2Servers := []func() string{ ls_get_C2URL }   // one server
generator := make(chan *url.URL)
go func() { /* produce URLs from c2Servers */ }()
return generator
```

![Pseudo-C of ls_C2Generator storing the URL function in a one-element slice](img_10.png)
_Figure 9. `ls_C2Generator` (`B1e902K1.CbMmFU`): with no temporary servers, the C2 list is a one-element slice holding the URL function._

### Step 4: invoking and parsing the URL

The goroutine (`ls_C2Generator_func1`) is where the string is actually used. It reads the captured channel, list and abort channel, then calls the list entry at index `counter % len(list)`:

```c
rax_2 = (**(rsi + ((rax % i) << 3)))();   // c2Servers[counter % len(c2Servers)]()
```

With a single entry, that call runs `ls_get_C2URL` and gets the URL back.

![Pseudo-C of ls_C2Generator_func1 calling the next server-list entry](img_11.png)
_Figure 10. `ls_C2Generator_func1` calls the next entry of the server list, which returns the C2 URL._

The result goes straight into `aV139kspNSk.NbZugOgA2_`. It takes a string and returns a value and an error, and it is the package-level function of the `net/url` package identified above, which makes it `url.Parse`. If parsing succeeds, a two-case `select` either sends the parsed URL on the channel or returns when the abort channel fires.

![Pseudo-C showing the url.Parse call and the select on the generator and abort channels](img_12.png)
_Figure 11. The URL is parsed (`url.Parse`, garbled as `aV139kspNSk.NbZugOgA2_`) and handed out through a select on the generator and abort channels._

### Step 5: the beacon loop

`ls_C2Generator` has two real callers in `B1e902K1`: `IUyatPUGk` and `CSxmtLVWW16s`. In Sliver, `C2Generator` is called by `StartBeaconLoop` and `StartConnectionLoop`, and the binary layout agrees: the first sits next to the beacon type's `Duration` method, the second next to the session connection's methods. `IUyatPUGk` (Figure 12) creates the beacon channel and an inner abort channel, calls `ls_C2Generator` with no temporary servers (which is why the generator takes the branch with the built-in URL), starts its own goroutine, and returns the channel.

![Pseudo-C of ls_StartBeaconLoop calling ls_C2Generator](img_13.png)
_Figure 12. `ls_StartBeaconLoop` (`B1e902K1.IUyatPUGk`) calls `ls_C2Generator` with no temporary C2 servers and returns a channel of beacons._

The full path, statically:

1. `ls_str_C2URL` returns the decrypted URL.
2. `ls_C2Generator` stores it as the only entry in the implant's C2 server list.
3. Its goroutine calls the entry, parses the result with `url.Parse` and sends it on a channel.
4. `StartBeaconLoop` consumes that channel.

I stopped there. Below the beacon loop sit the URL scheme switch, Sliver's HTTP client and the WinINet driver, several more layers that would add screenshots without changing the conclusion. Watching the implant run settles the last step more convincingly.

### Confirming it at runtime

To close the gap between the beacon loop and the network, I ran the implant in an isolated VM, restored from a snapshot afterwards, with FakeNet-NG answering DNS and HTTP(S) and API Monitor logging WinINet calls.

API Monitor shows exactly the WinINet sequence the strings promised and `?driver=wininet` selects:

| API call                                                                            | What it shows                              |
| ----------------------------------------------------------------------------------- | ------------------------------------------ |
| `InternetOpenW("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ...")` | A WinINet session with a Chrome User-Agent |
| `InternetConnectW(..., "www[.]technikzwerg[.]de", ...)`                                 | The connection to the C2                   |
| `HttpOpenRequestW(..., "POST", "/rest/auth/samples.ht...")`                         | A POST to a generated path                 |
| `InternetSetOptionW(..., INTERNET_OPTION_SECURITY_FLAGS, ...)`                      | TLS options changed before sending         |
| `HttpAddRequestHeadersW`, `HttpSendRequestW`                                        | Headers and body sent                      |
| `HttpQueryInfoW(..., HTTP_QUERY_STATUS_CODE, ...)`                                  | The response code read back                |

![API Monitor log of the WinINet calls to the C2 domain](img_14.png)
_Figure 13. API Monitor: the implant opens a WinINet session, connects to the C2 domain and sends a POST._

FakeNet-NG captured the requests themselves:

- `POST /auth/authenticate/v1/authenticate/api.html?u=52573784453` on port 443. The body starts with a PNG signature and `IHDR`, `IDAT` and `IEND` chunks: the data is wrapped in an image, consistent with Sliver's PNG encoder.
- Then `POST /authenticate/rest/v1/api.html?d=467787399091` on port 80, with a text body. Trying HTTPS and then plain HTTP is consistent with `force-http` being off.
- Both carry `Host: www[.]technikzwerg[.]de` and the Chrome 106 User-Agent seen in API Monitor.

![FakeNet-NG log of the implant's POST requests on ports 443 and 80](img_15.png)
_Figure 14. FakeNet-NG: the implant's first POSTs, on 443 with a PNG-wrapped body and then on 80. 192.0.2.123 is the fake address FakeNet hands out, not the C2's real IP._

The paths share pieces with the ones Cyble reported (`auth`, `authenticate`, `samples`), add others (`rest`, `v1`, `api`), and change from request to request, so the pattern is a better detection than any single path. The fact that FakeNet could read the HTTPS request at all fits the `INTERNET_OPTION_SECURITY_FLAGS` call, which typically tells WinINet to accept invalid certificates; I did not check the flag values.

Over the four minutes after the first DNS lookup, the implant checked in roughly every 55 seconds (one gap was longer), each time with a TLS connection to port 443 followed within the same second by a plain-HTTP POST to port 80. The bodies change encoding from one check-in to the next: English words, a base64-like alphabet, gzip, and a PNG on 443. That fits Sliver's design, where the encoder is picked at random for each message and signalled through the single-letter query parameter. The encoder IDs behind that parameter are random values each Sliver server chooses when it is installed, so the parameter cannot be decoded without knowing the server.

The English words come from inside the implant. Malcat carves a single 3 KB gzip stream from `inner.exe`, the `assets/english.gz` seen in `strings.txt`, and it decompresses to 512 words: exactly two for each byte value.

![Malcat Carved Files panel showing one GZIP stream of 3.0 KiB in inner.exe](img_17.png)
_Figure 15. Malcat's carved files for `inner.exe`: a single 3 KB gzip stream, which decompresses to the English encoder's 512-word dictionary._

Sliver's source explains the rest. The encoder gives each word the value of the sum of its character codes modulo 256, and encodes a byte by picking one of the words with that value at random. The dictionary itself is not a fixed list: when the server builds an implant, it takes the 178,543 words in its `english.txt`, puts each one in upper, lower or title case at random, and keeps two words per byte value. This sample's dictionary fits exactly: all 512 words appear in `english.txt` once case is ignored, and each one is entirely upper, lower or title case. Like the age keys, the dictionary is unique to this build.

Decoding the word bodies with that rule, and decompressing the gzip one, gives the same 266-byte message every time. The implant was resending one encrypted message, most likely because FakeNet never answered like a real Sliver server, and wrapping it in a different encoder on each attempt.

```python

# Decode a Sliver English-encoded body: one word per byte
byte_values = bytes(sum(map(ord, w)) % 256 for w in body.split())
```

One open question: in my lab the implant reached the network only when started under API Monitor. Started directly, from `wksprt.exe` or as `inner.exe`, it produced no traffic in FakeNet. I did not determine why; a difference in privileges or in how long I waited is more likely than anti-analysis, since anti-analysis would normally hide behaviour under a monitoring tool, not show it.

## The full chain

![The full chain: files on disk in the first row, code in the memory of wksprt.exe in the second](img_16.png)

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

| Type                                                                                      | Value                                                                                                                | Source                          |
| ----------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- | ------------------------------- |
| C2 URL                                                                                    | `hxxps://www[.]technikzwerg[.]de?driver=wininet`                                                                     | This analysis                   |
| C2 paths                                                                                  | `/auth/auth/authenticate/samples.html`, `/auth/auth/authenticate/samples.php`                                        | Cyble                           |
| C2 paths (my run)                                                                         | `/auth/authenticate/v1/authenticate/api.html?u=<digits>`, `/authenticate/rest/v1/api.html?d=<digits>` | This analysis                   |
| HTTP User-Agent                                                                           | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/106.0.9865.782 Safari/537.36` | This analysis                   |
| Request body                                                                              | POST body wrapped in a PNG image (port 443)                                                                          | This analysis                   |
| Sliver implant age private key                                                            | `AGE-SECRET-KEY-1NZSP3M8443WTWJENC2QDVTGQG2YXUA790KEVY8DAR22NU5VY0TFSKZMHD0`                                         | This analysis                   |
| Sliver server age public key                                                              | `age186hqshc7mhlkrp7ce235e24udut3g3fy4kgdvuqgwmp59alawe0sxezrcn`                                                     | This analysis                   |
| `IPHLPAPI.dll` SHA-256 (malicious proxy)                                                  | `9b613f6942c378a447c7b75874a8fff0ef7d7fd37785fdb81b45d4e4e2d9e63d`                                                   | This analysis and Cyble         |
| `ccache.dat` SHA-256                                                                      | `86f8a979bd887955f0491a0ed5e00de2f3fe53e6eb5856fb823115ce43b7c0ca`                                                   | This analysis and Cyble         |
| Decrypted `ccache.dat` SHA-256                                                            | `d30b0e783fd7eb29ad75f3e02fbdcf4ac8ad1afd20db31e58b77b045b209da66`                                                   | This analysis                   |
| `inner.exe` SHA-256 (Sliver implant, carved from memory; never on disk in a real infection) | `ed217315d1b23695897ebcc7fcd6ee3e5e517aa32b265705edabb2c295918dbc` | This analysis                   |
| Embedded key in the DLL                                                                   | `c3b8ecae3a0e2b09cfd91fcda8d0b077`                                                                                   | This analysis                   |
| Derived AES-256 key                                                                       | `89c5964f35565916342b452e02ec2f983c49277f1b92f9a58f2fd2695418ce7a`                                                   | This analysis                   |
| Staging folder                                                                            | `%LOCALAPPDATA%\InteI` (capital i, not lowercase L)                                                                  | Cyble                           |
| Renamed legitimate DLL                                                                    | `IPHLPLAPI.dll`                                                                                                      | This analysis and Cyble         |
| `wksprt.exe` SHA-256 (legitimate, not an IOC)                                             | `4ad50b88528d2a50366fe0ece32dd57f4ed2a8e4564cc593debec073efc5d135`                                                   | Microsoft build 10.0.26100.5074 |

### Behavior worth hunting

- `wksprt.exe` running from anywhere other than `C:\Windows\System32`, especially from `%LOCALAPPDATA%`.
- An `IPHLPAPI.dll` outside System32, or any DLL whose exports all forward to a similarly named file.
- A signed process allocating RWX memory and running code from a region not backed by any module.
- Outbound HTTP(S) POSTs from `wksprt.exe`, a process that normally makes no network connections, especially to paths built from segments like `auth`, `authenticate`, `rest` and `v1` with PNG-shaped request bodies.
- A shortcut in the Startup folder that points at a system binary in a user-writable folder.

Detection rules for this build, from the C2 domain up to the English encoder, will come in a separate post.

The Sliver implant itself is hard to catch on disk because it never touches it. Memory scanning, for example with [PE-sieve](https://github.com/hasherezade/pe-sieve) or [HollowsHunter](https://github.com/hasherezade/hollows_hunter), is the most reliable way to find the mapped Go PE inside `wksprt.exe`.

## Wrap-up

Five layers in, the chain reads in one line: a signed Microsoft binary sideloads a proxy DLL, which AES-decrypts a file, which runs SGN-encoded shellcode, which reflectively loads a garbled Go build of Sliver that beacons over HTTPS through WinINet. None of the malicious code ever sits on disk in a form a scanner can read.

### Lessons learned

- **Let the malware unpack itself, in an emulator.** Twenty lines of Unicorn replaced hours of hand-decoding SGN, and the PEB access made a natural breakpoint.
- **Pick tools that fit the target.** Speakeasy's tracing crawled on a 23 MB blob; plain Unicorn finished in seconds.
- **Similarity scores are hints, not verdicts.** The 29% match to HackBrowserData pointed at a stealer. The surviving protobuf getters and the decrypted strings told the real story.
- **Obfuscators leave fingerprints.** Garble hid names and strings, but its random package names, empty `BuildInfo` and XOR loops identified it, and Mandiant's tools undid most of the work.
- **Check the host binary instead of assuming.** `wksprt.exe` looked unsigned, but its hash matched Microsoft's catalog-signed build on Winbindex.
- **A string is a lead, not a finding.** The C2 URL was in `strings.txt` from the start, but it became evidence only once the code took it from the decryption routine to the beacon loop, and the network capture showed the same domain.

### References

- [Cyble: Sliver Implant Targets German Entities with DLL Sideloading and Proxying Techniques](https://cyble.com/blog/sliver-implant-targets-german-entities-with-dll-sideloading-and-proxying-techniques/)
- [Part 1 of this series](https://lsuastegui.github.io/posts/anatomy-of-a-dllsideloading-1/)
- [Mandiant: GoStringUngarbler, deobfuscating strings in garbled binaries](https://cloud.google.com/blog/topics/threat-intelligence/gostringungarbler-deobfuscating-strings-in-garbled-binaries)
- [GoReSym](https://github.com/mandiant/GoReSym) and [GoStringUngarbler](https://github.com/mandiant/gostringungarbler)
- [SGN, Ege Balci's Shikata Ga Nai port](https://github.com/EgeBalci/sgn)
- [garble](https://github.com/burrowers/garble)
- [Sliver](https://github.com/BishopFox/sliver)
- [Winbindex](https://winbindex.m417z.com/)
- [MITRE ATT&CK T1574.001, Hijack Execution Flow: DLL](https://attack.mitre.org/techniques/T1574/001/)
- [Sliver transports package (C2Generator, StartBeaconLoop)](https://pkg.go.dev/github.com/bishopfox/sliver@v1.5.3/implant/sliver/transports)
- [FakeNet-NG](https://github.com/mandiant/flare-fakenet-ng)
- [API Monitor](http://www.rohitab.com/apimonitor)
- [Immersive Labs: Detecting and decrypting Sliver C2, a threat hunter's guide](https://www.immersivelabs.com/blog/detecting-and-decrypting-sliver-c2-a-threat-hunters-guide/)
- [Sliver source: English encoder (implant/sliver/encoders/english.go)](https://github.com/BishopFox/sliver/blob/master/implant/sliver/encoders/english.go)
- [Sliver source: per-implant dictionary, renderImplantEnglish (server/generate/binaries.go)](https://github.com/BishopFox/sliver/blob/master/server/generate/binaries.go)