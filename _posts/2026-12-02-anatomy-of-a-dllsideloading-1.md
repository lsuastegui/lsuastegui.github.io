---
title: "Anatomy of a DLL Sideloading Attack (Part 1), From an Innocent DLL to an Encrypted Payload"
description: "A step-by-step teardown of a DLL sideloading loader: how a harmless-looking DLL decrypts an AES-256 payload hidden in ccache.dat, and how to recover it without running anything."
date: 2026-12-02
pin: true
categories:
  - Malware Analysis
tags:
  - dll-sideloading
  - sliver
media_subpath: /assets/img/posts/2026-12-02-anatomy-of-a-dllsideloading-1
image:
  path: cover.png
  alt: DLL sideloading leading to a Sliver C2 implant
---
A DLL that does almost nothing, a `ccache.dat` file that looks like garbage, and together, a 23 MB Sliver implant that never touches the disk. In this first part we take the DLL apart and decrypt `ccache.dat` step by step.

The sample belongs to a campaign against German organizations that [Cyble documented in January 2025](https://cyble.com/blog/sliver-implant-targets-german-entities-with-dll-sideloading-and-proxying-techniques/). Their report covers the delivery: a 7z archive named "Homeoffice-Vereinbarung-2025.7z" with an LNK file disguised as a PDF, which copies the files to `%LOCALAPPDATA%\InteI` and drops `wksprt.lnk` in the Startup folder for persistence. This series picks up where that report stops and goes deep into the internals: the exact cipher and key, the shellcode encoder, the unpacking, and the obfuscated Go implant.

The malware is built like a matryoshka: each layer hides the next one.

1. A **malicious DLL** that gets loaded inside a legitimate program (DLL sideloading).
2. A **file encrypted with AES-256** that holds the payload.
3. **Shellcode obfuscated with SGN (what appears to be Ege Balci's x64 port of Shikata Ga Nai)**, which decrypts itself.
4. A **reflective loader** that assembles an `.exe` in memory.
5. The **final malware**: a Sliver implant written in Go and obfuscated with garble.
Part 1 covers layers 1 and 2: how the DLL finds, decrypts and runs its payload, and how to replicate that ourselves to recover it without executing anything.

Tools used: Binary Ninja, Malcat, Detect It Easy, Sysinternals sigcheck and a short Python script.

## What DLL sideloading is

DLL sideloading abuses the order in which Windows searches for DLLs: for most DLLs, it looks in the executable's own folder before the system folders. If an attacker drops a DLL with the expected name next to a legitimate program, Windows loads the attacker's copy instead of the real one.

The payoff for the attacker is that everything runs inside a signed, trusted process. No suspicious process is created, and the antivirus sees a known program loading a DLL.

### The sample: four files

The sample we analyzed came as a password-protected ZIP containing four files. Only one of them is malicious code; the rest are either legitimate or encrypted data.

![Contents of the ZIP.](image_1.png)
_Figure 1. Contents of the ZIP._

| File            | Size    | Role                                                                                                                                                      |
| --------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `wksprt.exe`    | 416 KB  | **The host.** Microsoft's RemoteApp and Desktop Connection runtime. It imports `ParseNetworkString` from `IPHLPAPI.DLL`, so it loads that DLL at startup. |
| `IPHLPAPI.dll`  | 48 KB   | **The malicious DLL.** It carries the name `wksprt.exe` expects, so Windows loads it from the application folder instead of System32.                     |
| `IPHLPLAPI.dll` | 227 KB  | **The real `IPHLPAPI.dll`**, renamed with one extra "L". The only file with an embedded signature.                                                        |
| `ccache.dat`    | 23.4 MB | **The encrypted payload** that the malicious DLL decrypts.                                                                                                |

The hashes of the files that matter:

| File | SHA-256 |
|---|---|
| `IPHLPAPI.dll` (malicious proxy) | `9b613f6942c378a447c7b75874a8fff0ef7d7fd37785fdb81b45d4e4e2d9e63d` |
| `ccache.dat` (encrypted payload) | `86f8a979bd887955f0491a0ed5e00de2f3fe53e6eb5856fb823115ce43b7c0ca` |
| `wksprt.exe` (legitimate Microsoft binary, not an IOC) | `4ad50b88528d2a50366fe0ece32dd57f4ed2a8e4564cc593debec073efc5d135` |


### Checking the signatures

`sigcheck -u -e -s` lists only the unsigned executables in the folder. Two show up: the malicious `IPHLPAPI.dll` and `wksprt.exe`. The renamed original `IPHLPLAPI.dll` does not appear, which means its signature is valid.

![Sigcheck output: only unsigned executables are listed.](image_2.png)
_Figure 2. Sigcheck output: only unsigned executables are listed._

Two details stand out:

- **The malicious DLL impersonates Microsoft.** Its version resource claims to be Microsoft's "IP Helper API", version 10.0.19041.3636, yet it carries no signature. The metadata appears to be copied from the real DLL so the file looks legitimate in Explorer or a process list.
- **`wksprt.exe` looks unsigned, but it is not.** Windows system binaries are usually catalog-signed: the signature lives in a separate catalog file, not inside the executable. Sigcheck only finds it if a catalog containing that file's hash is installed on the analysis machine, which in practice means the same Windows build. The 1974 link date is not suspicious either; Microsoft's reproducible builds store a hash in that field, not a real date.
To settle it, we looked up build 10.0.26100.5074 in [Winbindex](https://winbindex.m417z.com/), which indexes the official hashes of Windows binaries. Microsoft shipped this exact file with update KB5064081 (August 2025): catalog-signed, 425,984 bytes, the same 1974 timestamp.

![Winbindex entry for wksprt.exe 10.0.26100.5074.](image_3.png)
_Figure 3. Winbindex entry for `wksprt.exe` 10.0.26100.5074._

![The sample's hash matches Microsoft's official build.](image_4.png)
_Figure 4. The sample's hash matches Microsoft's official build._

The SHA-256 values match (`4ad50b88528d2a50366fe0ece32dd57f4ed2a8e4564cc593debec073efc5d135`). The host is an untouched Microsoft binary: all the malicious behavior lives in `IPHLPAPI.dll`.

One caveat: in the real attack, the LNK copies `wksprt.exe` from the victim's own System32; it is not shipped with the payload. Build 10.0.26100.5074 was released in August 2025, months after Cyble's report, so this copy was most likely added by whoever packaged the sample to make the chain reproducible. Either way, the host is genuine Microsoft code.

### Same binary, different folder

Nothing about the host or the DLL name is invented. `IPHLPAPI.dll` is a real Windows DLL that lives in `C:\Windows\System32`, and Microsoft built `wksprt.exe` to import `ParseNetworkString` from it. Run from System32, `wksprt.exe` loads the genuine DLL and nothing malicious happens.

The attacker did not modify either file. They copied `wksprt.exe` into a folder they control and placed their own `IPHLPAPI.dll` next to it. When Windows resolves the import, it checks the executable's folder first, finds the fake DLL and never reaches System32.

This is why attackers pick legitimate, signed binaries as hosts: there is nothing to patch, only a file to place next to them. It works for `IPHLPAPI.dll` because it is not on Windows' KnownDLLs list; DLLs on that list always load from System32 and cannot be hijacked this way.

### DLL proxying: keeping the host alive

A fake DLL on its own would break the host. If `wksprt.exe` cannot find `ParseNetworkString`, Windows refuses to start it, and a program that fails to start draws attention.

The malicious DLL solves this by acting as a proxy. It exports 297 functions (0x129, as PE-bear shows it), and every one of them is a **forwarder** to the renamed original: `AddIPAddress` becomes `IPHLPLAPI.AddIPAddress`, and so on. That includes `ParseNetworkString`, the only function `wksprt.exe` actually uses.

![Export table of the malicious IPHLPAPI.dll: every function forwards to IPHLPLAPI.dll.](image_5.png)
_Figure 5. Export table of the malicious `IPHLPAPI.dll`: every function forwards to `IPHLPLAPI.dll`._

The result: `wksprt.exe` gets its function from genuine Microsoft code and runs normally, while the malicious `DllMain` has already started the loader thread. The renamed file differs by a single letter, which is easy to miss in a folder listing.

In this sample, the DLL does not carry the malware itself. It is only the key: it reads a second file, `ccache.dat`, decrypts it and runs it in memory. The full flow covered in Part 1 looks like this:

![Part 1 flow: from the trusted EXE to the jump into the payload](image_6.png)

## Step 1: DllMain starts a thread and steps aside

When the DLL loads, `DllMain` creates a thread pointing at `ls_DecryptAndRunPayload` and immediately returns `1` (success).

A note on names: `ls_DLLMain` and `ls_DecryptAndRunPayload` are labels assigned during analysis, not symbols from the binary. The `ls_` prefix marks functions renamed by hand.

![DllMain in Binary Ninja (High Level IL view).](image_7.png)
_Figure 6. `DllMain` in Binary Ninja (High Level IL view)._

Why a thread instead of running the code directly in `DllMain`? Two reasons:

- **The loader lock.** While `DllMain` runs, Windows holds a global loader lock. Doing heavy work there can hang the process, and a hung program draws attention.
- **Stealth.** The DLL hands control back instantly and the legitimate program keeps working normally, while the thread does its work in the background.
One important detail: `CreateThread` does not run the malware directly. It only starts a function inside the DLL itself, and that function is what prepares and launches the payload.

## Step 2: the thread loads, decrypts and runs ccache.dat

`ls_DecryptAndRunPayload` is the loader proper: in 15 lines of pseudocode it reads the file, decrypts it, copies it to executable memory and jumps to it.

![ls_DecryptAndRunPayload in Binary Ninja (High Level IL).](image_8.png)
_Figure 7. `ls_DecryptAndRunPayload` in Binary Ninja (High Level IL)._

Read top to bottom:

1. **Reads the whole file.** Opens `ccache.dat` in binary mode, gets its size with `fseek(SEEK_END)` + `ftell`, allocates a buffer with `malloc` and fills it with `fread`.
2. **Decrypts it in place.** Calls `sub_180001234(buffer, size, &data_18000c000, 0x10)`: a buffer, its length, a key and the key length (16 bytes). We look at it in step 3.
3. **Waits.** Three `Sleep` calls of 0x3cfa, 0x2b66 and 0x326e milliseconds: about 15.6 s, 11.1 s and 12.9 s, almost 40 s in total.
4. **Allocates executable memory.** `VirtualAlloc` with `PAGE_EXECUTE_READWRITE` (RWX): memory that is writable and executable at the same time.
5. **Copies the payload there.** `sub_180001554(dest, src, size)` is most likely a `memcpy`, judging by its arguments.
6. **Runs it.** `rax_1()` calls the freshly copied memory as if it were a function.
The `Sleep` calls are not random. Some sandboxes only run a sample for a minute or two; if the malware sleeps long enough, the interesting behavior may never appear in the report. They also spread the suspicious actions out in time, which makes it harder for an EDR to correlate them.

By keeping the payload in a separate file, the DLL on its own looks far less suspicious: it carries no payload that a signature could match, only the logic to read another file.

## Step 3: decryption is AES-256 via the Windows CryptoAPI

`sub_180001234` does not implement its own algorithm: it uses the classic CryptoAPI from `advapi32.dll`. Translating the constants is enough to know exactly which cipher it is.

![sub_180001234, the decryption routine (High Level IL).](image_9.png)
_Figure 8. `sub_180001234`, the decryption routine (High Level IL)._

First, a hiding trick: the function does not import the APIs the normal way. It loads `advapi32.dll` and looks up each function by name with two custom routines (`sub_180001660` and `sub_1800016c4`, which act as equivalents of `GetModuleHandle` and `GetProcAddress`). Anyone looking at the DLL's import table will see no crypto functions at all.

Then comes the call sequence, with its constants translated:

| Call                   | Value in the code    | Meaning                                         |
| ---------------------- | -------------------- | ----------------------------------------------- |
| `CryptAcquireContextW` | `0x18`, `0xF0000000` | `PROV_RSA_AES` provider + `CRYPT_VERIFYCONTEXT` |
| `CryptCreateHash`      | `0x800C`             | `CALG_SHA_256`                                  |
| `CryptHashData`        | key, `0x10`          | Hashes the 16-byte key with SHA-256             |
| `CryptDeriveKey`       | `0x6610`             | `CALG_AES_256`, derived from that hash          |
| `CryptDecrypt`         | `Final = 0`          | Decrypts in place, without stripping padding    |

In one line: **AES key = SHA-256(16 embedded bytes)**. SHA-256 yields exactly 32 bytes and AES-256 needs 32, so `CryptDeriveKey` uses the hash as is.

Two parameters never appear in the code, and that is exactly how we know them: if nothing calls `CryptSetKeyParam`, the CryptoAPI uses its AES defaults, which are **CBC mode** and a **16-byte all-zero IV**. The successful decryption in step 5 confirms it.

## Step 4: the key lives inside the DLL

The key is the 16 bytes starting at `data_18000c000`, at the beginning of the `.data` section. The call's fourth argument (`0x10`) tells us how many bytes to take.

![The key in the DLL's .data section.](image_10.png)
_Figure 9. The key in the DLL's `.data` section._

```text
Key (16 bytes):      c3b8ecae3a0e2b09cfd91fcda8d0b077
SHA-256 = AES-256:   89c5964f35565916342b452e02ec2f983c49277f1b92f9a58f2fd2695418ce7a
```

The `ff ff ff ff` that follows at `0x18000c010` is not part of the key. It is another global variable, probably a value initialized to -1.

This is the scheme's big weakness: encrypting with a key that travels alongside the ciphertext protects against automated scanning, not against an analyst. Anyone holding the DLL and `ccache.dat` can recover the payload.

## Step 5: decrypting ccache.dat without running anything

With the algorithm, key, mode and IV known, we can decrypt the payload ourselves, with a few lines of Python.

This script replicates the loader exactly, including the detail that `CryptDecrypt` is called with `Final = FALSE`, so no padding is stripped:

```python
import hashlib
from Crypto.Cipher import AES   # pip install pycryptodome

key16 = bytes.fromhex("c3b8ecae3a0e2b09cfd91fcda8d0b077")  # data_18000c000
data = open("ccache.dat", "rb").read()

aes_key = hashlib.sha256(key16).digest()       # CryptDeriveKey(SHA-256 -> AES-256)
n = len(data) - len(data) % 16                  # Final=FALSE needs whole blocks
pt = AES.new(aes_key, AES.MODE_CBC, iv=b"\x00" * 16).decrypt(data[:n])

open("payload.bin", "wb").write(pt)
```

### How do we know it worked?

Detect It Easy calls the output "Unknown" and measures its entropy at 7.99997, flagged as "packed (99%)". That looks like failure, but three clues say the decryption is correct:

![Detect It Easy on payload.bin: unknown format, entropy 7.99997 across the whole file.](image_11.png)
_Figure 10. Detect It Easy on `payload.bin`: unknown format, entropy 7.99997 across the whole file._

- **The size is consistent.** 23,975,632 bytes is exactly 1,498,477 AES blocks, as `CryptDecrypt` with `Final = FALSE` requires. On its own this proves little, but the next two clues do.
- **There is structure.** The decrypted file contains long runs of repeated bytes (`FFFF`, `dddd`, `cccc`). A wrong key turns the entire file into uniform noise.
- **The first bytes are real x64 code.** Disassembled, they read as deliberate junk followed by a `call` that lands 66 bytes before the end of the file:
![The first bytes of payload.bin disassembled as x64 in Malcat.](image_12.png)
_Figure 11. The first bytes of `payload.bin` disassembled as x64 in Malcat._

Reading the highlighted block:

- **0x00 `cmovnb r14, r14`** (also written `cmovae`): moves a register onto itself. It does nothing; it is junk.
- **0x04 `jmp 0x7`**: jumps over the next byte.
- **0x06 `97`**: a junk byte that is never executed. It exists only to confuse linear disassemblers, which decode it as `xchg edi, eax`.
- **0x07 `call 0x16DD68E`**: jumps to a decoder stub 66 bytes before the end of the file.
When the stub returns, execution resumes at 0x0c: a `ror`/`rol` pair that cancels out (more junk) and a `jmp 0x17`. From 0x17 onward the bytes are still encoded on disk. The stub rewrites them at runtime, so the instructions Malcat shows past that offset are not the real code yet.

The entropy stays high because the payload is wrapped in yet another layer: shellcode encoded with what appears to be SGN, Ege Balci's x64 port of Shikata Ga Nai. This is not Metasploit's shikata_ga_nai encoder, which only produces 32-bit (x86) code. The layered stub decrypts itself at runtime. That is the subject of Part 2.

## Wrap-up and what comes in Part 2

The first stage boils down to one sentence: a sideloaded DLL reads `ccache.dat`, decrypts it with AES-256-CBC using SHA-256 of a 16-byte key it carries itself, waits about 40 seconds and jumps to the result in RWX memory. Everything needed to undo it was inside the DLL.

In Part 2 we follow the jump: the self-decrypting shellcode, how to let it unpack inside an emulator instead of reversing it by hand, the reflective loader that maps a full Go executable in memory, and how we identified that executable as a garbled Sliver implant.

Part 2, [*Unpacking a Garbled Sliver Implant*](/posts/anatomy-of-a-dllsideloading-2/)

