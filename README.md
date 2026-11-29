# ps5-lsfg

Native PS5 payload: Lossless Scaling frame generation for **any** game, plus an in-game menu.

Status: milestone 0 — payload toolchain (this commit). Nothing touches frames yet.

## Why this design

A single `.elf` that works with any title is only possible at the system presentation boundary:
hook the title's frame submission, take the two most recent game frames, interpolate one,
present it between them. Per-game binary patches cannot do "any game".

This is the same design as [VCFG](https://github.com/Melnikoff07/vcfg) (MIT, PS4/GoldHEN,
system-wide frame generation on retail games), moved to the PS5 stack.

## Roadmap

| # | Milestone | Proves | Risk |
|---|---|---|---|
| 0 | payload builds; runs on console; logs | toolchain + loader | none |
| 1 | observer: hook a running title's frame submission, log buffers/flips | we can see frames at all | medium |
| 2 | submit one GPU compute pass into the title's queue | we can run our own work | **high** (AGC undocumented) |
| 3 | optical-flow interpolation + present pacing | frames generated | high |
| 4 | in-game menu (options, per-title profiles) | usable | low |

Milestone 2 is the make-or-break: PS5 titles use AGC, not GNM, and no public library
submits compute into another process's queue. Everything before it is preparation.

## Build

```sh
wget https://github.com/ps5-payload-dev/sdk/releases/latest/download/ps5-payload-sdk.zip
sudo unzip -d /opt ps5-payload-sdk.zip
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
make -C payload
```

CI builds every push (`.github/workflows/build.yml`), artifact `ps5-lsfg-elf`.

## Deploy

Send `payload/ps5-lsfg.elf` with elfldr / Payload Manager / ps5upload, then check the
console notification and `/data/ps5-lsfg/boot.log`.

## Credits

- [ps5-payload-dev/sdk](https://github.com/ps5-payload-dev/sdk) — GPL-3.0-or-later
- [VCFG](https://github.com/Melnikoff07/vcfg) — MIT, the system-wide frame-generation design this follows
- [Swordpdf/PS5SX2](https://github.com/Swordpdf/PS5SX2) — GPL-3.0, the Lossless Scaling shader-loading approach (`Lossless.dll` RCDATA → SPIR-V)

Independent hobby project. Not affiliated with or endorsed by Sony Interactive Entertainment,
Lossless Scaling, or any game publisher. No game code or assets are included.

## Recon results (payload v1, console FW 7.40)

```
/proc:            absent (opendir: No such file or directory)
/dev/videoout*:   absent      /dev/dmap, /dev/agc: absent
uid:              1 (elevated) | kernel: r203284/releases/07.40
```

Consequences for the design:

- No `/proc` and no VideoOut device nodes, so a payload cannot observe a title
  from the outside through the filesystem. Attaching has to go through the
  kernel/debug layer.
- etaHEN ships `libhijacker` (`getHijacker(pid)`, `getLibs()`, `dbg::read/write`,
  `suspend/resume`, `Spawner`). That is the fast path: an etaHEN plugin can attach
  to the running title, list its modules, resolve `sceVideoOutSubmitFlip` and hook it.
- Trade-off: libhijacker makes this etaHEN-dependent. The standalone variant
  (own kernel R/W, like the GTA VI fps payload) is what "any jailbroken PS5"
  requires, and is firmware-specific work for later.

Plan: v2 = etaHEN plugin, attach + module dump + VideoOut resolution, read-only.
v3 = hook flip, log buffers. Then GPU.

## Verified on console (FW 7.40, CFI-1200A)

Attach + module enumeration (`/data/ps5-lsfg/game.log`):

```
scanned 90 processes, match pid=164 title=NPXS40087
attached pid=164 imagebase=0x400000
libkernel_sys  @ 0x800000000
libSceVideoOut @ 0x8008c8000
libSceAgcVsh   @ 0x80a0b8000
module count=241
```

Symbol resolution through the target's module metadata (libNidResolver):

```
resolver add_library_metadata rc=0
sceVideoOutSubmitFlip      -> 0x8008d8f70
sceVideoOutRegisterBuffers -> 0x8008d8c10
sceVideoOutSubmitEopFlip   -> 0x8008d9020
prologue: 55 48 89 e5 41 57 41 56 41 55 41 54 53 50
```

So: libhijacker works on 7.40, retail system PRXes keep symbol names, and the
present path is reachable. Next: install the flip hook and log real submissions
(register-buffer addresses give the frame buffers).

## Present path identified (v6)

Hook installed live in a running title (`PPSA98520`, pid 168), sampled 3 s, restored:

```
sceVideoOutSubmitFlip     calls=0
sceVideoOutSubmitEopFlip  calls=172      <- ~57 Hz, this is the path PS5 titles use
sceGnmSubmitAndFlipCommandBuffers  not exported by name (PS5 uses AGC)
```

Two facts this settles:

1. **The hook machinery works** — a 12-byte absolute jump into a trampoline that
   counts calls and executes the displaced prologue. 172 real calls, no crash,
   clean restore.
2. **PS5 titles present through `sceVideoOutSubmitEopFlip`**, not `SubmitFlip`
   and not the PS4-era GNM call. That is the function frame generation must wrap.

Note: the `usleep` self-test read 0 because libc does not route through the
exported `nanosleep`; the live title hook is the real proof.

Next: capture the flip arguments (buffer index, mode, arg) and the addresses
`sceVideoOutRegisterBuffers` registered, so the two frames to interpolate are known.

## Frame surfaces (v16-v20)

RegisterBuffers2 caught at launch:

```
sceVideoOutRegisterBuffers2(handle=0x4e100100, start=0, ?, attr, count=2, ?)
  descriptor +00: 0x294800000    <- buffer 0
  descriptor +20: 0x296800000    <- buffer 1
```

Present traffic: `sceVideoOutSubmitEopFlip`, 842 calls / 15 s (~56 Hz),
double-buffered (index alternating 0/1), `mode=1`, `arg` stepping by 9216.

Reading those addresses linearly gives noise. Offline tests against a live
Remote Play frame (rpc frame, 1280x720) show the surface is **tiled**:

| layout | correlation with live frame |
|---|---|
| linear 1920x1080 | 0.54 |
| 8x8 micro tiles, 16x16 macro, tile row-major | 0.78 |
| 8x8 micro tiles, 16x16 macro, tile column-major | **0.81** |
| 4K (3840x2160) any order | -0.14 |

So: 1920x1080, 64 KB macro tiles built from 8x8 micro tiles, macro raster
order, micro tiles column-major inside the macro. The remaining corruption is
inside the macro block - the exact swizzle is not pinned yet.

Remote Play pairing now works from the engine (`POST /api/ps5/power/pair`),
so the console can be watched (`rp_frame`) and driven (`rp_input`) without the
user touching it.
