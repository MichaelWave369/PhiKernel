# CONNECTION — first native visible framebuffer (candidate)

Prerequisite: [#72](https://github.com/MichaelWave369/PhiKernel/pull/72), tested head `2d7a00d0195d1625df69850fceab29234607dcc9`, merged main `1e094788b36a598f9bbc1965442af993587af1e6`: [PR native](https://github.com/MichaelWave369/PhiKernel/actions/runs/46539570486), [push native](https://github.com/MichaelWave369/PhiKernel/actions/runs/46539559448), [main native](https://github.com/MichaelWave369/PhiKernel/actions/runs/46542224167) and [main Python](https://github.com/MichaelWave369/PhiKernel/actions/runs/46542224005) passed. Main artifact [15438425062](https://github.com/MichaelWave369/PhiKernel/actions/runs/46542224167/artifacts/15438425062) inspected: source SHA256 `5add683e6a87f3ca50ba567401dafe02de8557c3c55af75e597419771cc0cdb7`, image SHA256 `90b0cf9a4119c5f9c5185e24e406c89f8d64a55096257187fb3c7e76c9f7becb`, serial SHA256 `b4957b6974f539b42bc8051b867d62a664c51caff1b997d677dd2bbddc4cb903`, QEMU 8.2.2, OVMF code SHA256 `ad23261d43116abc3747d59a7837fbf578c9586a8993f4eeba064cd07eccb083`. Actual requester-48 fault and one drained record, quiet vector 66, PID1108 generation 2, same primary identity/DMA digest, IRQ 13→33, frames 23→23, native exit 33; real wire/disk verifier passed.

The separate r04-framebuffer mode uses a fixed QEMU standard VGA
00:04.0, 16-MiB aperture and UEFI GOP info copied before firmware exit.
Validate 32-bit RGB/BGR, aperture, stride, dimensions, byte bounds,
PCI identity and memory decode before touching pixels. Use the existing
owned supervisor-only 4-GiB page tables with uncached framebuffer aperture,
real memory/fault probes and APIC timer. After ExitBootServices and CR3
switch, original Rust writes the diagnostic surface, a phi emblem and
128-bit fresh boot challenge as colored cells. Read back the challenge,
then halt with interrupts disabled. QMP captures actual guest display
pixels, not a host-produced mock. Host verifies every RGB pixel against
the independently reconstructed pattern and nonce, source/image/firmware
identity, exact serial sequence and QEMU controlled exit. Raw PPM,
serial, command and SHA-256 receipts retained. No network or writable
disk, no GPU acceleration, no firmware rendering after handoff, no
user-space display isolation, input or desktop readiness claim. The
67th real VM gate is additive; all previous 66 remain required.

Reproduce from repository root with pinned native toolchain and QEMU:
```sh
python3 native/tools/framebuffer_suite.py --out native/out/first-display \
  --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.fd \
  --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd
```

Next: authenticated isolated display service, bounded drawing IPC and
real keyboard/input witness, then compositor and native PhiShell.
Status IMPLEMENTED_UNVERIFIED until exact-head CI. No physical hardware
or release qualification. No automatic merge or Defense Factory.
