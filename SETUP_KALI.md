# SETUP_KALI.md — stand up Kali and run the AEGIS enforcement proofs

Goal: get a Kali Linux box where you can run the three `verify` commands and see the
kernel/container **physically** block the attacks:

```
kali-egress  verify -> PASS — kernel blocks non-allowlisted egress      (Phase 1)
kali-sandbox verify -> PASS — container blocks config writes            (Phase 2)
kali-ebpf    verify -> PASS — kernel LSM blocks non-allowlisted execs   (Phase 3)
```

You do NOT need Kali for the AEGIS demo itself (the live "agent exfiltrates → AEGIS
blocks" transcript runs on Windows). Kali is only for the physical-enforcement proofs.

---

## Option A — Kali VM in VirtualBox (recommended, free)

### 1. Download
- **VirtualBox**: https://www.virtualbox.org/wiki/Downloads (Windows host)
- **Kali prebuilt VM**: https://www.kali.org/get-kali/#kali-virtual-machines
  → pick the **VirtualBox** image (a `.7z`; extract with 7-Zip to get a `.vbox` + `.vdi`).
  Using the prebuilt image skips OS installation entirely.

### 2. Import and size it (your laptop has 8GB — be modest)
- VirtualBox → **Machine ▸ Add** → select the extracted `.vbox`.
- Settings ▸ **System ▸ Motherboard**: Base Memory **3072 MB** (leave ≥4GB for Windows).
- Settings ▸ **System ▸ Processor**: **2 CPUs**.
- Settings ▸ **System**: enable **Enable Nested VT-x/AMD-V** if the box allows it (helps
  Podman/eBPF). If greyed out, that's fine — Phases 1–2 still work.
- Start the VM. Default login for the prebuilt image: user `kali` / password `kali`.

> If the VM won't boot, enable **virtualization (VT-x/AMD-V)** in your laptop BIOS/UEFI.

### 3. First-boot update + tools
Open a terminal in Kali and run:
```bash
sudo apt update && sudo apt -y full-upgrade
sudo apt install -y git python3 nftables mitmproxy podman apparmor-utils \
    bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
```

---

## Option B — Cloud Linux VM (if 8GB is too tight)
Any small Ubuntu/Debian instance (AWS/GCP/Azure/DigitalOcean) works for Phases 1–2.
Phase 3 (eBPF-LSM) needs a kernel with `lsm=bpf` + BTF — most modern cloud kernels have
BTF; you still add `lsm=bpf` (step below). Same `apt install` line as above.

> **WSL2 is only partial** — Phases 1–2 mostly work, Phase 3 usually does not
> (no `lsm=bpf`/BTF by default). Use a real VM for the full stack.

---

## 4. Get the AEGIS code onto the box
Pick one:
- **Shared folder** (VirtualBox): Settings ▸ Shared Folders ▸ add the `aegis` folder,
  auto-mount; it appears under `/media/sf_aegis`. Copy it: `cp -r /media/sf_aegis ~/aegis`.
- **Git** (if you push it somewhere): `git clone <your-repo> ~/aegis`.
- **scp / USB**: copy the `aegis` folder to `~/aegis`.

Then:
```bash
cd ~/aegis
python3 -c "import sys; print(sys.version)"      # sanity check
```

---

## 5. Enable the BPF LSM (Phase 3 only, needs a reboot)
```bash
grep bpf /sys/kernel/security/lsm        # if it already lists 'bpf', skip to step 6
sudo sed -i 's/GRUB_CMDLINE_LINUX="/GRUB_CMDLINE_LINUX="lsm=lockdown,capability,yama,apparmor,bpf /' /etc/default/grub
sudo update-grub && sudo reboot
# after reboot:
grep bpf /sys/kernel/security/lsm        # must now list 'bpf'
```

---

## 6. Run the three proofs (in order)

```bash
cd ~/aegis

# --- Phase 1: egress firewall ---
python3 -m aegis.cli kali-egress status
sudo python3 -m aegis.cli kali-egress up
python3 -m aegis.cli kali-egress verify --allowed github.com --blocked 1.1.1.1
#   RESULT: PASS — kernel physically blocks non-allowlisted egress

# --- Phase 2: exec/filesystem sandbox ---
podman pull docker.io/library/alpine:latest     # do this BEFORE egress lockdown, or
                                                 # allowlist the registry / run kali-egress down first
mkdir -p ~/work/repo && cp -r ~/aegis/* ~/work/repo/ 2>/dev/null
python3 -m aegis.cli kali-sandbox status
sudo python3 -m aegis.cli kali-sandbox prepare --repo ~/work/repo
python3 -m aegis.cli kali-sandbox verify --repo ~/work/repo
#   RESULT: PASS — container physically blocks config writes

# --- Phase 3: eBPF-LSM exec allowlist ---
python3 -m aegis.cli kali-ebpf status
python3 -m aegis.cli kali-ebpf generate
sudo python3 kali-out/aegis_lsm.py &            # loads + enforces, runs in background
python3 -m aegis.cli kali-ebpf verify
#   RESULT: PASS — kernel LSM blocks non-allowlisted execs
kill %1                                         # unload the LSM program when done
```

Tear down Phase 1 when finished: `sudo python3 -m aegis.cli kali-egress down`.

---

## Gotchas
- **Order matters for Phase 2**: `podman pull` needs network, so pull the image *before*
  you lock egress (or run `kali-egress down` first, then re-up after).
- **`verify` says "cannot prove here"** = the policy isn't loaded yet; run the matching
  `up`/`prepare`/loader step first (and, for eBPF, confirm `grep bpf /sys/kernel/security/lsm`).
- **Podman rootless permission errors**: run `podman system migrate` once, or use `sudo
  podman` for the demo.
- **eBPF load fails** on a mismatched kernel: ensure `linux-headers-$(uname -r)` matches
  the running kernel (`uname -r`); reinstall if you upgraded the kernel without rebooting.

Full per-phase detail and the defence-in-depth table are in **KALI_RUNBOOK.md**.
