# Labelled-dataset evaluation (Phase 3D)

This folder evaluates SmartYARA's rules on **real malware samples** and
**clean files**, before the Wazuh SIEM lab (Phase 3B). The samples come
from MalwareBazaar, and they are stored and scanned **only inside the Kali
Linux lab VM**.

## Safety rules

1. **Samples never reach the Windows laptop.** They are downloaded, stored
   and scanned only on Kali, through SSH (`validation/kali.py`, which runs
   `kali_tool.py` on Kali). The laptop receives only manifests, YARA results
   and extracted *strings*.
2. **Samples stay zipped.** They are kept as the original MalwareBazaar zips
   (password `infected`) in `/opt/smartyara-dataset/zips/`. For a scan, a
   zip is extracted into a private folder in `/dev/shm` (RAM), and the
   folder is deleted right after.
3. **Samples are never executed.** Only `yara`, `strings`, `file` and
   `sha256` touch them. Extracted files get mode 600 (no execute bit).
4. **Every script checks the lab subnet.** On the laptop, `kali.check_target()`
   refuses any `KALI_HOST` that is not an IP address inside `LAB_SUBNET`
   (a small private network). On Kali, `kali_tool.py` refuses to run unless
   the VM has an address in that subnet. SSH is key-only (`BatchMode=yes`).
5. **Kali has internet only during the download.** The NAT adapter stays
   disconnected at all other times (see "NAT and snapshot procedure" below).
6. **Never commit any of these:** samples, zips, hashes of downloaded
   samples, the clean set, the database or `.env`. `cache/`, `artifacts/`,
   `reports/`, `out/` and `*.zip` are git-ignored.

## What runs where

| Step | Runs on | Touches samples? |
|---|---|---|
| `build_dataset.py` (all steps) | laptop → SSH → Kali | only on Kali |
| MalwareBazaar query + download | Kali (NAT on) | yes, saved as zips |
| Hash check, `file` type | Kali, in `/dev/shm` | yes, read only |
| Label check (YARA-Forge rules) | Kali, in `/dev/shm` | yes, read only |
| Clean Windows PE files | copied laptop → Kali | no (clean files) |
| Clean Linux ELF files | Kali (`/usr/bin`, `/usr/lib`) | no |
| `strings` of training samples | Kali, in `/dev/shm` | yes, read only |
| Strings artifact | laptop (`artifacts/`) | no: strings only |
| Rule generation (LLM, TI, Env1) | laptop | no |
| Rule scan (`yara -s`) | Kali, in `/dev/shm` | yes, read only |
| `POST /rules/{id}/validate?environment=dataset` | backend → SSH → Kali | only on Kali |

## Settings (`backend/.env`)

```
KALI_HOST=192.168.150.30
KALI_USER=smartyara
KALI_SSH_KEY=C:/Users/<you>/.ssh/smartyara_kali
LAB_SUBNET=192.168.150.0/24
ABUSECH_AUTH_KEY=...            # already there (threat intel); used for the download
# optional
DATASET_FAMILIES=LockBit,AgentTesla,RedLineStealer,Remcos,AsyncRAT,Formbook,Mirai
DATASET_MIN_RECALL=0.7
KALI_DATASET_DIR=/opt/smartyara-dataset
```

If SSH says **UNPROTECTED PRIVATE KEY FILE**, restrict the key file to your
own user:
`icacls C:\Users\<you>\.ssh\smartyara_kali /inheritance:r /grant:r "<you>:(R)"`

## Steps, in order (run from `backend/`)

1. **Pre-flight.** Run `python eval/dataset/build_dataset.py --status`. It
   checks SSH, the tools, free disk space (at least 15 GB) and that Kali has
   **no** internet. Then take the VMware snapshot **before-dataset**.
2. **Download dry-run.** Run `python eval/dataset/build_dataset.py --download --dry-run`.
   It shows the families, the number of samples per family and what is
   already on Kali. With internet it also shows the MalwareBazaar plan.
3. **Download.** Follow the procedure below, then run
   `python eval/dataset/build_dataset.py --download`.
   - It queries `get_siginfo` for each family and keeps the family's main
     binary type (exe, dll or elf). If the signature is spelled differently
     (e.g. "RemcosRAT" for Remcos), it falls back to `get_taginfo` and keeps
     only records whose signature starts with the family name.
   - It picks up to N samples (default 20), spread over as many different
     `first_seen` dates as possible.
   - It downloads each zip, checks its SHA-256 in `/dev/shm`, and writes
     `zips/manifest.csv` (sha256, family, file_type, file_magic, first_seen,
     size).
   - It pauses 1.5 s between requests. It can be resumed: an interrupted
     download continues where it stopped.
4. **Clean set.** Run `python eval/dataset/build_dataset.py --clean-windows --clean-linux`.
   It builds two separate kinds of clean folders:
   - `clean/windows/`: about 1,000 random clean PE files (each at most 20 MB)
     copied from this laptop's System32, SysWOW64 and Program Files.
   - `clean/linux/`: about 500 ELF files from Kali's own `/usr/bin` and
     `/usr/lib`.
   - `index/windows/` (the app's benign corpus) and `index/linux/` (200
     other ELF files): used **only to filter strings**, never to count false
     positives.

   The two kinds never share a file, so the false-positive numbers aren't
   biased by the filter. The step also writes `clean/manifest.csv` with
   hashes.
5. **Label check.** Run `python eval/dataset/build_dataset.py --label-check`.
   - It scans every sample and clean file with the YARA-Forge core rules
     (from the RAG build).
   - A sample is **label-confirmed** when a reference rule *named after its
     family* matches it. Unconfirmed samples are kept, and results are
     reported both with and without them.
6. **Split and artifacts.** Run `python eval/dataset/build_dataset.py --split --artifacts`.
   - For each family, a seeded split puts K samples (default 3, preferring
     label-confirmed ones) in **train**. The rest go in **test**, and a
     training sample is never tested.
   - `strings -n 6` (ASCII) and `strings -n 6 -el` (UTF-16LE) run on the
     training samples. Strings found in at least 2 of the K samples are
     kept, minus random-looking noise and any string found in the clean
     index.
   - The result is a report-like text, `artifacts/<family>_train.txt`. It
     has the family only as "suspected family", the file types, the sizes
     and the grouped strings. It contains no sample bytes and no hashes.
7. **Optional real reports (Option A).** Put a real report in
   `reports/<family>.txt`. It is evaluated as input `report`, next to
   `train`.
8. **Evaluate.** Run `python eval/dataset/run_dataset_eval.py [--configs ...] [--repeat 3]`.
   - It generates every rule with the normal pipeline (threat intel, tiers,
     diversity, Environment 1) at temperature 0.
   - It scans all the rules on Kali at once.
   - Results go to `out/<timestamp>/`: `results.csv`, `per_string_hits.csv`,
     `summary.md` and `rules/`.

## NAT and snapshot procedure

1. Kali normally has only the host-only adapter (192.168.150.0/24), and
   **no internet**.
2. Before downloading, take the snapshot **before-dataset**.
3. In VMware: VM → Settings → the NAT network adapter → tick **Connected**.
4. Run the download.
5. Untick **Connected** on the NAT adapter, then take the snapshot
   **after-download**.
6. Re-check that Kali has no internet:
   `python eval/dataset/build_dataset.py --status` must say `internet: no`.

If anything goes wrong, revert to **before-dataset** (no samples) or
**after-download** (samples, no internet).

## How results are counted

- **Detection (TP).** The rule file's **main** (first) rule matches a
  **test** sample of its family. The recall uses all test samples, and
  separately only the label-confirmed ones.
- **False positive.** **Any** rule in the file matches a clean file
  (`fp_clean`) or a sample of another family (`fp_other`). Precision is
  TP / (TP + all FP).
- **Companion ransom-note rules** are counted separately. They target the
  note file, not the binary, so they are expected to match few or no
  samples.
- **The reference (YARA-Forge) baseline** is measured on the same test
  samples in two ways:
  - all rules named after the family together;
  - the single rule that is best on the **training** samples.

  The label check uses the same rules, so the reference's recall on
  *label-confirmed* samples is 100% by construction. Compare on all test
  samples.
- **Circularity.** Rules generated from threat-intel-sourced reports and
  then checked with the same threat intel are partly circular. The
  strings-from-training-samples input avoids that.

## In the app

`POST /rules/{id}/validate?environment=dataset[&family=...]` can be called
by the rule's owner or an admin. It is rate limited and audited.

- It scans the rule on Kali against the family's samples, all other
  families and the clean set, and stores the result in `rule_validations`
  (environment `dataset`).
- It then re-runs Environment 1, so the checklist row **"Tested on labelled
  dataset"** and the confidence use it:
  - **pass**: recall ≥ `DATASET_MIN_RECALL` and 0 false positives;
  - **warn**: not run, no samples for the family, low recall, or
    other-family matches;
  - **fail**: any clean-file match.
- A passing dataset test counts like a passing lab test for **high**
  confidence. High still also needs a TI-verified IOC, 0 clean hits and at
  least 3 strong/medium strings.
- If Kali is unreachable, the endpoint returns 503 with the reason, and
  nothing else breaks.
