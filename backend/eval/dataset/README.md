# Environment 1: Kali analysis lab — labelled-dataset evaluation (Phase 3D)

This folder evaluates SmartYARA's rules on **real malware samples** and
**clean files** in **Environment 1: Kali analysis lab**, before
**Environment 2: Ubuntu SIEM (Wazuh)** (Phase 3B, not run yet). The samples
come from MalwareBazaar, and they are stored and scanned **only inside the
Kali Linux lab VM**.

Terminology: **static validation (inside SmartYARA)** is the app's automatic
checks on every rule (compile, lint, strength, clean-file scan, threat
intel). It is not an environment; results from before the rename call it
"Environment 1" / `env1` (see the main README, "Terminology").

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
| Rule generation (LLM, TI, static validation) | laptop | no |
| Rule scan (`yara -s`) | Kali, in `/dev/shm` | yes, read only |
| `POST /rules/{id}/validate?environment=kali-lab` | backend → SSH → Kali | only on Kali |

## Settings (`backend/.env`)

```
LAB_ENABLED=true                # required: with the default (false) every SSH call is refused
LAB_ACCESS=admin                # who may test in the app: admin or all
KALI_HOST=192.168.150.30
KALI_USER=smartyara
KALI_SSH_KEY=C:/Users/<you>/.ssh/smartyara_kali
LAB_SUBNET=192.168.150.0/24
ABUSECH_AUTH_KEY=...            # already there (threat intel); used for the download
# optional
DATASET_FAMILIES=LockBit,AgentTesla,RedLineStealer,Remcos,AsyncRAT,Formbook,Mirai
DATASET_MIN_RECALL=0.7
DATASET_TRAIN_MODE=clusters       # default; or k (see the final comparison)
DATASET_TRAIN_K=5                 # default 5 for clusters, 3 for k
KALI_DATASET_DIR=/opt/smartyara-dataset
TI_ENRICH=false                   # suggested family IOCs (see below)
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
8. **Evaluate.** Run `python eval/dataset/run_dataset_eval.py [--configs ...] [--repeat 3] [--train-mode clusters|k]`.
   The default is clusters: one rule per variant cluster of a 5-sample
   training pool (see the final comparison).
   - It generates every rule with the normal pipeline (threat intel, tiers,
     diversity, static validation) at temperature 0.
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
- **False-positive rate (FPR).** FPR clean = FP clean ÷ clean files
  scanned. FPR other = FP other ÷ other-family samples scanned. Both are in
  `results.csv`, `summary.md`, the stored dataset validation and the Rule
  Review dataset box.

## Honest metrics: raw vs effective recall

- **Raw** numbers count every generated rule.
- **Effective** numbers count a rule that static validation FAILs (or that
  doesn't compile) as **0 detections and 0 false positives**. The app
  refuses to approve such a rule, so it would never be deployed. A raw
  recall of 88% means nothing if the rule is blocked: in the first run,
  those 88% came from .NET boilerplate that also matched 166 clean files.
- **The same families for every row.** Every macro average (each config
  and the YARA-Forge reference) is taken over the **same** families:
  - A family without a rule counts as recall 0.
  - A family where no reference rule matched counts as 0 for the reference
    and is listed in the "Families counted as 0" column, not silently left
    out.
  - Precision is averaged only over the families where it is defined (at
    least one match), and the table shows how many (`n=`).
- **Rebuilding a summary.** `run_dataset_eval.py --from <out dir>` rebuilds
  a summary from the saved rules with a fresh scan; no new rules are
  generated. `--recheck-static` also re-runs static validation with the
  current benign corpus and threat intel (`--recheck-env1` is a deprecated
  alias).
- **Column names.** `results.csv` has `static_status`, `static_fails` and
  `static_status_before` (the recall experiment: `static`). Results saved
  before the rename have `env1_*` columns; `--from` and
  `final_comparison.py` still read them.

Corrected overall table of the final run (7 families; `train` input):

| Config | Macro recall raw | Macro recall effective (static validation at the time) | Effective after the .NET corpus + TI fix |
|---|---|---|---|
| Gemini (RAG) | 33% | 6% | 8% |
| Gemini (no RAG) | 32% | 5% | 7% |
| Ollama (RAG) | 32% | 6% | 8% |
| Template | 26% | 0% | 0% |
| Reference (all family rules) | 13% | 13% | 13% |
| Reference (best single rule) | 12% | 12% | 12% |

There is no matching reference rule for AgentTesla, Formbook or Mirai, so
the reference counts 0 for them.

## .NET assemblies in static validation's benign corpus

Static validation scans every rule against the app's benign corpus
(`BENIGN_DIR`). Its 300 files had almost no .NET assemblies, so rules built
from .NET boilerplate (`System.*` names, `CompilationRelaxationsAttribute`,
`4.0.0.0`) passed that scan but matched 166 of the 1,000 evaluation clean
files.

```
python eval/dataset/build_dataset.py --clean-hashes
python eval/make_benign_corpus.py --add-dotnet 150 --exclude-hashes eval/dataset/cache/clean_manifest.csv
python eval/dataset/build_dataset.py --push-index
```

- **`--add-dotnet`** adds 150 clean .NET assemblies (PE files with a CLR
  header) from the .NET Framework folders and the GAC. It skips any file
  whose SHA-256 is in the evaluation clean set, so the corpus and the
  1,500 evaluation clean files never overlap.
- **`--push-index`** copies the corpus to Kali's `index/windows`, so the
  strings filter uses it too. It refuses if any file is shared with the
  evaluation set.

Result: static validation now fails all 6 .NET boilerplate rules of the
stability run (AgentTesla and Formbook) in its *own* clean-file check (77–129
corpus hits; before, 0). Before, they failed only on condition strength.

## Recall experiment (`recall_experiment.py`)

The experiment covers the families whose rules pass static validation:
LockBit, RedLineStealer, Remcos and AsyncRAT.

- **Fair test set.** The first 5 samples of each family's seeded order are
  the training pool. The other 15 are **one** test set that every variant
  uses. The K=3 set is the first 3 of the pool, the same as the normal
  split.
- **Variants:**
  - `k3`: strings shared by ≥2 of 3 training samples (as in Phase 3D);
  - `k5`: strings shared by ≥2 of 5;
  - `clusters`: the 5 training samples clustered by Jaccard similarity of
    their filtered string sets (average linkage, merge at ≥0.25, at most 3
    clusters), with one rule per cluster. A test sample counts as detected
    if any cluster's main rule matches it, and any match on a clean file or
    another family counts as a false positive;
  - `report+k5` (LockBit only): the real report followed by the K=5
    strings.
- **Settings:** Gemini tiered, temperature 0.

Results (raw = effective here; every variant had 0 false positives):

| Family | k3 | k5 | clusters | report+k5 |
|---|---|---|---|---|
| LockBit | 13% | 13% | 13% (2 of 3 cluster rules blocked) | 7% |
| RedLineStealer | 0% | 0% | **33%** | – |
| Remcos | 7% | 7% | **20%** | – |
| AsyncRAT | 13% | 13% | 13% (1 cluster) | – |
| **Macro (effective)** | 8% | 8% | **20%** | – |

- **K=5 adds nothing over K=3.** The extra samples barely change which
  strings are shared by at least 2.
- **Clustering helps** when a family's samples are different variants:
  single-sample clusters cover the variants the shared strings miss. All
  of it is at 0 false positives on 1,500 clean files and 120 other-family
  samples.
- **The option:** `--train-mode clusters|k` on `build_dataset.py` and
  `run_dataset_eval.py`, or `DATASET_TRAIN_MODE`. After the final
  comparison below, **clusters is the default**.
- **A finding along the way:** `https://tox.chat/download.html` (a public
  messenger download page that many ransom notes point to) is linked by OTX
  to 9 unrelated families. It made static validation fail the LockBit rules as
  "linked to another family". Threat intel now treats an IOC linked to ≥3
  distinct families as shared infrastructure (`malicious_unattributed`),
  not as evidence for another family.

## Final like-for-like comparison (`final_comparison.py`) and the default

The comparison covers the same 4 families and the **same 15 test samples
per family** as the recall experiment.
- Gemini K=3 and Gemini clusters each ran 3 times at temperature 0. The
  strings artifacts were built once; only rule generation repeats.
- The YARA-Forge reference was re-scored on exactly those samples, both all
  family rules together and the best single rule (chosen on the training
  pool).
- Numbers are effective. Gemini cells show the mean and, when runs differ,
  the min–max. FPR clean is over 1,500 clean files and FPR other over 120
  other-family samples; both were 0.00% for every variant.

| Family (test / confirmed) | Gemini K=3 | Gemini clusters | Reference, all rules | Reference, best rule |
|---|---|---|---|---|
| LockBit (15 / 3) | 11% (7–13%); confirmed 56% | 11% (7–13%); confirmed 56% | 20%; confirmed 100% | 13%; confirmed 67% |
| RedLineStealer (15 / 0) | 0% | **33%** | 0% | 0% |
| Remcos (15 / 3) | 7%; confirmed 33% | **20%; confirmed 100%** | 20%; confirmed 100% | 20%; confirmed 100% |
| AsyncRAT (15 / 2) | 13%; confirmed 100% | 13%; confirmed 100% | 13%; confirmed 100% | 13%; confirmed 100% |
| **4-family macro** | **8% (7–8%)** | **19% (18–20%)** | **13%** | **12%** |
| Macro, label-confirmed only (3 families) | 63% | 85% | 100% (by construction) | 89% |
| False positives, all runs | 0 | 0 | 0 | 0 |

- **Precision** was 100% wherever a rule matched anything.
- **Decision rule:** clusters becomes the default only if it beats K=3 in
  **every** run with 0 false positives. Per run it scored 20% / 18% / 20%
  vs 8% / 8% / 7%, with 0 false positives, so **`DATASET_TRAIN_MODE=clusters`
  is now the default for the dataset evaluation**.
- **Pool size:** in clusters mode the split uses a 5-sample training pool
  (`DATASET_TRAIN_K`, default 5 for clusters and 3 for `k`), as in the
  comparison.
- **Normal uploads are not affected:** the app builds one rule from the
  uploaded artifact as before.
- **Clusters vs the reference:** clusters is also above the reference
  (19% vs 13%). That comes from RedLineStealer, where the reference matches
  none of the 15 test samples. On the other families the reference is equal
  or better (LockBit 20% vs 11%).
- **Re-scoring older runs:** `--from` re-scoring uses the current
  `cache/split.json`. To re-score an older K=3 run with its original 17
  test samples, run
  `build_dataset.py --split --train-mode k` first.

## FP risk: estimated vs tested

- **Before a test:** a new rule's `fp_risk` is **estimated**, from the
  string tiers and the benign-corpus scan. Rule meta and the UI show e.g.
  `low (estimated)`.
- **After a dataset or lab test of the same rule text:** it is
  recalculated from the **measured** rates and becomes **tested**
  (`fp_risk_basis`):
  - low: 0 clean-file matches over ≥1,000 clean files and 0 other-family
    matches;
  - medium: 0 clean-file matches, but fewer clean files or some
    other-family matches;
  - high: any clean-file match.
- **On export,** an approved rule's meta then says e.g. `low (tested)`.
- **After an edit,** the rule is estimated again (the test was of the old
  text).
- **The model never sets these:** `confidence` and `fp_risk` are always
  set by code. Values the model puts in its JSON are ignored, and in the
  raw-YARA mode the model's own `confidence` / `fp_risk` meta lines are
  removed.

## Optional threat-intel enrichment (`TI_ENRICH`, default off)

With `TI_ENRICH=true`, the rule's intel (Strength panel) also lists recent
ThreatFox IOCs for the target family that are **not in the artifact**,
marked "suggested, not in the artifact". They are never added to the rule;
the analyst can add one by editing.

It is off by default for two reasons:
- Feed IOCs are mostly network indicators (C2 IPs, domains, URLs) that often
  don't appear inside the file at all.
- A rule built from feed IOCs and then "verified" by the same feed would be
  circular.

MalwareBazaar is not used for suggestions, because its records are
whole-file hashes and sample names.

## In the app

**Test in Kali analysis lab** on Rule Review calls
`POST /rules/{id}/validate?environment=kali-lab[&family=...]`
(`environment=dataset` is a deprecated alias). The rule's owner or an admin
can call it. It is rate limited and audited.

- It scans the rule on Kali against the family's samples, all other
  families and the clean set, and stores the result in `rule_validations`
  (environment `kali-lab`; rows stored as `dataset` are converted on
  start-up).
- It then re-runs static validation, so the checklist row **"Tested in Environment 1: Kali analysis lab"** (id
  `kali_lab`) and the confidence use it:
  - **pass**: recall ≥ `DATASET_MIN_RECALL` and 0 false positives;
  - **warn**: not run, no samples for the family, low recall, or
    other-family matches;
  - **fail**: any clean-file match.
- A passing Kali analysis lab test counts like a passing Ubuntu SIEM test
  (Environment 2, Phase 3B) for **high** confidence. High still also needs a TI-verified IOC, 0 clean hits and at
  least 3 strong/medium strings.
- If the lab is switched off or not for this user, the endpoint returns 403.
  If Kali is unreachable, it returns 503 with a short message, and nothing
  else breaks.
