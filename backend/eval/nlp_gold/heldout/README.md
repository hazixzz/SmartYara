# Held-out check: annotate 3 texts yourself

The development gold set (`../`) was annotated by the developer while the NLP
stage was being built, so its numbers are optimistic. This folder is the
independent check: **you** annotate 3 short excerpts from real public threat
reports, and `nlp_eval.py --heldout` scores them separately. Nothing in the
code is tuned on these texts, and the script prints totals only (no list of
misses), so it stays a fair test.

## Steps (about 20–30 minutes per text)

1. **Pick an excerpt** (about 15–40 lines) from a public threat report: a
   vendor blog, a CISA advisory, a DFIR write-up. Choose ones with a mix of
   indicators, ideally some defanged (`hxxp`, `[.]`) and some "legitimate" /
   "benign" mentions. Don't take texts already used in SmartYARA.
2. **Save it** as `texts/<short_name>.txt` (UTF-8, text only), or keep the
   original report as `texts/<short_name>.pdf`: a PDF is read through the
   same isolated extraction and cleaning as an upload. Keep the wording
   exactly as published (for a PDF, annotate what the report says; check
   the extracted text with "View extracted text" if in doubt).
3. **Copy the template:** `TEMPLATE.json` → `<short_name>.json` in this
   folder. Set `artifact` to `eval/nlp_gold/heldout/texts/<short_name>.txt`
   and `source` to the report's URL.
4. **Annotate BEFORE you run anything.** Don't look at SmartYARA's output for
   the text first: read it yourself and list every indicator, following the
   policy in `../README.md`:
   - one entry per distinct indicator: `type`, `value` (refanged:
     `hxxp` → `http`, `[.]` → `.`), `context`, and `"defanged": true` if the
     text writes it defanged;
   - types: `ip_address`, `ipv6`, `domain`, `url`, `onion`, `email`, `hash`,
     `file`, `file_path`, `registry_key`, `mutex`, `guid`, `cve`,
     `attack_technique`, `api_import`, `command`;
   - you don't need to list a URL's host or a path's file name separately
     (the scorer adds them);
   - `context`: `malicious` (created / run / contacted by the attacker),
     `benign` (the text says legitimate, benign, expected, whitelisted,
     signed, false positive), `unclear` (the text doesn't say). Leave
     `context` out for CVE and ATT&CK IDs;
   - `families` / `actors`: the malware family and threat-actor names the
     text mentions.
5. **Run once you have all 3:** from `backend/`,
   `python eval/nlp_eval.py --heldout`. The "Held-out check" table at the end
   of `eval/nlp_eval/out/summary.md` is the number for your report.
6. **Don't change the code after seeing the held-out numbers.** If you find a
   bug, fix it, say so in the report and re-run on the development set; a
   re-run on the held-out set is then no longer independent.

## Copyright and privacy

Short excerpts with their source URL are fine for an FYP evaluation. If an
excerpt contains hashes of samples you hold (e.g. from the Kali dataset) or
anything you don't want in git, put the `.txt` and `.json` in `private/`
(and set `artifact` to `eval/nlp_gold/heldout/private/<name>.txt`): that
folder is git-ignored and still scored.
