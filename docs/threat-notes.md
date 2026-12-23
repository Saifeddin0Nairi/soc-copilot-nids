# Threat notes

An attack detector is itself a target. These notes list what could go wrong with it, what this repository does about it, and what is still open.

![Four gates of a canal lock, each one a check before a file is trusted](images/four_gates.png)

## Covered

| Threat | What the attacker gains | Control | Proof |
|---|---|---|---|
| A model or data file is replaced | A blind detector, or code running on the analyst's machine | Every file is compared with its SHA-256 before it is opened (`cascade.verified`) | `test_changed_model_is_refused_before_loading` |
| The file and the list of hashes are replaced together | The same, without a warning | The digest of the list is written in the code (`MANIFEST_SHA256` in `cascade.py`) | `test_attacker_who_also_updates_the_manifest_is_refused` |
| An extra file is slipped in | A way around the list | A file that is not in the list is refused | `test_file_missing_from_the_manifest_is_refused` |
| A data file carries code | Commands run when the file is opened | The scaler is plain JSON instead of [pickle](https://docs.python.org/3/library/pickle.html) | No pickle file in the repository |
| A Keras model carries code | The same | Models open with `safe_mode=True`, on Keras 3.13.2, released after the fixes for [CVE-2025-1550](https://osv.dev/vulnerability/CVE-2025-1550) and [CVE-2025-8747](https://osv.dev/vulnerability/GHSA-c9rc-mg46-23w3) | Version pinned in `requirements.txt` |
| A broken or hostile CSV is uploaded | A crash or a wrong verdict | 70 expected columns, numbers only, at most 100,000 rows and 10 MB | `test_bad_uploads_are_rejected`, six cases |

After changing any model, metric or report file, run `python scripts/build_manifest.py`. It rebuilds the list and pins its new digest.

## Still open

- **No login.** The dashboard was built for one analyst, so it only listens on `127.0.0.1`. Put it behind a reverse proxy with authentication before sharing it.
- **Checked, then opened.** A file is hashed first and loaded a moment later. Someone who can write to the folder between the two could still win, so keep the model folder read-only.
- **The code is the root of trust.** Whoever can edit `cascade.py` can also edit the pinned digest. Signed commits or a signed release would close this.
- **Evasion was not tested.** An attacker who knows the 70 measurements could slow down or change port to look harmless. Both networks rely on the destination port, which makes this realistic.
