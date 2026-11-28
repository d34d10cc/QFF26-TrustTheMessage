## Team and challenge

**Team name:** `kvantno kidanje`

**Members and contributions:**
- `Mateja Milošević` — Multi-machine support, Vercel deployment, benchmarks and evidence, theory support
- `Nikola Barišić` — Gradio UI, Shor's algorithm, presentation
- `Ilija Mladenović` — ML-DSA visualization, polish, theory support
- `Đorđe Jovanović` — Theory support and testing

**Contact:** `https://github.com/barkeGas/quantumhackathon`

**Chosen challenge:** Trust the Message

## Purpose

Announcements sent to students can be altered in transit, and a signature is only useful if the recipient can check it against a trusted key. This project demonstrates ML-DSA-44, a post-quantum signature scheme, in a professor → attacker → student scenario. It shows that tampering is detected cryptographically rather than by comparing against a stored copy.

## How to run

Access the application at https://quantumhackathon.vercel.app/

**Environment and dependencies:** Python 3.12. Install with `pip install -r requirements.txt` (Gradio, pqcrypto, FastAPI). The evidence notebook additionally needs Jupyter and matplotlib.

**Notebook/file to open:** `experiments/crypto_analysis.ipynb` for the measured evidence, or `main.py` to run the application.

**Steps and example input:**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```
Open the local URL, type any announcement in the professor tab and sign it. In the attacker tab, add the fake link and forward it. In the student tab, verify — the modified version is rejected and its content is not shown. Restore the original in the attacker tab, forward and verify again — it is accepted.

For separate machines:
```powershell
python main.py --remote --role professor
python main.py --remote --role attacker
python main.py --remote --role student
```
Point `ATTACKER_INBOX_URL` and `STUDENT_INBOX_URL` at two webhook.site tokens (or pass `--attacker-inbox` / `--student-inbox`).

Optional hot reload: `python main.py --reload`.

**Required assets:** none beyond the repository. `keys_data.py` contains the demo professor key; remote mode needs two webhook.site tokens.

## What we implemented

**What we changed from the supplied starter:** We reused the cryptographic functions as given. We created a visual GUI to better demonstrate the educational point. We split a single page into three role tabs, and added a multi-machine mode that relays signed envelopes through webhook.site with one role per machine. The student verifies against a pinned professor key, and the remote flow keeps no server-side session state. We also added a 50-trial crypto benchmark and a Jupyter notebook that visualises it.

**Quantum/security connection:** ML-DSA-44 is the NIST FIPS 204 post-quantum signature scheme (CRYSTALS-Dilithium). Signing binds the exact message to the professor's private key; verification with the pinned public key rejects edits, wrong keys and corrupted signatures. This matters because RSA and ECDSA signatures are vulnerable to quantum attacks, while the demo keeps the interaction practical.

**What is simulated or fictional:** The interception is mocked — the attacker is a role in the same application, not a real network man-in-the-middle. The fake link is fictional and never fetched, the demo keys are pre-generated and committed, and the webhook.site inboxes are public demo relays rather than a private channel.

## Evidence

| Case | Expected behavior | Observed result | Interpretation |
|---|---|---|---|
| Core | The professor signs an announcement; the student verifies the unchanged message with the pinned professor key. | Accepted in the browser and in all 50 benchmark trials; key and signature sizes match ML-DSA-44 (1,312 / 2,420 bytes). | The signing and verification round-trip works with the app's own crypto helpers. |
| Changed input | The attacker appends the fake link but keeps the original signature; the student verifies. | Rejected, with no message content shown. Restoring the original text and forwarding again is accepted. | The signature covers the text, so any edit invalidates it. |
| Failure or comparison | Verify with a different public key or a corrupted signature. | Rejected in all 50 trials; median signing ≈ 0.6 ms, median verification ≈ 0.2 ms. | Verification binds the message to the exact key and signature, and ML-DSA-44 is fast enough for an interactive demo. |

## Sources and assistance

**Libraries, reused code, assets and source links:** `pqcrypto` (ML-DSA-44) and the underlying PQClean implementation; Gradio; FastAPI; webhook.site's token API; pandas, matplotlib and Jupyter for the analysis. NIST FIPS 204 defines ML-DSA.

**LLM assistance:** Yes — used for implementation, testing and generating the analysis notebook.

## Limitations and reflection

**One limitation:** The primary limitation is that the interception is mocked: the attacker is a role in the same app, not a real network man-in-the-middle. The demo also uses public demo inboxes and committed demo keys rather than production key management.

**One thing learned:** A valid signature proves who signed what, not that the content is safe, and the recipient must re-verify after any edit.

**One next step:** Put a real proxy such as mitmproxy between the professor and the student so the tampering happens on the wire, and add key distribution or rotation to replace the committed demo key.~~~~