# Threatix AI — One-Click GitHub Publishing Guide

**Target Repository:** [https://github.com/RupanjanDutta2006/Threatix-AI](https://github.com/RupanjanDutta2006/Threatix-AI)  
**Target Branch:** `main`  
**Launcher:** `PUBLISH_TO_GITHUB.bat` -> `scripts/publish_to_github.ps1`

---

## 1. How the Publisher Works

`PUBLISH_TO_GITHUB.bat` launches `scripts/publish_to_github.ps1`, which runs an 8-stage safety pipeline before modifying or uploading anything:

1. **Git & Directory Validation:** Confirms `git` is installed and validates core project files (`backend/app/main.py`, `frontend/package.json`, `README.md`, `LICENSE`, `.gitignore`).
2. **Branch, Remote & Identity Audit:** Checks that no wrong remote `origin` or mismatched branch exists, and verifies `git config user.name` and `user.email`.
3. **Remote Reachability Check:** Queries `https://github.com/RupanjanDutta2006/Threatix-AI.git` via `git ls-remote` without modifying files.
4. **`.gitignore` Evaluation:** Lists every candidate upload file and every excluded folder/file using Git's actual exclusion rules (`node_modules/`, `.venv/`, `*.db`, `.env*`, etc.).
5. **Secret & Sensitive-File Scan:** Blocks `.env*` secrets, private key files (`.key`, `.pem`, `.p12`, `.pfx`), database files, and high-entropy secret patterns (`sk-`, `gsk_`, `AIza`, `ghp_`, PEM blocks) before any commit.
6. **File Size Verification:** Blocks files `>= 100 MB` (GitHub hard limit) and warns on files `>= 50 MB`.
7. **Full File Preview & Commit Selection:** Prints the complete list of files to be uploaded, excluded paths, and proposed commit message (`feat: publish Threatix AI project source` for initial upload).
8. **Explicit Confirmation -> Commit -> Safe Sync -> Push -> Verify:** Requires typing exact `YES`. Never uses `git push --force`, `git reset --hard`, `git clean -fd`, or `--amend`. If `origin/main` has an existing initial commit (`LICENSE`), merges safely via `--allow-unrelated-histories --no-edit` and aborts cleanly if any conflict occurs.

---

## 2. How to Run It

### Dry-Run / Preflight Preview (Safe, Zero Changes)
From Command Prompt or PowerShell in the project root:
```bat
PUBLISH_TO_GITHUB.bat --dry-run
```
Runs all audits, scans for secrets, checks file sizes, and prints the exact file list without initializing `.git`, committing, or pushing.

### One-Click Publish
1. Open `D:\Url checker\CyberShield-AI-Scam-Analyzer-Module-main\CyberShield-AI-Scam-Analyzer-Module-main` in Windows File Explorer.
2. Double-click **`PUBLISH_TO_GITHUB.bat`**.
3. Review the file list, excluded summary, and commit message.
4. Type **`YES`** when prompted to commit and push to `origin/main`.

---

## 3. GitHub Authentication & Git Identity Requirements

Before your first push, ensure both Git identity and GitHub credentials are configured on Windows:

1. **Configure Git Author Identity (once):**
   ```bash
   git config --global user.name "Rupanjan Dutta"
   git config --global user.email "your-github-email@example.com"
   ```
2. **Authenticate to GitHub:**
   - Git for Windows includes **Git Credential Manager (GCM)**. On first `git push` (or `git ls-remote`), sign in via the browser prompt or provide a GitHub Personal Access Token (Fine-grained PAT with `Contents: Read and Write` for `RupanjanDutta2006/Threatix-AI`).
   - Do **not** embed a PAT inside the remote URL or any `.bat`/`.ps1` file.

---

## 4. What Files Are Excluded vs. Kept

| Excluded (Never Uploaded) | Kept (Published to GitHub) |
|---|---|
| `.env`, `.env.local`, `.env.production`, `.env.*.local`, `API.env` | `.env.example`, `backend/.env.example`, `blockchain/.env.example` |
| `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.crt` | `README.md`, `LICENSE`, `.gitignore` |
| `.venv/`, `venv/`, `env/`, `__pycache__/`, `.pytest_cache/`, `.mypy_cache/` | `backend/app/**`, `backend/threat_intel/**`, `backend/tests/**`, `requirements*.txt` |
| `node_modules/`, `dist/`, `dist-ssr/`, `build/`, `coverage/`, `.vercel/` | `frontend/src/**`, `package.json`, `package-lock.json`, `vite.config.ts` |
| `*.db`, `*.sqlite*`, `cybershield*.db`, `.cybershield_pids.json`, `*.log`, `*.tmp` | `blockchain/contracts/**`, `hardhat.config.js`, `scripts/**`, `docs/**` |

---

## 5. Publishing Future Updates

After the initial publish:
1. Double-click **`PUBLISH_TO_GITHUB.bat`** again (or run `PUBLISH_TO_GITHUB.bat -CommitMessage "fix: describe change"`).
2. If no files changed and local `main` matches `origin/main`, the script reports that no new commit is needed and exits cleanly.
3. Otherwise, press Enter to accept `chore: update Threatix AI project` or type a custom commit message, then confirm with **`YES`**.

---

## 6. Resolving Common Git Errors

- **Error: `Git author identity is missing`**  
  Run `git config --global user.name "..."` and `git config --global user.email "..."`.
- **Error: `Authentication failed` / `403` during `git ls-remote` or `git push`**  
  Sign in cleanly via Git Credential Manager or refresh your Windows Credential Manager GitHub token (`cmdkey /list` or Credential Manager GUI).
- **Error: `Merge conflict detected against remote origin/main`**  
  The script automatically aborts the merge without losing local edits. Pull/inspect differences manually (`git fetch origin main`, `git diff main origin/main`), resolve conflicts cleanly, commit, and re-run `PUBLISH_TO_GITHUB.bat`.
- **Error: `Remote 'origin' points to ...`**  
  Your folder already has a different remote configured. In `--dry-run`, the script stops safely; in interactive mode, it displays both URLs and requires explicit `UPDATE_ORIGIN` confirmation before modifying `origin`.
- **Interrupted / Partial Initialization (`.git` exists with no `origin` or `0` commits):**  
  Re-run **`PUBLISH_TO_GITHUB.bat`**. The publisher detects missing `origin`, adds and verifies `https://github.com/RupanjanDutta2006/Threatix-AI.git`, stages/commits cleanly if uncommitted, merges remote `origin/main` (`LICENSE`) non-destructively, and pushes.

---

## 7. Verifying Successful Uploads

After the script reports **`PUBLISH SUCCESSFUL`** and prints matching local and remote SHA hashes:
1. Open [https://github.com/RupanjanDutta2006/Threatix-AI](https://github.com/RupanjanDutta2006/Threatix-AI) in your browser.
2. Confirm `README.md` renders cleanly on the landing page, `LICENSE` is intact, and `.env`, `node_modules`, and `*.db` files are **not** present on GitHub.
