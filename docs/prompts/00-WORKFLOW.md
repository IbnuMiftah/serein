# Workflow: who does what, and what YOU do next

## The four parties
| Who | Does | Does NOT do |
|---|---|---|
| **Neon** (Gemini, web chat) | Writes the security-critical Go code: passwords, login, tokens, RBAC, MFA, roles, audit rules | Run code (it only has a chat window) |
| **Flash** (Antigravity / OpenCode, has the repo) | Screens, HTTP plumbing, scripts, CI, documents | Security-critical code |
| **Claude (me)** | Writes the prompts, then **reviews**: runs your code against a real PostgreSQL, deliberately breaks it to see if the tests notice, attacks it | Write the feature code (unless a review fix is tiny) |
| **You** | Courier and operator: paste prompts, save files, run commands, send results, make decisions | |

## The loop for ONE task
1. **Open a new Neon chat.** Paste `NEON-00-context.md` (once per chat). Then paste the task prompt (for example `NEON-T1.6-passwords.md`).
2. Neon answers with `FILE:` blocks, commands, and a task report. **Save each file at the path shown** (inside `C:\dev\serein`).
3. On a new git branch (`task/T1.6-passwords`) run the commands Neon listed (`go get`, `go mod tidy`, `gofmt -l .`, `go vet ./...`, `go test ...`). If something fails to compile, paste the error back to **the same Neon chat** and let it fix it. That is a normal loop and does not need me.
4. When it compiles and its own tests pass: commit, then make a clean zip of the branch:
   ```powershell
   git add . ; git commit -m "feat(auth): password hashing and policy [T1.6]"
   git archive --format=zip -o "$HOME\Desktop\serein-T1.6.zip" HEAD
   ```
   (`git archive` includes only tracked files, so no build folders and no `.env`.)
5. **Send me:** the zip, the Neon task report (paste it), and the test output. Tell me the task ID. Nothing else is needed.
6. **I reply** with a verdict: ACCEPT, ACCEPT WITH FIXES, or REJECT, plus a numbered fix list and my evidence (tests run, sabotage results). **Paste my fix list into the same Neon chat.** It sends corrected files; you save, re-run, and send me the new zip.
7. When I say ACCEPT: merge the branch and start the next task.

## What my review always includes
1. Build, `gofmt`, `go vet`, and all tests, including the database tests, on a real PostgreSQL 18.
2. **Sabotage:** I deliberately break the code (remove a check, weaken a comparison, log a secret) and confirm a test fails. A test that cannot fail is rejected.
3. **Attack tests I write myself** (forged tokens, enumeration, races, hostile input).
4. A line-by-line read against the security checklist in the prompt and against `SPEC.md`.
5. A check that nothing protected was changed (migrations, contract, docs).

## What to do RIGHT NOW (three tracks, in parallel)
**Track A: your machine (about 15 minutes)**
1. Apply the foundation zip and the backend zip if you have not: `Expand-Archive ... -DestinationPath C:\dev -Force`, then see `docs/briefs/T1.2-T1.3-apply.md`.
2. Send me what is still outstanding for T0.2: the output of `migrate`, `dbtest`, and `curl.exe -i https://localhost:8443/healthz`, and the GitHub Actions result for your pushed branch.

**Track B: Flash**
1. Give it `docs/briefs/T0.4-fixes.md` (fix the clipped text), then after that `docs/prompts/FLASH-T1.4-httpx-and-wiring.md`.
2. When each is done: `git archive` zip + its task report + the outputs it lists, to me.

**Track C: Neon (two separate chats, started now, in parallel)**
- **Chat 1:** `NEON-00-context.md` then `NEON-T1.6-passwords.md`.
- **Chat 2:** `NEON-00-context.md` then `NEON-T1.8-tokens.md`.
- `NEON-T1.7-login.md` waits until T1.6 is accepted (it needs the password hasher).

Send me whichever finishes first. Order of arrival does not matter; I review each as it comes.

## Neon-specific tips
- If Neon's answer is cut off (long files), reply "continue from FILE: <last path>, resend only the files not yet sent".
- Do not let Neon "improve" other things. If it changes files outside the task, reject that part and tell me.
- If Neon asks questions, answer briefly or tell me and I will decide.
