# How to Run and Use This Project (Windows PowerShell)

Project folder: `C:\Users\chakr\Password_Policy_Compiler\ON_PROJECT`

## 1. Before You Start
- **Docker Desktop** running (Linux containers): check `docker --version` and `docker info --format '{{.ServerVersion}}'`
- **Git**: check `git --version`
- **Browser**: Chrome or Edge (supports WebAuthn passkeys)
- **Optional (only for running tests or `promote-admin.mjs` on host)**: Node.js + pnpm (`node --version`, `pnpm --version`), Python (`python --version`), MinGW `g++` (`g++ --version`)

## 2. First-Time Start (takes ~2-4 minutes)
```powershell
cd C:\Users\chakr\Password_Policy_Compiler\ON_PROJECT
.\scripts\demo.ps1
```
- If PowerShell blocks script execution, run once: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` (or bypass for one run: `powershell -ExecutionPolicy Bypass -File .\scripts\demo.ps1`).
- `demo.ps1` auto-creates gitignored `.env.local` (if missing), builds `passkey-auth:latest` and `passkey-compiler-workspace:latest`, starts `docker-compose.local.yml`, and waits for 4/4 healthy.
- Success looks like:
  - `[demo] Stack ready (4/4 healthy).`
  - `[demo] Passkey Sign-In / Registration : https://app.localtest.me/register`
  - `[demo] Compiler Studio Workspace      : https://app.localtest.me/compiler`

## 3. Open the App & Register a Passkey
- **URLs**: Register `https://app.localtest.me/register` | Sign in `https://app.localtest.me/signin` | Account `https://app.localtest.me/account` | Compiler `https://app.localtest.me/compiler`
- **Certificate warning**: Caddy uses a local self-signed cert (`tls internal`). Click **Advanced -> Proceed to app.localtest.me (unsafe)** once.
- **Register & Sign In**: Enter email and display name on `/register`, approve the Windows Hello / PIN / security-key prompt to land on `/account`, then open `/compiler`.
- **If passkey prompt fails**: Ensure Windows PIN / Windows Hello is enabled, avoid InPrivate/Incognito windows, always use `https://app.localtest.me` (never `http://` or `localhost`), or use Chrome DevTools -> **WebAuthn -> Enable virtual authenticator environment**.

## 4. Daily Use
- **Start again later (fast, ~10-15s)**: `.\scripts\demo.ps1 -NoBuild` (or `docker compose -f docker-compose.local.yml --env-file .env.local up -d`)
- **Stop (keeps all database data)**: `docker compose -f docker-compose.local.yml --env-file .env.local down`
- **Check 4/4 healthy**: `docker ps --format "table {{.Names}}\t{{.Status}}"` (look for `(healthy)` on `ppc-local-postgres`, `ppc-local-passkey-auth`, `ppc-local-compiler-workspace`, `ppc-local-caddy`)
- **View logs**: `docker compose -f docker-compose.local.yml --env-file .env.local logs -f --tail=50`

## 5. Make Your Account Admin
Register your passkey first on `/register` (e.g. `you@example.com`), then run (requires Node.js):
```powershell
node scripts/promote-admin.mjs --docker you@example.com
```
Refresh `/compiler` or open `https://app.localtest.me/compiler/admin` (`--role user` switches back).

## 6. 5-Minute Demo Click Path
1. `/register` -> create passkey -> verify `/account` -> open `https://app.localtest.me/compiler`.
2. **Compiler** tab -> keep default DSL 2.0 sample -> click **Compile policy** (`COMPILED` verdict + validator download).
3. **Logs** tab -> inspect **Telemetry/Diagnostics**, **Tokens**, **AST**, **IR**, **Automata** (lazy-loaded), **Generated Code** (copy), **Security** (Gate 1 & Gate 2), **Blocklist & Bloom**, and **Test Results** (`curated` 72/72 vs `stress` 71/100).
4. **Password Test** tab -> test a strong password (`ACCEPT`) and `short` (`REJECT`; input masked and cleared after submit).
5. **Attack Simulator** tab -> click **Simulate Attacks** (`28` cases: `TP=18, TN=10`).
6. **Benchmark** tab -> run the 55-scenario job (`45 passed / 0 failed / 10 skipped`).
7. **Run History** -> click **Open** on an older run or **Delete** to remove it.

## 7. Run Tests & Full-Stack E2E (from project root)
- Auth-session TS (10 tests): `pnpm --dir packages/auth-session run test`
- Passkey-auth TS (32 tests): `pnpm --dir apps/passkey-auth run test`
- Compiler-workspace TS (31 tests): `pnpm --dir apps/compiler-workspace run test`
- Python resilient suite (14 tests): `python -m unittest tests/test_resilient.py -v`
- C++ build + 12 security cases + 28 attacks:
  ```powershell
  $cpp = Get-ChildItem src/*.cpp | Where-Object { $_.Name -ne 'main.cpp' } | ForEach-Object { $_.FullName }
  g++ -std=c++14 -O2 -I src src/*.cpp -o policy_compiler.exe
  g++ -std=c++14 -O2 -I src @cpp tests/test_security_cases.cpp -o $env:TEMP\test_security_cases.exe
  & $env:TEMP\test_security_cases.exe; .\policy_compiler.exe --simulate-attacks
  ```
- Full-stack Playwright passkey E2E (stack must be 4/4 healthy + `pnpm install` done + Chrome installed):
  `pnpm --dir apps/compiler-workspace run test:e2e:fullstack`

## 8. Troubleshooting & Reset
| Problem | Fix |
| :--- | :--- |
| **Port 80 or 443 in use** | Run `Get-NetTCPConnection -LocalPort 80,443 -State Listen` to find the PID, stop conflicting IIS/proxy/app, then re-run `.\scripts\demo.ps1 -NoBuild`. |
| **Docker not running** | Start Docker Desktop (Linux containers mode) and wait until `docker info` succeeds without error. |
| **Containers unhealthy** | Check `docker compose -f docker-compose.local.yml --env-file .env.local logs --tail=50`; if `.env.local` was edited/corrupted, delete `.env.local` and re-run `.\scripts\demo.ps1`. |
| **Passkey not working** | Enable Windows Hello/PIN in Windows Settings, use a normal (non-Incognito) window at `https://app.localtest.me`, or enable Chrome DevTools WebAuthn virtual authenticator. |
| **`localtest.me` not opening** | Test `Resolve-DnsName app.localtest.me`. If DNS is offline/blocked, add `127.0.0.1 app.localtest.me` to `C:\Windows\System32\drivers\etc\hosts` as Administrator. |
| **Reset everything** | Run `docker compose -f docker-compose.local.yml --env-file .env.local down -v`. **Deletes volumes** `local_postgres_data`, `local_compiler_artifacts`, `local_caddy_data`, `local_caddy_config` (all passkeys, sessions, roles, saved policies, runs, artifacts, and audit logs). Delete `.env.local` too if resetting secrets. |
