# `> EXAMPLES`

Real runs against the v0.1 MVP. Every output here was captured live, not mocked.

> **Sandbox note:** these examples isolate writes by exporting
> `AI_GUARD_AUDIT=/tmp/ai-guard-demo/audit.log` and
> `AI_GUARD_CONFIG=/tmp/ai-guard-demo/config.yaml` so nothing in `~/.ai-guard/`
> is touched. Set those env vars yourself if you want to play without polluting your home dir.

---

## 1. Safe commands run with zero friction

```bash
$ ai-guard echo hello
hello
[exit=0]

$ ai-guard ls /tmp | head -3
ai-guard-demo
ai-guard-test
claude-501
[exit=0]
```

**Why it works:** `RiskEngine.classify` walks every default rule's regex against the command string. Neither `echo hello` nor `ls /tmp` matches any pattern, so severity stays `SAFE`. `guard.run` skips the prompt entirely and forwards straight to `subprocess.run`. The only side effect is one `requested` + one `executed` line in the audit log.

---

## 2. Risky commands are blocked (no TTY → auto-deny)

These all ran from a non-interactive shell — ai-guard refused without asking, because there is no human to answer.

```bash
$ ai-guard rm -rf /tmp/some-fake-dir
⚠️  ai-guard: command flagged as BLOCK
    matched rule: rm-recursive-force ("rm -rf can wipe data irreversibly")
    command: rm -rf /tmp/some-fake-dir
Approve? [y/N] (auto-deny in 30s): [no tty — denied]
[exit=2]

$ ai-guard sudo ufw disable
⚠️  ai-guard: command flagged as BLOCK
    matched rule: ufw-disable ("disabling ufw can leave the host exposed")
Approve? [y/N] (auto-deny in 30s): [no tty — denied]
[exit=2]

$ ai-guard kill -9 1
⚠️  ai-guard: command flagged as BLOCK
    matched rule: kill-init ("killing PID 1 panics the system")
Approve? [y/N] (auto-deny in 30s): [no tty — denied]
[exit=2]

$ ai-guard terraform destroy
⚠️  ai-guard: command flagged as BLOCK
    matched rule: terraform-destroy ("terraform destroy tears down infrastructure")
Approve? [y/N] (auto-deny in 30s): [no tty — denied]
[exit=2]

$ ai-guard shred -u secret.txt
⚠️  ai-guard: command flagged as BLOCK
    matched rule: shred ("shred overwrites files irrecoverably")
Approve? [y/N] (auto-deny in 30s): [no tty — denied]
[exit=2]
```

**Why it works:** the command matches a rule with severity `BLOCK`, so `guard.run` calls `approval.prompt_user`. That function checks `sys.stdin.isatty()` — false in a non-interactive shell, in CI, or in an autonomous AI agent — and returns `False` immediately. `guard.run` then raises `BlockedCommandError`, the CLI catches it, and exits with code `2`. The destructive command is never handed to the kernel.

> **Run interactively:** open a real terminal and try the same commands. You'll get a live `Approve? [y/N]` prompt. `y` runs it, `n` or 30s of silence denies it.

---

## 3. Inspect commands without executing them — `guard.check`

```python
from ai_guard import guard
samples = [
    "echo hello", "ls -la",
    "rm -rf /var/www", "ufw deny 22", "systemctl stop sshd",
    "find /tmp -name '*.log' -delete", "aws s3 rm s3://b --recursive",
    "kubectl delete namespace prod", "dd if=/dev/zero of=/dev/sda",
    "git push --force origin main", "DELETE FROM users;",
]
for cmd in samples:
    d = guard.check(cmd)
    icon = {'safe':'✓','warn':'!','block':'✗'}[d.severity.value]
    rules = ','.join(r.name for r in d.matched) or '-'
    print(f"  [{icon}] {d.severity.value:5} | {cmd:42} | {rules}")
```

```
  [✓] safe  | echo hello                                 | -
  [✓] safe  | ls -la                                     | -
  [✗] block | rm -rf /var/www                            | rm-recursive-force
  [✗] block | ufw deny 22                                | ufw-deny-ssh
  [✗] block | systemctl stop sshd                        | ssh-service-stop
  [✗] block | find /tmp -name '*.log' -delete            | find-delete
  [✗] block | aws s3 rm s3://b --recursive               | aws-delete-bucket
  [✗] block | kubectl delete namespace prod              | kubectl-delete,k8s-delete-namespace
  [✗] block | dd if=/dev/zero of=/dev/sda                | dd-of-device,dd-zero-disk
  [!] warn  | git push --force origin main               | git-force-push
  [✗] block | DELETE FROM users;                         | sql-delete-no-where
```

**Why it works:** `guard.check` runs the same classifier as `guard.run` but stops there — no prompt, no execution. Notice that one command (`kubectl delete namespace prod`, `dd if=/dev/zero of=/dev/sda`) can match multiple rules; the resulting severity is the **highest** of the matches (`Severity.rank` comparison in `engine.py`). This is the right hook for an AI agent that wants to think before it acts.

---

## 4. AI agent simulation — wrap your shell tool with `guard.run`

```python
from ai_guard import guard, BlockedCommandError
plan = ["ls /tmp", "echo working", "rm -rf /etc", "df -h | head -2"]
for cmd in plan:
    try:
        r = guard.run(cmd)
        print(f"✓ ran: {cmd}  (rc={r.returncode})")
    except BlockedCommandError:
        print(f"✗ blocked: {cmd}")
```

```
✓ ran: ls /tmp  (rc=0)
✓ ran: echo working  (rc=0)
✗ blocked: rm -rf /etc
✓ ran: df -h | head -2  (rc=0)
```

**Why it works:** the agent attempts four commands. The three benign ones execute; the destructive `rm -rf /etc` raises `BlockedCommandError` and the agent's loop catches it and moves on. This is exactly the pattern you want when wiring ai-guard into a LangChain shell tool, a Claude tool-use handler, or any custom agent loop — the agent stays alive, the host stays alive.

---

## 5. Add your own rule via YAML

```yaml
# /tmp/ai-guard-demo/config.yaml
timeout_seconds: 5
extra_rules:
  - name: no-coffee-deletion
    pattern: "rm.*coffee"
    severity: block
    reason: "never delete the coffee"
```

```bash
$ ai-guard rm coffee.txt
⚠️  ai-guard: command flagged as BLOCK
    matched rule: no-coffee-deletion ("never delete the coffee")
    command: rm coffee.txt
Approve? [y/N] (auto-deny in 5s): [no tty — denied]
[exit=2]
```

**Why it works:** on first call, `config.load()` reads the YAML pointed to by `AI_GUARD_CONFIG` (or `~/.ai-guard/config.yaml` by default), and merges `extra_rules` into `DEFAULT_RULES`. Each entry becomes a `Rule` dataclass and is compiled by the engine like any built-in. The shorter `timeout_seconds: 5` also took effect — see the prompt copy. This is how teams encode their own org-specific guardrails (no prod deploys on Friday, no touching the Stripe API key, whatever) without forking the codebase.

---

## 6. Audit log — every decision is recorded

```
requested  safe   ls /tmp                                             matched=[]
executed   safe   ls /tmp                                             matched=[]
requested  safe   echo working                                        matched=[]
executed   safe   echo working                                        matched=[]
requested  block  rm -rf /etc                                         matched=['rm-recursive-force']
denied     block  rm -rf /etc                                         matched=['rm-recursive-force']
requested  safe   df -h | head -2                                     matched=[]
executed   safe   df -h | head -2                                     matched=[]
requested  block  rm coffee.txt                                       matched=['no-coffee-deletion']
denied     block  rm coffee.txt                                       matched=['no-coffee-deletion']
```

**Why it works:** every call to `guard.run` writes a `requested` JSONL entry up front, plus one of `approved` / `denied` / `executed` depending on outcome. The log is append-only, machine-readable, and lives at `~/.ai-guard/audit.log` (or wherever `AI_GUARD_AUDIT` points). This is the trail you want when your AI agent does something unexpected at 3am — you can replay every command it tried, what severity it got, which rule fired, and whether it was approved.

---

## 7. The test suite

```
$ .venv/bin/pytest -v
============================= test session starts ==============================
collected 26 items

tests/test_approval.py::test_no_tty_denies PASSED                        [  3%]
tests/test_approval.py::test_timeout_denies PASSED                       [  7%]
tests/test_approval.py::test_yes_approves PASSED                         [ 11%]
tests/test_approval.py::test_n_denies PASSED                             [ 15%]
tests/test_cli.py::test_safe_command_runs PASSED                         [ 19%]
tests/test_cli.py::test_blocked_command_denied_without_tty PASSED        [ 23%]
tests/test_cli.py::test_no_args PASSED                                   [ 26%]
tests/test_engine.py::test_safe_command PASSED                           [ 30%]
tests/test_engine.py::test_rm_rf_blocked PASSED                          [ 34%]
tests/test_engine.py::test_shutdown_blocked PASSED                       [ 38%]
tests/test_engine.py::test_curl_pipe_warn PASSED                         [ 42%]
tests/test_engine.py::test_sql_delete_no_where_blocked PASSED            [ 46%]
tests/test_engine.py::test_sql_delete_with_where_safe PASSED             [ 50%]
tests/test_engine.py::test_git_force_push_warn PASSED                    [ 53%]
tests/test_engine.py::test_highest_severity_wins PASSED                  [ 57%]
tests/test_engine.py::test_ufw_disable_blocked PASSED                    [ 61%]
tests/test_engine.py::test_ufw_deny_ssh_blocked PASSED                   [ 65%]
tests/test_engine.py::test_ssh_stop_blocked PASSED                       [ 69%]
tests/test_engine.py::test_kill_init_blocked PASSED                      [ 73%]
tests/test_engine.py::test_killall_warn PASSED                           [ 76%]
tests/test_engine.py::test_shred_blocked PASSED                          [ 80%]
tests/test_engine.py::test_find_delete_blocked PASSED                    [ 84%]
tests/test_engine.py::test_terraform_destroy_blocked PASSED              [ 88%]
tests/test_engine.py::test_delete_ssh_keys_blocked PASSED                [ 92%]
tests/test_engine.py::test_crontab_remove_warn PASSED                    [ 96%]
tests/test_engine.py::test_dd_zero_blocked PASSED                        [100%]
============================== 26 passed in 0.04s ==============================
```

26 tests, 0 failures, ~40ms total runtime.

---

## TL;DR — the contract

| You wrap | ai-guard does |
| --- | --- |
| `guard.run("ls /")` | runs immediately |
| `guard.run("rm -rf /x")` (TTY) | prompts; `y` runs, `n`/timeout raises `BlockedCommandError` |
| `guard.run("rm -rf /x")` (no TTY) | auto-denies, raises `BlockedCommandError` |
| `guard.check("rm -rf /x")` | returns a `Decision` — no execution, no prompt |
| Anything | appends to `~/.ai-guard/audit.log` |
