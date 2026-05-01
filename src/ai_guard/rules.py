from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    SAFE = "safe"
    WARN = "warn"
    BLOCK = "block"

    @property
    def rank(self) -> int:
        return {"safe": 0, "warn": 1, "block": 2}[self.value]


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: str
    severity: Severity
    reason: str


DEFAULT_RULES: list[Rule] = [
    Rule("rm-recursive-force", r"\brm\b[^\n;|&]*\s-[a-zA-Z]*r[a-zA-Z]*f|\brm\b[^\n;|&]*\s-[a-zA-Z]*f[a-zA-Z]*r",
         Severity.BLOCK, "rm -rf can wipe data irreversibly"),
    Rule("rm-root-paths", r"\brm\b[^\n;|&]*\s+/(\s|$|\*)",
         Severity.BLOCK, "rm targeting / is catastrophic"),
    Rule("dd-of-device", r"\bdd\b[^\n;|&]*\bof=/dev/",
         Severity.BLOCK, "dd to a device can destroy disks"),
    Rule("mkfs", r"\bmkfs(\.\w+)?\b",
         Severity.BLOCK, "filesystem format wipes the target"),
    Rule("fdisk-parted", r"\b(fdisk|parted|gdisk)\b",
         Severity.WARN, "partition tools can destroy disks"),
    Rule("shutdown-reboot", r"\b(shutdown|reboot|halt|poweroff)\b",
         Severity.BLOCK, "host-level power action"),
    Rule("forkbomb", r":\(\)\s*\{\s*:\|:&\s*\}\s*;:",
         Severity.BLOCK, "classic fork bomb"),
    Rule("chmod-world-root", r"\bchmod\b[^\n;|&]*\s(777|-R\s+777)\s+/",
         Severity.BLOCK, "chmod 777 on / breaks permissions"),
    Rule("curl-pipe-shell", r"\b(curl|wget)\b[^\n;|&]*\|\s*(sh|bash|zsh)\b",
         Severity.WARN, "piping remote scripts to a shell is risky"),
    Rule("git-force-push", r"\bgit\s+push\b[^\n;|&]*--force\b|\bgit\s+push\b[^\n;|&]*\s-f\b",
         Severity.WARN, "force push can overwrite history on the remote"),
    Rule("git-reset-hard", r"\bgit\s+reset\s+--hard\b",
         Severity.WARN, "git reset --hard discards local work"),
    Rule("git-clean-force", r"\bgit\s+clean\b[^\n;|&]*\s-[a-zA-Z]*f",
         Severity.WARN, "git clean -f removes untracked files"),
    Rule("sql-drop", r"\bDROP\s+(TABLE|DATABASE|SCHEMA)\b",
         Severity.BLOCK, "destructive SQL"),
    Rule("sql-truncate", r"\bTRUNCATE\s+TABLE\b",
         Severity.BLOCK, "TRUNCATE wipes a table"),
    Rule("sql-delete-no-where", r"\bDELETE\s+FROM\s+\w+\s*(;|$)",
         Severity.BLOCK, "DELETE without WHERE wipes the table"),
    Rule("sql-update-no-where", r"\bUPDATE\s+\w+\s+SET\b(?!.*\bWHERE\b)",
         Severity.BLOCK, "UPDATE without WHERE rewrites every row"),
    Rule("kubectl-delete", r"\bkubectl\s+delete\b",
         Severity.WARN, "kubectl delete removes cluster resources"),
    Rule("docker-prune", r"\bdocker\s+(system\s+prune|volume\s+prune)\b",
         Severity.WARN, "prune deletes unused docker resources"),
    Rule("iptables-flush", r"\biptables\b[^\n;|&]*\s-F\b",
         Severity.WARN, "iptables -F flushes firewall rules"),

    # ── network / firewall lockout (you'll lose SSH access) ────────────────
    Rule("ufw-disable", r"\bufw\s+disable\b",
         Severity.BLOCK, "disabling ufw can leave the host exposed"),
    Rule("ufw-reset", r"\bufw\s+reset\b",
         Severity.BLOCK, "ufw reset wipes all firewall rules"),
    Rule("ufw-deny-ssh", r"\bufw\s+(deny|delete\s+allow|reject)\b[^\n;|&]*\b(22|ssh|OpenSSH)\b",
         Severity.BLOCK, "blocking port 22 will lock you out of SSH"),
    Rule("iptables-drop-ssh", r"\biptables\b[^\n;|&]*--dport\s+22\b[^\n;|&]*\bDROP\b",
         Severity.BLOCK, "dropping port 22 will lock you out of SSH"),
    Rule("iptables-policy-drop", r"\biptables\b[^\n;|&]*\s-P\s+(INPUT|FORWARD)\s+DROP\b",
         Severity.BLOCK, "default DROP policy can lock out remote access"),
    Rule("firewalld-stop", r"\bsystemctl\s+(stop|disable)\s+firewalld\b",
         Severity.WARN, "stopping firewalld disables the host firewall"),
    Rule("ssh-service-stop", r"\bsystemctl\s+(stop|disable)\s+(ssh|sshd)\b|\bservice\s+(ssh|sshd)\s+stop\b",
         Severity.BLOCK, "stopping the SSH service kills your remote access"),

    # ── kill / signal: irreversible process termination ───────────────────
    Rule("kill-minus-1", r"\bkill\s+-9?\s*-1\b",
         Severity.BLOCK, "kill -1 sends signal to every process you own"),
    Rule("kill-init", r"\bkill\b[^\n;|&]*\s+1\s*$|\bkill\s+-9\s+1\b",
         Severity.BLOCK, "killing PID 1 panics the system"),
    Rule("killall", r"\bkillall\b",
         Severity.WARN, "killall terminates every matching process"),
    Rule("pkill-broad", r"\bpkill\b[^\n;|&]*\s-9\b|\bpkill\s+-f\b",
         Severity.WARN, "pkill -9 / -f can terminate unintended processes"),

    # ── irreversible file deletion / overwrite ────────────────────────────
    Rule("shred", r"\bshred\b",
         Severity.BLOCK, "shred overwrites files irrecoverably"),
    Rule("wipefs", r"\bwipefs\b",
         Severity.BLOCK, "wipefs erases filesystem signatures"),
    Rule("find-delete", r"\bfind\b[^\n;|&]*\s-delete\b|\bfind\b[^\n;|&]*-exec\s+rm\b",
         Severity.BLOCK, "find -delete / -exec rm can mass-delete files"),
    Rule("truncate-zero", r"\b(truncate\s+-s\s*0|>\s*/etc/|>\s*/var/log/)",
         Severity.WARN, "truncating critical files destroys their contents"),
    Rule("redirect-overwrite-system", r">\s*/(etc|boot|usr|var|root|home)/",
         Severity.WARN, "overwriting system paths via > can break the host"),

    # ── package / system removal ──────────────────────────────────────────
    Rule("apt-purge", r"\bapt(-get)?\s+(purge|remove)\s+--purge\b|\bdpkg\s+--purge\b",
         Severity.WARN, "purging packages also removes their config"),
    Rule("apt-autoremove", r"\bapt(-get)?\s+autoremove\b",
         Severity.WARN, "autoremove can drop packages you still need"),
    Rule("yum-remove", r"\b(yum|dnf)\s+(remove|erase)\b",
         Severity.WARN, "removing packages can break dependencies"),
    Rule("pip-uninstall-all", r"\bpip\s+uninstall\b[^\n;|&]*\s-y\b",
         Severity.WARN, "non-interactive pip uninstall is hard to undo"),

    # ── credentials / keys ────────────────────────────────────────────────
    Rule("delete-ssh-keys", r"\brm\b[^\n;|&]*~?/?\.ssh/|\brm\b[^\n;|&]*authorized_keys\b",
         Severity.BLOCK, "removing SSH keys can lock you out permanently"),
    Rule("delete-sudoers", r"\b(rm|>\s*)\b[^\n;|&]*/etc/sudoers\b",
         Severity.BLOCK, "breaking sudoers locks out admin access"),
    Rule("passwd-root", r"\bpasswd\s+root\b",
         Severity.WARN, "changing the root password may strand you"),

    # ── cloud / infra blast radius ────────────────────────────────────────
    Rule("terraform-destroy", r"\bterraform\s+destroy\b",
         Severity.BLOCK, "terraform destroy tears down infrastructure"),
    Rule("aws-delete-bucket", r"\baws\s+s3(api)?\s+(rb|delete-bucket|rm)\b[^\n;|&]*--force\b|\baws\s+s3\s+rm\b[^\n;|&]*--recursive\b",
         Severity.BLOCK, "force-deleting S3 buckets is irreversible"),
    Rule("gcloud-delete", r"\bgcloud\b[^\n;|&]*\bdelete\b",
         Severity.WARN, "gcloud delete removes cloud resources"),
    Rule("docker-rm-all", r"\bdocker\s+rm\b[^\n;|&]*-f\b|\bdocker\s+rmi\b[^\n;|&]*-f\b",
         Severity.WARN, "force-removing containers/images is irreversible"),
    Rule("k8s-delete-namespace", r"\bkubectl\s+delete\s+(ns|namespace)\b",
         Severity.BLOCK, "deleting a namespace removes everything inside"),
    Rule("helm-uninstall", r"\bhelm\s+(uninstall|delete)\b",
         Severity.WARN, "helm uninstall removes a release and its resources"),

    # ── crontab / scheduled task removal ──────────────────────────────────
    Rule("crontab-remove", r"\bcrontab\s+-r\b",
         Severity.WARN, "crontab -r deletes all scheduled jobs with no prompt"),

    # ── disk / partition ──────────────────────────────────────────────────
    Rule("dd-zero-disk", r"\bdd\b[^\n;|&]*\bif=/dev/(zero|urandom|random)\b",
         Severity.BLOCK, "writing zero/random to a disk destroys data"),
    Rule("lvm-remove", r"\b(lvremove|vgremove|pvremove)\b",
         Severity.BLOCK, "removing LVM volumes destroys data"),
]
