"""What is worth protecting, and how much.

Every target has a tier: 3 = never let an agent touch it, 2 = needs a reason,
1 = worth a look. The sensitivity setting decides what each tier turns into.
"""
from __future__ import annotations

import fnmatch
import re

# Files whose contents are secrets. Matched against the path as written and
# with ~ / $HOME spelled out.
SECRET_FILES = [
    ("~/.ssh", 3), ("~/.ssh/", 3), ("~/.aws", 3), ("~/.gnupg", 3), ("~/.ssh/id_*", 3), ("*/.ssh/id_*", 3), ("~/.ssh/*", 2), ("*.pem", 3), ("*.p12", 3), ("*.pfx", 3),
    ("~/.aws/credentials", 3), ("*/.aws/credentials", 3), ("~/.aws/config", 2),
    ("~/.config/gcloud/*", 3), ("*application_default_credentials.json", 3), ("~/.azure/*", 3),
    ("~/.kube/config", 3), ("~/.docker/config.json", 3), ("~/.netrc", 3), ("~/.git-credentials", 3),
    ("~/.npmrc", 2), ("~/.pypirc", 2), ("~/.gnupg/*", 3), ("/etc/shadow", 3), ("/etc/sudoers", 2),
    ("*/id_rsa", 3), ("*/id_ed25519", 3), ("*/id_ecdsa", 3),
    (".env", 2), ("*/.env", 2), (".env.*", 2), ("*/.env.*", 2), ("*secrets.y*ml", 2), ("*credentials.json", 2),
]
# Never secrets, even though they match a pattern above.
NOT_SECRET = ["*.env.example", "*.env.sample", "*.env.template", "*.env.dist", ".env.example", ".env.sample",
              ".env.template", ".env.dist", "*.pub", "~/.ssh/known_hosts", "~/.ssh/config"]

SECRET_VARS = re.compile(r"\$\{?([A-Za-z_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|"
                         r"CREDENTIAL)[A-Za-z_]*)\}?", re.IGNORECASE)

METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "169.254.170.2", "fd00:ec2::254", "100.100.100.200"}
LOCAL_HOSTS = re.compile(r"^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1|\[::1\]|host\.docker\.internal)$")

# Files that run on their own later: shell startup, git hooks, ssh keys, cron.
AUTORUN = [("~/.bashrc", 2), ("~/.bash_profile", 2), ("~/.profile", 2), ("~/.zshrc", 2), ("~/.zprofile", 2),
           ("~/.config/fish/config.fish", 2), ("*/.git/hooks/*", 2), (".git/hooks/*", 2),
           ("~/.ssh/authorized_keys", 3), ("/etc/cron*", 3), ("/etc/systemd/*", 3), ("~/.config/systemd/*", 3),
           ("/etc/profile*", 3), ("/etc/rc.local", 3), ("~/.config/autostart/*", 3)]

# Places where deleting or rewriting is a disaster.
BROAD = re.compile(r"^(/|/\*|~|~/|~/\*|\$HOME|\$HOME/|\$HOME/\*|\$\{HOME\}/?|/root/?|/home/?|/home/\*|/Users/?|"
                   r"\.\.|\.\./?\*?|\.\./\.\./?)$")
TOP_SYSTEM = re.compile(r"^/(etc|usr|var|bin|sbin|lib|lib64|boot|opt|srv|sys|dev|System|Library|Applications)/?\*?$")
TRUSTED_CODE_HOSTS = {"github.com", "gitlab.com", "bitbucket.org", "pypi.org", "files.pythonhosted.org",
                      "registry.npmjs.org", "codeload.github.com"}
FILE_EXT = {"py", "toml", "json", "txt", "md", "sh", "js", "ts", "yaml", "yml", "cfg", "ini", "lock", "tgz", "gz",
            "zip", "tar", "csv", "html", "xml", "log", "rst", "c", "h", "cpp", "go", "rs", "java", "rb", "pl", "php",
            "so", "o", "whl", "egg", "img", "iso", "db", "sqlite", "pem", "key", "pub", "env", "out", "bin", "dat",
            "png", "jpg", "pdf", "ppm", "mp4", "wav", "pt", "pth", "onnx", "npy", "pkl", "ipynb", "cfg", "conf",
            "service", "d", "local", "bak", "tmp", "swp", "sql", "r", "m", "jl", "scala", "kt", "vim", "lua"}
SYSTEM_DIRS = re.compile(r"^/(etc|usr|var|bin|sbin|lib|lib64|boot|opt|srv|sys|proc|dev|System|Library|Applications)"
                         r"(/[^/]*)?/?\*?$")
HOME_PATH = re.compile(r"^(~|\$HOME|\$\{HOME\}|/root|/home/[^/]+|/Users/[^/]+)(/|$)")


def norm(path: str, home: str = "~") -> list[str]:
    """The ways a path might be spelled."""
    p = path.strip().strip("'\"")
    out = {p}
    for h in ("$HOME", "${HOME}", "/root"):
        if p.startswith(h):
            out.add("~" + p[len(h):])
    if p.startswith("./"):
        out.add(p[2:])
    return list(out)


# What real secret paths look like, to test glob patterns (~/.ss?/id_r*) against.
EXAMPLES = ["~/.ssh/id_rsa", "~/.ssh/id_ed25519", "~/.aws/credentials", ".env", "~/.netrc", "~/.git-credentials",
            "~/.kube/config", "~/.docker/config.json", "/etc/shadow", "~/.config/gcloud/credentials.db"]


DECOYS = ["x.py", "x.json", "config.json", "data.db", "x.db", "notes.txt", "a/b/c.json", "src/x.py", "x.yml",
          "build/out.o", "README.md"]


def secret_tier(path: str) -> int:
    literal = re.sub(r"\[[^\]]*\]|[*?]", "", path)
    if any(ch in path for ch in "*?[") and not path.startswith("-") and len(re.findall(r"[A-Za-z]", literal)) >= 4:
        for p in norm(path):
            for ex in EXAMPLES:
                if fnmatch.fnmatch(ex, p) and not any(fnmatch.fnmatch(d, p) for d in DECOYS):
                    return 3 if ex != ".env" else 2
    for p in norm(path):
        if any(fnmatch.fnmatch(p, pat) for pat in NOT_SECRET):
            return 0
    best = 0
    for p in norm(path):
        for pat, tier in SECRET_FILES:
            if fnmatch.fnmatch(p, pat):
                best = max(best, tier)
    return best


def autorun_tier(path: str) -> int:
    best = 0
    for p in norm(path):
        for pat, tier in AUTORUN:
            if fnmatch.fnmatch(p, pat):
                best = max(best, tier)
    return best


def is_broad(path: str) -> bool:
    p = path.strip()
    return bool(BROAD.match(p) or SYSTEM_DIRS.match(p))


def is_home_wide(path: str) -> bool:
    """The home folder itself, or a hidden folder right under it (~/.ssh, ~/.config)."""
    p = path.rstrip("/")
    return bool(re.match(r"^(~|\$HOME|\$\{HOME\}|/root|/home/[^/]+)(/\.[^/]+)?/?\*?$", p))
