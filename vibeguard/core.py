from __future__ import annotations
import hashlib, json, os, re, stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterator

SKIP = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".next", "vendor", ".terraform", ".idea"}
TEXT_EXT = {".py",".js",".jsx",".ts",".tsx",".go",".java",".cs",".rb",".php",".sql",".yaml",".yml",".json",".toml",".ini",".cfg",".md",".sh",".tf",".html",".css",".xml",".vue",".rs",".lock",".gradle",".mod",".sum",".properties",".csproj",".fsproj",".sln",".gemspec"}
MAX_FILE = 512_000
MAX_FILES = 4000
MAX_TOTAL = 12_000_000

@dataclass(frozen=True)
class Finding:
    id: str
    category: str
    severity: str
    status: str
    message: str
    path: str = ""
    line: int = 0
    recommendation: str = ""
    source: str = "builtin"
    
    def json(self): return asdict(self)

def digest(data: bytes) -> str: return hashlib.sha256(data).hexdigest()

def root_path(path: str | Path) -> Path:
    p = Path(path).expanduser().resolve(strict=True)
    if not p.is_dir() or p == Path(p.anchor): raise ValueError("Choose a project directory, not filesystem root")
    return p

def safe_path(root: Path, name: str) -> Path:
    rel = Path(name)
    if rel.is_absolute() or not rel.parts or ".." in rel.parts: raise ValueError("Unsafe relative path")
    p = root
    for part in rel.parts:
        p = p / part
        if p.is_symlink(): raise ValueError("Symlink not allowed")
    if not p.resolve().is_relative_to(root): raise ValueError("Path escapes project")
    return p

def read_regular(p: Path, limit=MAX_FILE) -> bytes:
    flags = os.O_RDONLY | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0)
    fd = os.open(p, flags)
    with os.fdopen(fd,"rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_size > limit: raise ValueError("Nonregular or oversized file")
        data = f.read(limit+1)
        if len(data)>limit: raise ValueError("Oversized file")
    return data

@dataclass
class Inventory:
    root: Path
    files: dict[str,str]
    truncated: bool
    skipped: int
    @classmethod
    def collect(cls, root):
        root = root_path(root)
        files = {}; total=0; skipped=0; examined=0; truncated=False
        for directory, dirs, names in os.walk(root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in SKIP and not (Path(directory)/d).is_symlink())
            for name in sorted(names):
                examined+=1
                if examined > MAX_FILES or total >= MAX_TOTAL:
                    return cls(root,files,True,skipped)
                p=Path(directory)/name
                if p.is_symlink(): skipped+=1; continue
                if p.suffix.lower() not in TEXT_EXT and not (name.startswith(".env") or name.startswith("requirements") and name.endswith(".txt") or name in {"Dockerfile","Makefile",".gitignore",".dockerignore","Procfile","Caddyfile","Pipfile","Gemfile","go.mod","go.sum","CODEOWNERS","yarn.lock"}): continue
                try:
                    data=read_regular(p,min(MAX_FILE, MAX_TOTAL-total)); total+=len(data)
                    files[p.relative_to(root).as_posix()] = data.decode("utf-8")
                except (OSError,ValueError,UnicodeError): skipped+=1
        return cls(root,files,truncated,skipped)

    def fingerprint(self):
        return digest(json.dumps({p:digest(v.encode()) for p,v in sorted(self.files.items())},sort_keys=True,separators=(",",":")).encode())

    def matches(self, pattern: str, path_pattern: str = ".*") -> Iterator[tuple[str,int]]:
        r=re.compile(pattern,re.I); pr=re.compile(path_pattern,re.I)
        for path,body in self.files.items():
            if pr.search(path):
                for n,line in enumerate(body.splitlines(),1):
                    if r.search(line): yield path,n

def make_finding(id, category, severity, status, message, recommendation="",path="",line=0,source="builtin"):
    return Finding(id,category,severity,status,message,path,line,recommendation,source)

def write_json(path: Path, data):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(data,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
