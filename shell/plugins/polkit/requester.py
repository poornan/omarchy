#!/usr/bin/env python3
"""Identify the coding agent behind a waiting pkexec prompt, and its whole command line.

Polkit knows which process asked, but Quickshell doesn't expose it. This scans
this user's pkexec processes matching the command line shown in the prompt,
walks up each one's parents to the first known agent, and prints:

  <mark>\t<display name>\t<1 if -light.svg exists else 0>

or nothing when no single agent is identified. This names a process and proves
nothing: any program can call itself claude.

pkexec cuts a command line longer than 80 bytes to its first 38 and last 37, so
the prompt can't show what sits between them. When the prompt shows a line cut,
the whole one follows after the first line (left empty when no agent is
identified), read from the pkexec that is waiting.

That pkexec is told apart by what a requester can't fake: it runs as root for
this user. A name can be faked, so a process that only calls itself pkexec is
never read; and the real pkexec can be started under another name, so every
root process of this user counts, unless its last argument rules it out: a
prompt always ends the way its command line does. Only when exactly one is
left, and its command line is cut to exactly what the prompt shows, is the
line sent. A second one that could be it, whatever it is, leaves the line out.
"""

import os
import sys
from pathlib import Path

AGENTS = {
  "claude": ("claude", "Claude"),
  "codex": ("codex", "Codex"),
  "agy": ("agy", "Antigravity"),
  "grok": ("grok", "Grok"),
  "opencode": ("opencode", "OpenCode"),
  "cursor-agent": ("cursor", "Cursor"),
  "copilot": ("copilot", "Copilot"),
  "hermes": ("hermes", "Hermes"),
  "kimi": ("kimi", "Kimi"),
  "qwen": ("qwen", "Qwen"),
  "devin": ("devin", "Devin"),
  "muse": ("muse", "Muse"),
  "dsh": ("deepseek", "DeepSeek"),
  "mcode": ("minimax", "MiniMax"),
}

INTERPRETERS = {"node", "bun", "deno", "python", "python3"}

ENV_AGENTS = (
  ("CLAUDECODE=1", True, AGENTS["claude"]),
  ("AI_AGENT=claude-code", False, AGENTS["claude"]),
  ("ANTIGRAVITY_AGENT=1", True, AGENTS["agy"]),
  ("OPENCODE=1", True, AGENTS["opencode"]),
  ("CURSOR_AGENT=1", True, AGENTS["cursor-agent"]),
)

ASSETS_DIR = Path(__file__).resolve().parent.parent / "agents" / "assets"


def read_text(path: Path) -> str:
  try:
    return path.read_text(errors="replace")
  except OSError:
    return ""


def nul_fields(path: Path) -> list[str]:
  try:
    data = path.read_bytes()
  except OSError:
    return []
  if not data:
    return []
  return [p.decode(errors="replace") for p in data.removesuffix(b"\0").split(b"\0")]


def line_shown(pdir: Path, shown: str) -> str | None:
  """The whole command line of this pkexec when the prompt shows it, else None."""
  argv = nul_fields(pdir / "cmdline")
  i = 1
  while i < len(argv):
    if argv[i] == "--":
      i += 1
      break
    if argv[i] in ("--user", "-u"):
      i += 2
    elif argv[i].startswith("--"):
      i += 1
    else:
      break
  if i >= len(argv):
    return None
  program, rest = argv[i], "".join(" " + arg for arg in argv[i + 1 :])
  if program.startswith("/"):
    raw = (program + rest).encode()
    line = (raw[:38] + b" ... " + raw[-37:]).decode(errors="replace") if len(raw) > 80 else program + rest
    return program + rest if line == shown else None
  clean = program.removeprefix("./")
  bare = "/" + clean + rest
  if shown.endswith(bare) and " " not in shown[: len(shown) - len(bare)]:
    return shown
  raw_shown = shown.encode()
  shown_exe = shown.split(" ", 1)[0]
  if (
    len(raw_shown) == 80
    and raw_shown[38:43] == b" ... "
    and shown_exe.endswith("/" + clean)
    and raw_shown.endswith(bare.encode()[-37:])
  ):
    # pkexec resolved the program to the path the prompt starts with.
    return shown_exe + rest
  return None


def is_cut(shown: str) -> bool:
  raw = shown.encode()
  return len(raw) == 80 and raw[38:43] == b" ... "


def could_end(pdir: Path, shown: str) -> bool:
  """Whether a cut prompt can come from this command line, going by how both end.

  The last argument closes the prompt whatever pkexec made of its options and
  of the program's path, so this never rules out the pkexec that asked.
  """
  try:
    data = (pdir / "cmdline").read_bytes()
  except OSError:
    return False
  argv = data.removesuffix(b"\0").split(b"\0") if data else []
  if len(argv) < 2:
    return False
  return shown.encode()[-37:].endswith(argv[-1].removeprefix(b"./")[-37:])


def uids(pdir: Path) -> tuple[int | None, int | None]:
  """The real and effective uid of a process."""
  for line in read_text(pdir / "status").splitlines():
    if line.startswith("Uid:"):
      parts = line.split()
      if len(parts) >= 3 and parts[1].isdigit() and parts[2].isdigit():
        return int(parts[1]), int(parts[2])
      break
  return None, None


def parent_pid(pdir: Path) -> int | None:
  stat = read_text(pdir / "stat")
  end = stat.rfind(") ")
  if end == -1:
    return None
  fields = stat[end + 2 :].split()
  return int(fields[1]) if len(fields) >= 2 and fields[1].isdigit() else None


def agent_of(proc_root: Path, pid: int) -> tuple[str, str] | None:
  first = parent_pid(proc_root / str(pid))
  if not first:
    return None
  cur = first
  for _ in range(64):
    if cur <= 1:
      break
    pdir = proc_root / str(cur)
    comm = read_text(pdir / "comm").strip()
    if not comm:
      break
    if comm in AGENTS:
      return AGENTS[comm]
    if comm in INTERPRETERS:
      argv = nul_fields(pdir / "cmdline")
      if len(argv) >= 2 and os.path.basename(argv[1]) in AGENTS:
        return AGENTS[os.path.basename(argv[1])]
    nxt = parent_pid(pdir)
    if not nxt or nxt == cur:
      break
    cur = nxt

  for entry in nul_fields(proc_root / str(first) / "environ"):
    for needle, exact, agent in ENV_AGENTS:
      if (entry == needle) if exact else entry.startswith(needle):
        return agent
  return None


def main() -> None:
  shown = sys.argv[1] if len(sys.argv) > 1 else ""
  if not shown:
    return
  proc_root = Path(os.environ.get("OMARCHY_PROC_ROOT") or "/proc")
  uid = os.getuid()
  found: set[tuple[str, str] | None] = set()
  cut = is_cut(shown)
  as_root: list[Path] = []
  try:
    entries = os.scandir(proc_root)
  except OSError:
    return
  with entries:
    for entry in entries:
      if not entry.name.isdigit() or not entry.is_dir():
        continue
      pdir = Path(entry.path)
      real, effective = uids(pdir)
      if real != uid:
        continue
      if cut and effective == 0 and could_end(pdir, shown):
        as_root.append(pdir)
      if read_text(pdir / "comm").strip() == "pkexec" and line_shown(pdir, shown) is not None:
        found.add(agent_of(proc_root, int(entry.name)))

  first = ""
  if len(found) == 1:
    agent = next(iter(found))
    if agent is not None:
      mark, name = agent
      has_light = 1 if (ASSETS_DIR / f"{mark}-light.svg").is_file() else 0
      first = f"{mark}\t{name}\t{has_light}"

  whole = (line_shown(as_root[0], shown) if len(as_root) == 1 else None) or ""

  if whole:
    print(first)
    print(whole)
  elif first:
    print(first)


if __name__ == "__main__":
  main()
