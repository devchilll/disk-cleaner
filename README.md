# disk-cleaner — what's filling up my Mac's disk?

A single Python script (no dependencies, Python 3.9+) that finds the caches and developer data
macOS lumps into **System Data**, sizes it, and tells you what is safe to delete.
**Report-only by default.** It deletes nothing unless you pass `--clean` and say `y` for each item.

## Install

```bash
chmod +x disk-cleaner.py && ln -sf "$PWD/disk-cleaner.py" ~/.local/bin/disk-cleaner
```

(or just run `python3 disk-cleaner.py ...`)

## Usage

```bash
disk-cleaner                      # everything (several minutes: ~/Library/Application Support is big)
disk-cleaner xcode                # one category only (seconds)
disk-cleaner hf models            # several categories
disk-cleaner caches --min-size 1G # hide rows under 1 GB (they still count in the totals)
disk-cleaner --json > report.json # machine-readable
disk-cleaner --clone-aware        # measure every folder clone-aware (slower, exact)
disk-cleaner xcode --clean        # report, then offer each safe/regenerable item one at a time
disk-cleaner vm --clean --include-check   # also offer "check manually" items that have a tool command
```

Categories:

| name     | covers |
|----------|--------|
| `hf`     | `~/.cache/huggingface` (respects `HF_HOME`/`HF_HUB_CACHE`): each hub model/dataset, `datasets/`, `xet/`, locks. Hub repos that also exist in `~/models` are flagged **duplicate**. `token` / `stored_tokens` are never listed or deleted. |
| `models` | each folder in `~/models` (override with `DISK_CLEANER_MODELS_DIR`) with last-used date; > 60 days unused → *check manually* |
| `xcode`  | simulator devices (named via `xcrun simctl list devices`, clone-aware sizes), simulator runtimes (`xcrun simctl runtime list` – these live in `/System/Library/AssetsV2` and are pure System Data), DerivedData per project, iOS/watchOS/… DeviceSupport per version, CoreSimulator caches, XCTestDevices, Archives, CoreDevice |
| `caches` | uv, pip, npm/npx, yarn, pnpm, bun, Gradle, Maven, Homebrew, torch, vLLM, Triton, Playwright, CocoaPods, SwiftPM, Cargo, Go, JetBrains, Android SDK/AVDs, `~/Library/Logs`, and every folder in `~/Library/Caches` |
| `vm`     | colima, lima, Docker Desktop, Ollama, oMLX, LM Studio, UTM, Parallels |
| `worktrees` | Claude Code git worktrees (`<repo>/.claude/worktrees/*`) anywhere up to 4 folders below `~` (override with `DISK_CLEANER_WORKTREE_ROOTS=dir1:dir2`). See below. |
| `system` | APFS local snapshots (`tmutil listlocalsnapshots /`), `~/.Trash`, iOS device backups, per-user temp |
| `other`  | the `--top N` (default 15) biggest hidden folders in `~`, `~/.cache/*`, `~/Library/Application Support/*`, `~/Library/Containers/*`, `~/Library/Group Containers/*` that no rule above covers, so new offenders show up |

## Reading the report

Columns: **SIZE**, **LAST USED**, **CATEGORY**, **VERDICT**, **PATH – reason**, sorted by size,
followed by totals per verdict and **reclaimable = safe + regenerable**.

| verdict | meaning |
|---|---|
| safe to delete | cache or duplicate; regenerates quickly or is not needed |
| regenerable, slow | comes back on its own, but costs a big download/rebuild (simulators, DeviceSupport, Gradle…) |
| check manually | might be your data (models, VMs, Android AVDs, unknown folders) – look before deleting |
| keep | needed (current simulator runtime, Xcode Archives, recently used models) |

Size markers:

- `~2.1G` – **clone-aware**: the sum of APFS *private* bytes (`getattrlist` `ATTR_CMNEXT_PRIVATESIZE`),
  i.e. what deleting it actually frees. Simulator devices are APFS clones of their runtime, so plain
  `du` over-counts them (on one Mac, 179 GB of devices freed only ~58 GB). The `du` figure is shown
  next to it for comparison.
- `<=14.8G` – upper bound: may contain clones shared elsewhere (e.g. the uv cache is cloned into
  your venvs). Run with `--clone-aware` for the exact number.
- `>=1.6G` – some files were unreadable; real size is larger.
- `?` – size unknown (APFS snapshots don't report a size; Trash needs Full Disk Access).

LAST USED is the newest file access/modification time near the top of the folder – a hint, not exact.

## Things it handles on purpose

- **Never crosses into other mounts** (`du -x`). `~/Library/Developer/CoreDevice/DeviceFS` is a
  virtual FSKit mount that mirrors booted simulators; walking into it reported ~50 GB of phantom space.
- **`~/.Trash`** can't be listed without Full Disk Access – reported as `?` with how to grant it
  (System Settings ▸ Privacy & Security ▸ Full Disk Access ▸ add Terminal/iTerm). TCC-protected
  folders under `~/Library/Caches` are listed in a footnote instead of as rows.
- **Slow trees**: sizes run in parallel (`-j`, default 4) with a live progress line on stderr and
  every ≥1 GB hit printed as it's found. Ctrl-C shows what was sized so far. Scan one category
  at a time when you only care about one area.

## Claude Code worktrees

Claude Code makes a git worktree for each parallel session under `<repo>/.claude/worktrees/<name>`
and never removes it. Each one carries its own `node_modules`, build output and git-ignored files
(screenshots, renders, data), so a busy repo can collect hundreds of GB. For each worktree the
tool asks git (read-only, no lock files) and decides:

| state | verdict | offered by `--clean`? |
|---|---|---|
| nothing uncommitted, nothing unpushed | safe to delete | yes |
| committed and pushed, but has ≥ 50 MB of git-ignored files that aren't rebuildable (anything other than `node_modules`, `build`, `dist`, `.venv`, …) | check manually, names the folders | only with `--include-check` |
| uncommitted changes, unpushed commits, no remote, or locked | check manually | never |
| used in the last 24 hours (a session may still be running) | check manually | never |

Removal runs `git -C <repo> worktree remove <path>` (no `--force`, so git itself refuses if the
worktree isn't clean), after checking the worktree again right before. **The branch is always
kept**, so the code stays in git; only the folder and its ignored files go.

```bash
disk-cleaner worktrees                           # report
disk-cleaner worktrees --clean                   # remove the safe ones; answer `a` to do them all
disk-cleaner worktrees --clean --include-check   # also offer the ones with ignored files
```

## `--clean`

After the report it walks the safe + regenerable items (≥ `--min-size`), biggest first, and for each
prints the size, the reason and **exactly what will run**, then asks `[y/N/a/q]`. Default is no.
`a` means "this and every remaining item with the same category and verdict", after one more
confirmation that shows how many items and how much space.
It prefers the tool's own command when there is one:

| item | command |
|---|---|
| HF hub repo | `hf cache rm model/<org>/<name> --yes` |
| Claude worktree | `git -C <repo> worktree remove <path>` |
| simulator device | `xcrun simctl delete <udid>` |
| simulator runtime | `xcrun simctl runtime delete <id>` (offered with `--include-check`) |
| uv / pip / npm / yarn / pnpm / go | `uv cache clean`, `pip cache purge`, `npm cache clean --force`, … |
| Homebrew | `brew cleanup --prune=all -s` |
| APFS snapshot | `tmutil deletelocalsnapshots <date>` |
| Trash | Finder "Empty Trash" via `osascript` |
| everything else | removes that folder (refuses `~`, `~/Library`, `~/.cache`, `~/models`, the HF home and anything containing an HF token) |

It prints the change in free disk space after each step, so you can see the real effect.
"check manually" items are only offered with `--include-check`, and only if a cleanup command
exists; "keep" items are never offered.

Tip: to clear all unavailable simulators at once, run `xcrun simctl delete unavailable`.

## License

MIT. See [LICENSE](LICENSE).
