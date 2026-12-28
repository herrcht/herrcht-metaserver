---
name: git-workflow
description: MANDATORY for every repository change. Use BEFORE starting edits (to create a branch from develop) and BEFORE finishing (to run checks, commit with Conventional Commits, merge --no-ff into develop, and delete the branch).
---

# Git Branching & Merge Workflow

Follow this exact branching model for every change in `herrcht-metaserver`:

## Branches
- **`main`**: Stable release branch. **NEVER** commit directly to `main` and **NEVER** merge feature branches directly into `main`. Only the user manually rebases `main` onto `develop` when ready for a release.
- **`develop`**: Active integration branch. All feature branches originate from and merge back into `develop`.
- **`feature/<name>`**, **`fix/<name>`**, **`test/<name>`**, **`docs/<name>`**: Short-lived task branches.

## Step-by-Step Workflow

1. **Start from updated `develop`:**
   ```bash
   git checkout develop
   git pull --ff-only origin develop
   git checkout -b <type>/<short-kebab-name>

```

2. **Implement & commit cleanly** using Conventional Commits in English (e.g., `feat:`, `fix:`, `test:`, `docs:`, `refactor:`). Never stage or commit `session-*.md`, secrets, or local database files.
3. **Validate before merging:**
* Once `go.mod` exists, run:
```bash
go vet ./...
go test -race ./...
go build ./cmd/metaserver

```


* Confirm `docs/implemented.md` (and `docs/architecture.md` if contracts changed) are updated.


4. **Merge into `develop` and delete the temporary branch:**
```bash
git checkout develop
git merge --no-ff <type>/<short-kebab-name> -m "merge: <type>/<short-kebab-name> into develop"
git branch -d <type>/<short-kebab-name>

```


5. **Syncing `main` (Manual by User Only):**
Do NOT modify `main` automatically. When requested or reminding the user after a milestone, provide the manual command:
```bash
git checkout main
git rebase develop

```