#!/usr/bin/env python3
"""
Idempotently sync curated issues from .github/good-first-issues.json to GitHub.

Intended to run either inside GitHub Actions (using GITHUB_TOKEN) or locally
with GITHUB_TOKEN exported in the environment. Never accepts tokens on argv.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_BACKLOG = Path(".github/good-first-issues.json")

LABEL_META: dict[str, tuple[str, str]] = {
    "good first issue": ("7057ff", "Good for newcomers"),
    "kind/bug": ("d73a4a", "Something isn't working"),
    "kind/feature": ("0e8a16", "New feature or request"),
    "kind/test": ("1d76db", "Test coverage and fixtures"),
    "kind/docs": ("0075ca", "Improvements or additions to documentation"),
    "aegix-cli": ("bfd4f2", "CLI binary and command dispatch"),
    "aegix-core": ("bfd4f2", "Core bus, SARIF, config, baselines"),
    "aegix-iac": ("bfd4f2", "Terraform, Kubernetes, Helm scanner"),
    "aegix-pipeline": ("bfd4f2", "CI/CD pipeline and SLSA auditor"),
    "aegix-sast": ("bfd4f2", "Static application security engine"),
    "aegix-sca": ("bfd4f2", "Supply-chain and lockfile auditor"),
    "aegix-ui": ("bfd4f2", "Terminal dashboard and HTML reports"),
}


def api_request(
    method: str,
    url: str,
    token: str,
    payload: dict | None = None,
) -> tuple[int, dict | list | None]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "aegix-issue-sync/1.0",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = {"message": raw}
        return exc.code, parsed


def fetch_existing_titles(repo: str, token: str) -> set[str]:
    titles: set[str] = set()
    page = 1
    while True:
        url = f"https://api.github.com/repos/{repo}/issues?state=all&per_page=100&page={page}"
        status, body = api_request("GET", url, token)
        if status != 200 or not isinstance(body, list):
            raise RuntimeError(f"Failed to list issues (HTTP {status}): {body}")
        if not body:
            break
        for item in body:
            title = item.get("title")
            if isinstance(title, str):
                titles.add(title.strip())
        if len(body) < 100:
            break
        page += 1
    return titles


def ensure_label(repo: str, token: str, label: str, dry_run: bool) -> None:
    color, desc = LABEL_META.get(label, ("ededed", ""))
    if dry_run:
        return
    status, body = api_request(
        "POST",
        f"https://api.github.com/repos/{repo}/labels",
        token,
        {"name": label, "color": color, "description": desc},
    )
    if status not in (201, 422):
        raise RuntimeError(f"Failed creating label '{label}' (HTTP {status}): {body}")


def load_backlog(path: Path) -> list[dict]:
    items = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(items, list):
        raise ValueError(f"Expected JSON list in {path}")
    for idx, item in enumerate(items):
        if not isinstance(item, dict) or not item.get("title") or not item.get("body"):
            raise ValueError(f"Invalid issue entry at index {idx} in {path}")
    return items


def main() -> int:
    parser = argparse.ArgumentParser(description="Idempotently sync GitHub issues from JSON backlog.")
    parser.add_argument("--backlog", type=Path, default=DEFAULT_BACKLOG)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "yusufjohn-shaik/AEGIX"))
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=os.environ.get("DRY_RUN", "false").lower() == "true",
    )
    args = parser.parse_args()

    backlog = load_backlog(args.backlog)
    token = os.environ.get("GITHUB_TOKEN", "").strip()

    if not token:
        if args.dry_run:
            print(f"[dry-run] Validated {len(backlog)} issues in {args.backlog} for repo {args.repo} (no token set).")
            for item in backlog:
                print(f"  - {item['title']} [{', '.join(item.get('labels', []))}]")
            return 0
        print("ERROR: GITHUB_TOKEN environment variable is required.", file=sys.stderr)
        return 1

    existing = fetch_existing_titles(args.repo, token)
    print(f"Found {len(existing)} existing issues/PRs in {args.repo}.")

    all_labels: set[str] = set()
    for item in backlog:
        all_labels.update(item.get("labels", []))
    for label in sorted(all_labels):
        ensure_label(args.repo, token, label, args.dry_run)

    created = 0
    skipped = 0
    for item in backlog:
        title = item["title"].strip()
        labels = item.get("labels", [])
        if title in existing:
            print(f"[skip] Already exists: {title}")
            skipped += 1
            continue
        if args.dry_run:
            print(f"[dry-run] Would create: {title} (labels: {labels})")
            created += 1
            continue
        status, body = api_request(
            "POST",
            f"https://api.github.com/repos/{args.repo}/issues",
            token,
            {"title": title, "body": item["body"], "labels": labels},
        )
        if status != 201:
            raise RuntimeError(f"Failed creating issue '{title}' (HTTP {status}): {body}")
        num = body.get("number") if isinstance(body, dict) else "?"
        print(f"[created] #{num}: {title}")
        created += 1
        time.sleep(0.5)

    print(f"Summary: created={created}, skipped={skipped}, total={len(backlog)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
