# /// script
# requires-python = ">=3.10"
# dependencies = ["Markdown==3.11.2"]
# ///
"""Render the checkout's Markdown to HTML.

With no arguments it writes build/docs-preview for offline review; links to images and code
point back into the checkout.  `--site DIR` writes a self-contained site for GitHub Pages
instead: images are copied in, links to code go to GitHub, and the privacy and support pages
get the addresses the App Store listing uses.
"""
from html import escape, unescape
from pathlib import Path
import argparse
import os
import re
import shutil
from urllib.parse import quote, unquote, urlsplit, urlunsplit

import markdown

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/docs-preview"
SITE = False
REPO_URL = "https://github.com/northcutted/baobuddy"
# app-store/metadata's privacy_url and support_url end in /privacy/ and /support/.
SITE_ROUTES = {"docs/privacy.md": "privacy/index.html", "docs/support.md": "support/index.html"}
MEDIA = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".mp4"}
NAV = {
    "Start here": "README.md",
    "Try the demo": "docs/DEMO.md",
    "Local walkthrough": "examples/quickstart/README.md",
    "Use your server": "docs/SETUP.md",
    "Receiver": "receiver/README.md",
    "Troubleshooting": "docs/support.md",
}
STYLE = Path(__file__).with_name("docs.css").read_text()


def route(source):
    if source == ROOT / "README.md":
        return OUT / "index.html"
    path = source.relative_to(ROOT)
    if SITE and path.as_posix() in SITE_ROUTES:
        return OUT / SITE_ROUTES[path.as_posix()]
    return OUT / path.with_suffix(".html")


def asset(target):
    """The file to link to: a copy inside a site, the checkout's own file in a preview."""
    if not SITE:
        return target
    copy = OUT / target.relative_to(ROOT)
    copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(target, copy)
    return copy


def relative(target, page):
    return quote(os.path.relpath(target, page.parent), safe="/")


def rewrite_link(match, source, page):
    attr, original = match.groups()
    url = urlsplit(unescape(original))
    if url.scheme or url.netloc or not url.path:
        return match[0]
    target = (source.parent / unquote(url.path)).resolve()
    if not target.is_relative_to(ROOT) or not target.exists():
        raise ValueError(f"Missing local target in {source.name}: {url.path}")
    if target.is_dir() and (target / "README.md").is_file():
        target = target / "README.md"
    if target.suffix == ".md":
        target = route(target)
    elif SITE and target.is_file() and target.suffix.lower() in MEDIA:
        target = asset(target)
    elif SITE:
        kind = "tree" if target.is_dir() else "blob"
        github = f"{REPO_URL}/{kind}/main/{quote(target.relative_to(ROOT).as_posix(), safe='/')}"
        return f'{attr}="{escape(urlunsplit(urlsplit(github)._replace(fragment=url.fragment)), quote=True)}"'
    updated = urlunsplit(("", "", relative(target, page), url.query, url.fragment))
    return f'{attr}="{escape(updated, quote=True)}"'


def render(source):
    page = route(source)
    # Match GitHub heading anchors, including numbered steps.
    def slug(title, separator):
        return re.sub(r"[^\w -]", "", title.lower()).replace(" ", separator)

    content = markdown.markdown(source.read_text(), extensions=["fenced_code", "tables", "toc"],
                                extension_configs={"toc": {"slugify": slug, "permalink": False}})
    content = re.sub(r'\b(href|src)="([^"]*)"', lambda m: rewrite_link(m, source, page), content)
    title = next((line[2:] for line in source.read_text().splitlines() if line.startswith("# ")), source.stem)
    links = []
    for label, path in NAV.items():
        current = ' aria-current="page"' if source == ROOT / path else ""
        links.append(f'<a{current} href="{relative(route(ROOT / path), page)}">{label}</a>')
    home = relative(OUT / "index.html", page)
    icon = relative(asset(ROOT / "Branding/png/baobuddy-app-icon-256.png"), page)
    page.parent.mkdir(parents=True, exist_ok=True)
    page.write_text(f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} · BaoBuddy docs</title><style>{STYLE}</style></head>
<body><a class="skip" href="#content">Skip to content</a><header><a href="{home}"><img src="{icon}" alt="" width="32" height="32">BaoBuddy</a><span>Documentation</span></header>
<div class="layout"><nav aria-label="Documentation">{"".join(links)}</nav><main id="content">{content}</main></div></body></html>''')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", metavar="DIR", type=Path, help="write a self-contained site to DIR")
    args = parser.parse_args()
    if args.site:
        SITE, OUT = True, args.site.resolve()
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / ".nojekyll").touch()
    sources = list(ROOT.glob("*.md"))
    for folder in ["docs", "examples", "receiver", "Branding"]:
        sources.extend((ROOT / folder).rglob("*.md"))
    for source in sources:
        render(source)
    print(f"{len(sources)} documents rendered. Open {OUT / 'index.html'}")
