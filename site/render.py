# /// script
# requires-python = ">=3.10"
# dependencies = ["Markdown==3.11.2"]
# ///
"""Render the checkout's Markdown to HTML.

With no arguments it writes build/docs-preview for offline review; links to images and code
point back into the checkout.  `--site DIR` writes a self-contained site for GitHub Pages
instead: images are copied in, links to code go to GitHub, and the privacy and support pages
get the addresses the App Store listing uses.

The sidebar is NAV below. A page that isn't listed there is still rendered and reachable by
links, but has no sidebar entry and no previous/next links.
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
HERE = Path(__file__).resolve().parent
OUT = ROOT / "build/docs-preview"
SITE = False
REPO_URL = "https://github.com/northcutted/baobuddy"
DESCRIPTION = "Approve short-lived OpenBao and HashiCorp Vault grants with Face ID or Touch ID."
# app-store/metadata's privacy_url and support_url end in /privacy/ and /support/.
SITE_ROUTES = {"docs/privacy.md": "privacy/index.html", "docs/support.md": "support/index.html"}
MEDIA = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".mp4"}
NAV = {
    "Start": {
        "Overview": "README.md",
        "Try the demo": "docs/DEMO.md",
    },
    "Set up": {
        "Setup steps": "docs/SETUP.md",
        "Prepare your server": "docs/SERVER.md",
        "iPhone app": "docs/IPHONE.md",
        "Mac app": "docs/MAC.md",
        "Remote host (receiver)": "receiver/README.md",
        "Use both apps": "docs/BOTH.md",
    },
    "Guides": {
        "Local walkthrough (Mac)": "examples/quickstart/README.md",
        "Credential extensions": "docs/EXTENSIONS.md",
        "Scoped grants": "docs/SCOPES.md",
    },
    "Agent access": {
        "Agency workspaces": "docs/AGENCY.md",
        "Mac agents and MCP": "examples/agent-prompts/README.md",
    },
    "Reference": {
        "Configuration": "docs/REFERENCE.md",
        "Threat model": "docs/THREAT_MODEL.md",
        "Enterprise and compliance": "docs/ENTERPRISE_AND_COMPLIANCE.md",
    },
    "Help": {
        "Troubleshooting": "docs/support.md",
        "Privacy": "docs/privacy.md",
        "Security": "SECURITY.md",
    },
    "Project": {
        "Contributing": "CONTRIBUTING.md",
        "Changelog": "CHANGELOG.md",
    },
}
ORDER = [(label, path) for group in NAV.values() for label, path in group.items()]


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


def sidebar(source, page):
    groups = []
    for group, pages in NAV.items():
        links = []
        for label, path in pages.items():
            current = ' aria-current="page"' if source == ROOT / path else ""
            links.append(f'<li><a{current} href="{relative(route(ROOT / path), page)}">{escape(label)}</a></li>')
        groups.append(f'<section><h2>{escape(group)}</h2><ul>{"".join(links)}</ul></section>')
    return "".join(groups)


def contents(tokens):
    """The page's h2 and h3 headings, or nothing when there are too few to be worth a list."""
    sections = [token for top in tokens for token in ([top] if top["level"] == 2 else top["children"])
                if token["level"] == 2]
    if len(sections) < 2:
        return ""
    items = []
    for section in sections:
        children = "".join(f'<li><a href="#{child["id"]}">{child["name"]}</a></li>'
                           for child in section["children"] if child["level"] == 3)
        items.append(f'<li><a href="#{section["id"]}">{section["name"]}</a>'
                     f'{f"<ul>{children}</ul>" if children else ""}</li>')
    return (f'<details class="toc" open><summary>On this page</summary>'
            f'<nav aria-label="On this page"><ul>{"".join(items)}</ul></nav></details>')


def neighbours(source, page):
    paths = [path for _, path in ORDER]
    here = source.relative_to(ROOT).as_posix()
    if here not in paths:
        return ""
    index = paths.index(here)
    links = []
    for step, kind, word in ((-1, "prev", "Previous"), (1, "next", "Next")):
        if 0 <= index + step < len(ORDER):
            label, path = ORDER[index + step]
            links.append(f'<a class="{kind}" href="{relative(route(ROOT / path), page)}">'
                         f'<span>{word}</span><strong>{escape(label)}</strong></a>')
    return f'<nav class="pager" aria-label="Previous and next pages">{"".join(links)}</nav>'


def opening(content):
    """On the home page, set the first small image beside the introduction above it."""
    image = re.search(r'<p>(<img\b[^>]*\bwidth="\d+"[^>]*>)</p>\s*(<p>.*?</p>)?', content, re.S)
    if not image:
        return content
    caption = f"<figcaption>{image[2][3:-4]}</figcaption>" if image[2] else ""
    return (f'<div class="opening"><div>{content[:image.start()]}</div>'
            f'<figure>{image[1]}{caption}</figure></div>{content[image.end():]}')


def applies(match):
    """An "Applies to" line becomes a row of labels: which of the parts a page or section is about."""
    parts = [part.strip(" .") for part in re.split(r",|·|\band\b", match[1])]
    labels = "".join(f"<b>{part}</b>" for part in parts if part)
    return f'<p class="applies"><span>Applies to</span>{labels}</p>'


def render(source):
    page = route(source)
    # Match GitHub heading anchors, including numbered steps.
    def slug(title, separator):
        return re.sub(r"[^\w -]", "", title.lower()).replace(" ", separator)

    md = markdown.Markdown(extensions=["fenced_code", "tables", "toc"], extension_configs={"toc": {
        "slugify": slug, "permalink": "#", "permalink_class": "anchor", "permalink_title": "Link to this section"}})
    text = source.read_text()
    content = md.convert(text)
    content = re.sub(r'\b(href|src)="([^"]*)"', lambda m: rewrite_link(m, source, page), content)
    content = re.sub(r"<p><strong>Applies to:</strong>([^<]*)</p>", applies, content)
    content = content.replace("<table>", '<div class="table"><table>').replace("</table>", "</table></div>")
    home = source == ROOT / "README.md"
    if home:
        content = opening(content)
    title = next((line[2:] for line in text.splitlines() if line.startswith("# ")), source.stem)
    here = source.relative_to(ROOT).as_posix()

    def link(path):
        return relative(path, page)

    page.parent.mkdir(parents=True, exist_ok=True)
    page.write_text(f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title if home else f"{title} · BaoBuddy")}</title>
<meta name="description" content="{escape(DESCRIPTION, quote=True)}">
<meta property="og:title" content="{escape(title, quote=True)}"><meta property="og:description" content="{escape(DESCRIPTION, quote=True)}">
<meta property="og:image" content="{link(asset(ROOT / "Branding/png/baobuddy-social-1280x640.png"))}">
<link rel="icon" href="{link(asset(ROOT / "Branding/png/baobuddy-app-icon-256.png"))}">
<link rel="stylesheet" href="{link(OUT / "assets/docs.css")}"><script defer src="{link(OUT / "assets/docs.js")}"></script></head>
<body{' class="home"' if home else ""}><a class="skip" href="#content">Skip to content</a>
<header class="bar"><a class="brand" href="{link(OUT / "index.html")}"><img src="{link(asset(ROOT / "Branding/png/baobuddy-app-icon-256.png"))}" alt="" width="28" height="28">BaoBuddy</a>
<button class="menu" type="button" aria-controls="pages" aria-expanded="false" hidden>Menu</button>
<a class="source" href="{REPO_URL}">GitHub</a></header>
<div class="layout"><nav id="pages" class="pages" aria-label="Documentation">{sidebar(source, page)}</nav>
<main id="content">{contents(md.toc_tokens)}<article>{content}</article>
{neighbours(source, page)}
<footer><a href="{REPO_URL}/edit/main/{quote(here, safe="/")}">Edit this page on GitHub</a><span>MIT licensed. No analytics on this site.</span></footer>
</main></div></body></html>''')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", metavar="DIR", type=Path, help="write a self-contained site to DIR")
    args = parser.parse_args()
    if args.site:
        SITE, OUT = True, args.site.resolve()
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / ".nojekyll").touch()
    (OUT / "assets/fonts").mkdir(parents=True, exist_ok=True)
    for name in ("docs.css", "docs.js", "fonts/figtree-latin-wght.woff2"):
        shutil.copyfile(HERE / name, OUT / "assets" / name)
    sources = list(ROOT.glob("*.md"))
    for folder in ["docs", "examples", "receiver", "Branding"]:
        sources.extend((ROOT / folder).rglob("*.md"))
    for source in sources:
        render(source)
    print(f"{len(sources)} documents rendered. Open {OUT / 'index.html'}")
