#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sync_wiki.py — выгрузка статей HomeWiki в базу знаний триаж-агента.

Логинится форм-авторизацией, обходит страницы-индексы (/, /book, /scenarios,
/library, /systems/*), собирает ссылки /rules/<id>, скачивает статьи и
сохраняет текст в knowledge/wiki/<id>.md + _index.md.

Запуск: python3 sync_wiki.py
"""

import datetime
import html.parser
import http.cookiejar
import json
import os
import re
import urllib.parse
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WIKI_DIR = os.path.join(BASE_DIR, "knowledge", "wiki")

CFG = {}
with open(os.path.join(BASE_DIR, "config.env")) as f:
    for line in f:
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            CFG[k.strip()] = v.strip()

WIKI_URL = CFG.get("WIKI_URL", "https://homewiki.apps.monitoring.test").rstrip("/")
WIKI_USER = CFG.get("WIKI_USER", "admin")
WIKI_PASS = CFG.get("WIKI_PASS", "admin")

# ------------------------------------------------------------------ HTTP

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
opener.addheaders = [("User-Agent", "triage-agent/1.0")]


def get(path):
    return opener.open(WIKI_URL + path, timeout=30).read().decode("utf-8", "replace")


def login():
    data = urllib.parse.urlencode(
        {"username": WIKI_USER, "password": WIKI_PASS}).encode()
    opener.open(WIKI_URL + "/login", data=data, timeout=30)

# ------------------------------------------------------------- html -> text


class TextExtractor(html.parser.HTMLParser):
    """Простой конвертер HTML -> текст с сохранением структуры."""

    BLOCK = {"p", "div", "section", "article", "tr", "table", "ul", "ol",
             "blockquote", "pre", "header", "footer"}

    def __init__(self):
        super().__init__()
        self.out = []
        self.skip = 0  # внутри script/style

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
        elif self.skip:
            return
        elif tag in ("h1", "h2", "h3", "h4"):
            self.out.append("\n\n## ")
        elif tag == "li":
            self.out.append("\n- ")
        elif tag == "br":
            self.out.append("\n")
        elif tag in ("code",):
            self.out.append("`")
        elif tag in self.BLOCK:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip = max(0, self.skip - 1)
        elif self.skip:
            return
        elif tag in ("h1", "h2", "h3", "h4"):
            self.out.append("\n")
        elif tag == "code":
            self.out.append("`")
        elif tag in self.BLOCK:
            self.out.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)

    def text(self):
        t = "".join(self.out)
        t = re.sub(r"[ \t]+", " ", t)
        t = re.sub(r"\n\s*\n\s*\n+", "\n\n", t)
        return t.strip()


def extract_article(page):
    """Вырезает <div class="content article">…</div> с балансировкой div."""
    m = re.search(r'<div class="content article">', page)
    if not m:
        return None
    depth = 1
    i = m.end()
    token = re.compile(r"<div\b|</div>")
    while depth:
        t = token.search(page, i)
        if not t:
            return None
        depth += 1 if t.group(0) == "<div" else -1
        i = t.end()
    return page[m.end():t.start()]


def extract_title(page):
    m = re.search(r"<h1[^>]*>(.*?)</h1>", page, re.S)
    if m:
        t = re.sub(r"<[^>]+>", "", m.group(1)).strip()
        if t:
            return t
    m = re.search(r"<title>(.*?)</title>", page, re.S)
    return re.sub(r"\s*—\s*HomeWiki\s*$", "", m.group(1)).strip() if m else "?"


def to_text(fragment):
    p = TextExtractor()
    p.feed(fragment)
    return p.text()

# ------------------------------------------------------------------ crawl

INDEX_PAGES = ["/", "/book", "/scenarios", "/library", "/coverage", "/mitre"]
LINK_RE = re.compile(r'href="(/rules/[0-9a-z-]+)"')
SYS_RE = re.compile(r'href="(/systems/[0-9a-z-]+)"')


def main():
    os.makedirs(WIKI_DIR, exist_ok=True)
    login()
    print("login ok")

    queue = list(INDEX_PAGES)
    seen_pages = set()
    articles = {}
    systems = set()

    while queue:
        path = queue.pop(0)
        if path in seen_pages:
            continue
        seen_pages.add(path)
        try:
            page = get(path)
        except Exception as e:
            print("SKIP", path, e)
            continue
        for m in SYS_RE.finditer(page):
            if m.group(1) not in systems:
                systems.add(m.group(1))
                queue.append(m.group(1))
        for m in LINK_RE.finditer(page):
            articles[m.group(1)] = None

    print(f"индексных страниц: {len(seen_pages)}, статей: {len(articles)}")

    index_lines = ["# HomeWiki — индекс статей",
                   f"_выгружено {datetime.datetime.now().isoformat(timespec='seconds')}_\n"]
    ok = 0
    for path in sorted(articles):
        aid = path.rsplit("/", 1)[-1]
        try:
            page = get(path)
        except Exception as e:
            print("FAIL", path, e)
            continue
        frag = extract_article(page)
        if not frag:
            continue
        title = extract_title(page)
        text = to_text(frag)
        if len(text) < 50:
            continue
        with open(os.path.join(WIKI_DIR, f"{aid}.md"), "w") as f:
            f.write(f"# {title}\n_источник: HomeWiki {path}_\n\n{text}\n")
        index_lines.append(f"- **{title}** — `{aid}`")
        ok += 1

    with open(os.path.join(WIKI_DIR, "_index.md"), "w") as f:
        f.write("\n".join(index_lines) + "\n")
    print(f"выгружено статей: {ok}")


if __name__ == "__main__":
    main()
