"""Evidence-only technology identification from an already received HTTP response."""

import html
import re


def http_identity(headers, content):
    headers = headers.decode(errors="replace") if isinstance(headers, bytes) else headers
    text = content[:16384].decode(errors="replace")
    values = {}
    for line in headers.splitlines()[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            values[key.lower().strip()] = value.strip()
    technologies = []

    def add(name, version, source, evidence):
        if name and not any(t["product"].casefold() == name.casefold() for t in technologies):
            technologies.append(
                {"product": name[:100], "version": version[:80], "source": source, "evidence": evidence[:200]}
            )

    for header in ("server", "x-powered-by", "x-generator"):
        value = values.get(header, "")
        matches = list(re.finditer(r"([A-Za-z][A-Za-z0-9_.-]*)[/ ]([0-9][A-Za-z0-9_.+-]*)", value))
        for match in matches:
            add(match[1], match[2], header, match[0])
        if value and not matches:
            add(value.split()[0], "", header, value)
    for tag in re.findall(r"<meta\b[^>]*>", text, re.I):
        attrs = {
            k.lower(): html.unescape(v)
            for k, _, v in re.findall(r'([\w-]+)\s*=\s*(["\x27])(.*?)\2', tag, re.S)
        }
        if attrs.get("name", "").lower() == "generator":
            value = attrs.get("content", "")
            match = re.fullmatch(r"([A-Za-z][A-Za-z0-9_.-]*)(?:[/ ]+([0-9][A-Za-z0-9_.+-]*))?", value.strip())
            if match:
                add(match[1], match[2] or "", "meta generator", value)
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    primary = technologies[0] if technologies else {"product": "", "version": ""}
    return {
        "product": primary["product"],
        "version": primary["version"],
        "banner": values.get("server", "")[:200],
        "title": html.unescape(re.sub(r"\s+", " ", title[1])).strip()[:200] if title else "",
        "technologies": technologies,
    }
