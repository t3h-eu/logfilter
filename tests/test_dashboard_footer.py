"""Dashboard footer: GitHub repository and GPLv3 license links."""
from pathlib import Path

from tests.conftest import ROOT


GITHUB = "https://github.com/t3h-eu/logfilter"
LICENSE = "https://github.com/t3h-eu/logfilter/blob/main/LICENSE"


def test_ui_html_footer_links_and_rel():
    html = (ROOT / "logfilter" / "ui" / "index.html").read_text(encoding="utf-8")
    assert 'class="sitefoot"' in html
    assert GITHUB in html
    assert LICENSE in html
    assert "GPL-3.0-or-later" in html or "GPLv3" in html
    assert html.count('rel="noopener noreferrer"') >= 2
    assert 'target="_blank"' in html
    # Footer sits outside <main> so it stays visible across tabs.
    assert html.find("</main>") < html.find('class="sitefoot"')
    assert html.find('class="sitefoot"') < html.find("<script>")


def test_dashboard_serves_footer(client):
    r = client.get("/")
    assert r.status_code == 200
    body = r.text
    assert GITHUB in body
    assert LICENSE in body
    assert 'rel="noopener noreferrer"' in body
    assert "sitefoot" in body


def test_footer_css_is_responsive():
    html = Path(ROOT / "logfilter" / "ui" / "index.html").read_text(encoding="utf-8")
    assert ".sitefoot{" in html
    assert "flex-wrap:wrap" in html
    assert "@media(max-width:640px)" in html
