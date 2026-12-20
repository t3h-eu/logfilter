"""Dashboard UI: long template names truncate with a full-name tooltip."""
from pathlib import Path

from tests.conftest import ROOT


UI = ROOT / "logfilter" / "ui" / "index.html"


def _html():
    return UI.read_text(encoding="utf-8")


def test_ui_html_truncates_template_names_with_tooltip():
    html = _html()
    assert 'id="t-templates"' in html
    assert 'id="t-events"' in html
    assert 'id="tpl-tip"' in html
    assert 'role="tooltip"' in html
    assert "#t-templates{table-layout:fixed}" in html
    assert "#t-events{table-layout:fixed}" in html
    assert "text-overflow:ellipsis" in html
    assert "white-space:nowrap" in html
    assert "overflow-wrap:anywhere" in html
    assert "function tplCell(" in html
    assert "td.tabIndex=0" in html
    assert 'ranking($("#t-templates")' in html
    assert ',"šablona",true)' in html
    assert "tr.appendChild(tplCell(x.template||\"\"))" in html
    assert "showTplTip" in html
    assert 'addEventListener("focusin"' in html
    assert 'addEventListener("mouseover"' in html
    assert "aria-describedby" in html


def test_dashboard_serves_template_truncation(client):
    r = client.get("/")
    assert r.status_code == 200
    body = r.text
    assert 'id="tpl-tip"' in body
    assert "text-overflow:ellipsis" in body
    assert "function tplCell(" in body
    assert ',"šablona",true)' in body


def test_template_tooltip_css_keeps_long_names_readable():
    html = Path(UI).read_text(encoding="utf-8")
    assert ".tpltip{" in html
    assert "max-width:min(560px,calc(100vw - 24px))" in html
    assert "max-height:min(40vh,280px)" in html
    assert "overflow:auto" in html
    assert "word-break:break-word" in html


def test_template_tooltip_stays_reachable_and_scrollable():
    html = _html()
    assert "var top=r.bottom-1" in html
    assert "Math.max(pad,r.top-th+1)" in html
    assert 'if(e.target!==$("#tpl-tip"))hideTplTip()' in html


def test_tooltip_tracks_hover_and_focus():
    html = _html()
    assert "tplTipEl=null,tplHoverEl=null" in html
    assert "tplHoverEl||(arguments.length?focus:tplFromNode(document.activeElement))" in html
    assert 'if(tplFromNode(e.target))syncTplTip(tplFromNode(e.relatedTarget))' in html
    assert 'tplHoverEl=tplFromNode(e.relatedTarget);syncTplTip()' in html


def test_events_table_wraps_host_and_reason_inside_cells():
    html = _html()
    assert "#t-events{table-layout:fixed}" in html
    assert "#t-events th:nth-child(2),#t-events td:nth-child(2){width:22%}" in html
    assert "#t-events th:nth-child(3),#t-events td:nth-child(3){width:5.8em}" in html
    assert "#t-events th:nth-child(4),#t-events td:nth-child(4){width:11.2em}" in html
    assert "#t-events td:nth-child(2),#t-events td:nth-child(3),#t-events td:nth-child(4){overflow:hidden}" in html
    assert "#t-events td:nth-child(2),#t-events td:nth-child(4){overflow-wrap:anywhere;word-break:break-word;white-space:normal}" in html
    assert "#t-events td:nth-child(4) .tag{display:inline-block;max-width:100%;box-sizing:border-box;white-space:normal;overflow-wrap:anywhere;word-break:break-word}" in html
    assert "#t-templates td.tpl,#evrows td.tpl{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:0}" in html
