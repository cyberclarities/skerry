"""Register list: the Action Owner column and its filter."""

import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from test_security_fixes import _login, _make_app, _make_risk  # noqa: E402


@pytest.fixture
def register():
    app = _make_app()
    for owner, asset in (("Jane Smith", "asset-jane"), ("jane smith ", "asset-janelower"),
                         ("Bob Ray", "asset-bob"), (None, "asset-none"), ("  ", "asset-blank")):
        _make_risk(app, status="Open", asset_system=asset, action_owner=owner)
    c = app.test_client()
    _login(c)
    return c


def shown(resp):
    return sorted(set(re.findall(r"asset-[a-z]+", resp.data.decode())))


def test_column_shows_the_action_owner(register):
    body = register.get("/risks/").data.decode()
    assert "<th>Action Owner</th>" in body
    assert "<td>Bob Ray</td>" in body


def test_dropdown_lists_each_owner_once(register):
    body = register.get("/risks/").data.decode()
    select = body[body.index('name="action_owner"'):]
    select = select[:select.index("</select>")]
    assert re.findall(r">([^<]+)</option>", select) == ["All", "Unassigned", "Bob Ray", "Jane Smith"]


def test_filter_matches_regardless_of_case_and_spaces(register):
    assert shown(register.get("/risks/?action_owner=Jane+Smith")) == ["asset-jane", "asset-janelower"]


def test_unassigned_catches_empty_and_blank(register):
    assert shown(register.get("/risks/?action_owner=__none__")) == ["asset-blank", "asset-none"]


def test_search_finds_action_owner(register):
    assert shown(register.get("/risks/?q=bob")) == ["asset-bob"]
