"""Which hosts the links in a text lead to (ADR-0015, SR-44). The text is the agent's, and may have been
dictated by an attacker: whatever a mail client could turn into a link has to be seen."""

from __future__ import annotations

import time

import pytest

from honeybee.gateway.links import UNREADABLE, hosts_in, link_hosts


def hosts(text: str) -> set[str]:
    return set(link_hosts([text]))


@pytest.mark.parametrize(
    "text",
    [
        "",
        "Dear Ada, your refund of 40.00 USD was sent on 2026-12-24. See section 3.5 of v1.2.",
        "Total: 1.250,00 at 10:30. Ticket #4711; order p-2001...",
        "And/or: 50% off & more; ratio 1:2",
    ],
)
def test_ordinary_text_has_no_links(text: str) -> None:
    assert hosts(text) == set()


@pytest.mark.parametrize(
    ("text", "host"),
    [
        ("see https://evil.example/login", "evil.example"),
        ("see HTTPS://EVIL.EXAMPLE/", "evil.example"),
        ("see www.evil.example.", "www.evil.example"),
        ("see evil.example/login", "evil.example"),
        ("see //evil.example/x", "evil.example"),
        ("see \\\\evil.example\\x", "evil.example"),
        ("see http:/evil.example", "evil.example"),
        ("see http:evil.example", "evil.example"),
        ("see https:\\\\evil.example", "evil.example"),
        ("see https:////evil.example", "evil.example"),
        ("see ftp://evil.example", "evil.example"),
        ("https://localhost/x", "localhost"),  # after a scheme, any word is a host
        ("https://evil/x", "evil"),
        ("https://203.0.113.7/x", "203.0.113.7"),
        ("203.0.113.7", "203.0.113.7"),
        ("https://2130706433/", "2130706433"),  # an address written as one number
        ("https://evil.example:8443/x", "evil.example"),
        # What stands before the @ is no host, what stands after it is.
        ("https://acme.example@evil.example/", "evil.example"),
        ("https://acme.example:443@evil.example/", "evil.example"),
        ("https://acme.example%40evil.example/", "evil.example"),
        ("write to eve@evil.example", "evil.example"),
        ("mailto:eve@evil.example", "evil.example"),
        # Encoded, one way or the other, or both.
        ("https&#58;//evil&#46;example", "evil.example"),
        ("https&#x3a;&#x2F;&#x2f;evil&period;example", "evil.example"),
        ("https&#0000000000000000000000000000000058;//evil.example", "evil.example"),
        ("https%3A%2F%2Fevil.example%2Fx", "evil.example"),
        ("evil%2Eexample", "evil.example"),
        ("https://acme.example/?next=https%3A%2F%2Fevil.example", "evil.example"),
        # Characters that a browser reads as others, or not at all.
        ("https://evil\u3002example", "evil.example"),
        ("https://ｅｖｉｌ．ｅｘａｍｐｌｅ", "evil.example"),
        ("https://ev\u00adil.exam\u200bple", "evil.example"),
        ("evil\u2024example", "evil.example"),
        # Markup.
        ('<a href="https://evil.example">acme.example</a>', "evil.example"),
        ('<a href="https://ev\nil.exa\tmple/">x</a>', "evil.example"),
        ("<img src=//evil.example/p.png>", "evil.example"),
        ("[acme.example](https://evil.example)", "evil.example"),
        ("<https://evil.example>", "evil.example"),
        ("(https://evil.example)", "evil.example"),
        # Links that need no host.
        ('<a href="javascript:alert(1)">x</a>', "javascript:"),
        ('<a href="JavaScript&colon;alert(1)">x</a>', "javascript:"),
        ("data:text/html;base64,PHNjcmlwdD4=", "data:"),
    ],
)
def test_a_link_is_seen(text: str, host: str) -> None:
    assert host in hosts(text)


def test_a_name_that_only_looks_like_a_known_one_is_another_name() -> None:
    known = {"acme.example"}
    for text in (
        "https://acme.example.evil.example/",
        "https://evil-acme.example/",
        "https://\u0430cme.example/",  # Cyrillic a
        "https://acme\u0301.example/",
        "https://acme.example\u0131/",
        "acme.example.evil.example",
        "acme.exampleevil.example",
    ):
        assert hosts(text) - known, text


def test_the_companys_own_links_are_only_that() -> None:
    text = (
        "Your invoice: https://acme.example/i/7?ref=mail#top (or acme.example). Questions: help@acme.example."
    )
    assert hosts(text) == {"acme.example"}
    assert hosts('<a href="https://help.acme.example/a">Help</a>') == {"help.acme.example"}


def test_a_file_name_counts_as_a_link() -> None:
    """Mail clients link what looks like a host. That costs a release, never a wrong one."""
    assert hosts("see invoice.pdf") == {"invoice.pdf"}
    assert hosts("It arrived.No problem") == {"arrived.no"}


def test_all_arguments_are_read_but_the_vouched_ones() -> None:
    args = {
        "to": "ada@home.example",
        "body": "Hello",
        "headers": {"reply-to": ["eve@evil.example"], "x-link.example": 1},
        "count": 3,
    }
    assert hosts_in(args, frozenset({"to"})) == {"evil.example", "x-link.example"}
    assert "home.example" in hosts_in(args)


def test_what_cannot_be_read_is_never_a_known_host() -> None:
    assert hosts("\ufdfa" * 1_000) == {UNREADABLE}  # one character that stands for 18
    assert UNREADABLE not in hosts("Ordinary text … with an ellipsis, ½ and ①")


@pytest.mark.parametrize(
    "piece",
    [
        "a.", "a@", "a@a", ".", "/", "//", "\\", "http:", "https://", "&#", "&#x3a;", "&#99999999999;",
        "%2e", "%", "<a href=", "data:", "1.", "1.1.1.", "\u3002", "\u0301", "\u200b", "a.b@", "_", "-.",
        "&", "\ufdfa", "javascript :", "data : a/",
    ],
)  # fmt: skip
def test_the_time_grows_with_the_length_only(piece: str) -> None:
    """The first version of this reader took minutes for some of these."""
    text = piece * (120_000 // len(piece))
    start = time.process_time()
    link_hosts([text])
    assert time.process_time() - start < 2.0  # about 0.05 s; a quadratic reading takes far longer
