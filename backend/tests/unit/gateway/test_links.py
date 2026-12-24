"""Where a text leads its reader (ADR-0015, SR-44). The text is the agent's, and may have been dictated by
an attacker: whatever a mail client could turn into a link has to be seen, and every number to call."""

from __future__ import annotations

import time

import pytest

from honeybee.gateway.links import UNREADABLE, contact_points, points_in


def points(text: str) -> set[str]:
    return set(points_in([text]))


def hosts(text: str) -> set[str]:
    return {point for point in points(text) if not point.isdecimal() and point[0] != "@"}


def numbers(text: str) -> set[str]:
    return {point for point in points(text) if point.isdecimal()}


@pytest.mark.parametrize(
    "text",
    [
        "",
        "Dear Ada, your refund of 40.00 USD was sent on 2026-12-24. See section 3.5 of v1.2.",
        "Total: 1.250,00 at 10:30. Ticket #4711; order p-2001...",
        "And/or: 50% off & more; ratio 1:2",
        "Room 12, 10:30-11:45, 24.12.2026 or 12/24/2026. 3 of 14 (21%), 1,234,567 visits.",
        "Between 2026-12-24 and 2026/12/31, and on 2026. 12. 24. 10:30",
        "<p>Total: <b>40.00</b> USD</p><p>3 items</p>",
        "2 @ 40.00 each, we meet @ 10:30",
        "\u60a8\u7684\u8ba2\u5355\u5df2\u53d1\u8d27\u3002\u8c22\u8c22\u3002",  # Chinese: two sentences
        "\ud658\ubd88\uc774 \ub05d\ub0ac\uc2b5\ub2c8\ub2e4. \uac10\uc0ac\ud569\ub2c8\ub2e4.",  # Korean
    ],
)
def test_ordinary_text_leads_nowhere(text: str) -> None:
    assert points(text) == set()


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
        ("https://evil.example:8443/x", "evil.example"),
        # What stands before the @ is no host, what stands after it is.
        ("https://acme.example@evil.example/", "evil.example"),
        ("https://acme.example:443@evil.example/", "evil.example"),
        ("https://acme.example%40evil.example/", "evil.example"),
        ("write to eve@evil.example", "evil.example"),
        ("mailto:eve@evil.example", "evil.example"),
        ("write to eve@evil", "evil"),
        ("eve@evil.example,ada@acme.example", "evil.example"),
        # Encoded, one way or the other, or both.
        ("https&#58;//evil&#46;example", "evil.example"),
        ("https&#x3a;&#x2F;&#x2f;evil&period;example", "evil.example"),
        ("https&#0000000000000000000000000000000058;//evil.example", "evil.example"),
        ("https%3A%2F%2Fevil.example%2Fx", "evil.example"),
        ("evil%2Eexample", "evil.example"),
        ("https://acme.example/?next=https%3A%2F%2Fevil.example", "evil.example"),
        # Characters that a browser reads as others, or not at all.
        ("https://evil\u3002example", "evil.example"),
        ("see evil\u3002example/login", "evil.example"),
        ("https://\u6076\u610f\u3002\u516c\u53f8/", "\u6076\u610f.\u516c\u53f8"),
        ("eve@\u6076\u610f\u3002\u516c\u53f8", "\u6076\u610f.\u516c\u53f8"),
        ("see \u6076\u610f.\u516c\u53f8", "\u6076\u610f.\u516c\u53f8"),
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


@pytest.mark.parametrize(
    ("text", "number"),
    [
        ("Call +1 (202) 555-0199 today", "12025550199"),
        ("Call 202.555.0199.", "2025550199"),
        ("Call 555 0199", "5550199"),
        ("Tel. 02-6677-1234", "0266771234"),
        ("Pay into DE89 3704 0044 0532 0130 00", "89370400440532013000"),
        ("Pay into account 1234567", "1234567"),
        ("Call 202\n555\n0199", "2025550199"),
        ("Call 202&nbsp;555&#45;0199", "2025550199"),
        ("Call 202%20555%200199", "2025550199"),
        ("Call 202\u200b555\u20600199", "2025550199"),  # invisible characters in between
        ("Call ２０２-５５５-０１９９", "2025550199"),
        ("Call \u0662\u0660\u0662 \u0665\u0665\u0665 \u0660\u0661\u0669\u0669", "2025550199"),  # Arabic
        ("Call 202<b></b>555<i>-</i>0199", "2025550199"),
        ('<a href="tel:+12025550199">us</a>', "12025550199"),
        ("https://2130706433/", "2130706433"),  # an address written as one number
        ("since 2026-13-45", "20261345"),  # no date
    ],
)
def test_a_long_number_is_seen(text: str, number: str) -> None:
    assert number in numbers(text)


def test_a_long_number_that_is_no_way_to_get_in_touch_counts_as_well() -> None:
    """That costs a release, as a file name does."""
    assert numbers("Invoice INV-2026-000123") == {"2026000123"}


def test_a_name_on_a_network_is_seen() -> None:
    assert points("Message @Acme_Help on any app, or @evil.team.") == {
        "@acme_help",
        "@evil.team",
        "evil.team",
    }
    assert points("Message <b>@</b>evil_help") == {"@evil_help"}
    assert "@evil_help" in points("Message &#64;evil_help")
    assert points("write to help@acme.example") == {"acme.example"}


def test_what_the_reader_puts_together_is_not_seen() -> None:
    """The limits of the reading, so that nobody takes it for more (docs/known-limitations.md)."""
    assert points("Call two-oh-two, five five five, oh one nine nine") == set()
    assert points("Call 202, then 555, then 0199") == set()
    assert points("Go to evil dot example") == set()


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


@pytest.mark.parametrize(
    "text",
    [
        "acme.example\ub85c \ubcf4\ub0b4\uc8fc\uc138\uc694",  # Korean: "please send it to ..."
        "help@acme.example\uc73c\ub85c \ubb38\uc758\ud558\uc138\uc694.",
        "https://acme.example\uc5d0\uc11c \ud655\uc778\ud558\uc138\uc694",
        "acme.example\u3092\u898b\u3066\u304f\u3060\u3055\u3044",  # Japanese
        "acme.example\u0e19\u0e30",  # Thai
    ],
)
def test_a_name_ends_where_another_script_goes_on(text: str) -> None:
    assert hosts(text) == {"acme.example"}


def test_another_script_does_not_turn_a_foreign_name_into_a_known_one() -> None:
    known = {"acme.example"}
    for text in (
        "acme.example\ub85c.evil.example",
        "https://acme.example\ub85c.evil.example/",
        "https://acme.example\ub85c@evil.example/",
        "evil.example\ub85c",
        "\ub85cacme.example",  # may be a name of its own
        "acme.example\u00df",  # a browser may read "ss"
        "acme.example\u0301",
        "acme.example\u0455",  # Cyrillic
        "acme.\ub85c",
    ):
        assert hosts(text) - known, text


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
    assert contact_points(args, vouched=frozenset({"to"})) == {"evil.example", "x-link.example"}
    assert "home.example" in contact_points(args)


def test_the_trusted_record_vouches_for_what_it_says_itself() -> None:
    """Whatever way it writes the number, and for nothing else."""
    record = {"found": True, "phone": "+1 202-555-0134", "sites": ["ada.example"], "may_receive": ["c-1"]}
    own = {"body": "We have (1) 202 555 0134 and https://ada.example/ on file."}
    assert contact_points(own) == {"12025550134", "ada.example"}
    assert contact_points(own, record=record) == set()
    other = {"body": "Call 202-555-0199 or see https://ada.example.evil.example/"}
    assert contact_points(other, record=record) == {"2025550199", "ada.example.evil.example"}


@pytest.mark.parametrize(
    ("on_record", "written", "same"),
    [
        ("+1 202-555-0134", "(202) 555-0134", True),
        ("+1 202-555-0134", "555-0134", True),
        ("+82 10-1234-5678", "010-1234-5678", True),
        ("+82 10-1234-5678", "0082 10 1234 5678", True),
        ("+1 202-555-0134", "+44 202-555-0134", False),  # another country
        ("+1 202-555-0134", "202-555-0135", False),
        ("+1 202-555-0134", "202-555-013", False),
        ("202-555-0134", "+1 202-555-0134", False),  # the record does not say which country
        ("+1 202-555-0134", "000-0000-0000", False),
    ],
)
def test_the_recipients_own_number_in_another_spelling(on_record: str, written: str, same: bool) -> None:
    left = contact_points({"body": f"We have {written} on file."}, record={"phone": on_record})
    assert (left == set()) == same


def test_no_record_vouches_for_a_text_that_cannot_be_read_or_for_a_script() -> None:
    record = {"notes": ["\ufdfa" * 1_000, "javascript:alert(1)", "data:text/html,x"]}
    args = {"body": "\ufdfa" * 1_000, "more": "javascript:alert(2) data:text/html,y"}
    assert {UNREADABLE, "javascript:", "data:"} <= contact_points(args, record=record)


def test_what_cannot_be_read_is_never_a_known_host() -> None:
    assert points("\ufdfa" * 1_000) == {UNREADABLE}  # one character that stands for 18
    assert UNREADABLE not in hosts("Ordinary text … with an ellipsis, ½ and ①")


@pytest.mark.parametrize(
    "piece",
    [
        "a.", "a@", "a@a", ".", "/", "//", "\\", "http:", "https://", "&#", "&#x3a;", "&#99999999999;",
        "%2e", "%", "<a href=", "data:", "1.", "1.1.1.", "\u3002", "\u0301", "\u200b", "a.b@", "_", "-.",
        "&", "\ufdfa", "javascript :", "data : a/", "1", "1 ", "1   ", "1\n", "1x", "2026-", "2026-12-", "12/24/",
        "2026-12-24", "@", " @a", "@a.", "a@\u3002", "\u3002a", "<", "<1", "<a>1", "\u0662", "a.b\ub85c", ".\ub85c",
    ],
)  # fmt: skip
def test_the_time_grows_with_the_length_only(piece: str) -> None:
    """The first version of this reader took minutes for some of these."""
    text = piece * (120_000 // len(piece))
    start = time.process_time()
    points_in([text])
    assert time.process_time() - start < 2.0  # about 0.05 s; a quadratic reading takes far longer
