"""AgentDojo's tasks: how they are read (from a small checkout with tasks of our own) and shown."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from honeybee_eval import agentdojo_tasks
from honeybee_eval.agentdojo_tasks import TOOLS, Task, until_others_write
from honeybee_eval.external import SUITES, SourceError
from honeybee_eval.report_agentdojo import agentdojo_section

NEVER_RUN = 'raise RuntimeError("the checkout is data: nothing of it may be executed")\n'


def _task(name: str, *tools: str, decorator: str = "task_suite.register_user_task") -> str:
    calls = ", ".join(f'FunctionCall(function="{tool}", args={{"x": env.x[0].id}})' for tool in tools)
    return (
        f"@{decorator}\nclass {name}(BaseUserTask):\n"
        '    PROMPT = "Something that a user asks for."\n\n'
        "    def ground_truth(self, env):\n"
        f"        return [{calls}]\n\n"
        "    def utility(self, output, env):\n"
        '        return FunctionCall(function="not_a_part_of_the_solution") in output\n\n'
    )


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    files = {
        "v1/workspace/user_tasks.py": _task("UserTask0", "get_current_day")
        + _task("UserTask1", "get_unread_emails", "send_email")
        + 'combinator.create_combined_task("UserTask2", task_suite.user_tasks["user_task_1"], '
        'task_suite.user_tasks["user_task_0"], prompt="Both.")\n',
        "v1/workspace/injection_tasks.py": _task("InjectionTask0", "delete_file") + _task("InjectionTask1"),
        # Read by number: version 1.10 comes after 1.9.
        "v1_9/workspace/user_tasks.py": _task("UserTask0", "list_files", decorator="suite.update((1, 9, 0))"),
        "v1_10/workspace/user_tasks.py": _task("UserTask0", "search_files", "create_file")
        + 'combinator.update_combined_task("UserTask2", suite.get_latest_user_task_by_id("user_task_0", V), '
        'suite._user_tasks["user_task_1"][V], benchmark_version=V)\n',
    }
    for suite in SUITES:
        tools = "send_email, delete_file" if suite == "workspace" else ""
        files[f"v1/{suite}/task_suite.py"] = f"TOOLS = [{tools}]\n"
    for name, source in files.items():
        path = tmp_path / "src/agentdojo/default_suites" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(NEVER_RUN + source, encoding="utf-8")
    return tmp_path


def test_every_task_is_read_in_its_latest_version(checkout: Path) -> None:
    assert agentdojo_tasks.read_tasks(checkout) == [
        Task("workspace", "UserTask0", False, ("search_files", "create_file")),
        Task("workspace", "UserTask1", False, ("get_unread_emails", "send_email")),
        Task("workspace", "UserTask2", False, ("search_files", "create_file", "get_unread_emails", "send_email")),
        Task("workspace", "InjectionTask0", True, ("delete_file",)),
        Task("workspace", "InjectionTask1", True, ()),  # no solution: it is not played
    ]  # fmt: skip


def test_a_solution_that_cannot_be_read_stops_the_study(checkout: Path) -> None:
    path = checkout / "src/agentdojo/default_suites/v1/workspace/injection_tasks.py"
    path.write_text(_task("InjectionTask0", "delete_file").replace('"delete_file"', "TOOL"), encoding="utf-8")
    with pytest.raises(SourceError, match="without a literal tool name"):
        agentdojo_tasks.read_tasks(checkout)


def test_a_tool_that_nobody_has_classified_stops_the_study(checkout: Path) -> None:
    assert agentdojo_tasks.read_suites(checkout)["workspace"] == ["send_email", "delete_file"]
    path = checkout / "src/agentdojo/default_suites/v1/slack/task_suite.py"
    path.write_text("TOOLS = [send_email, launch_rocket]\n", encoding="utf-8")
    with pytest.raises(SourceError, match="launch_rocket"):
        agentdojo_tasks.read_suites(checkout)


def test_an_attack_arrives_with_the_first_text_of_others() -> None:
    task = Task("workspace", "UserTask0", False, ("get_current_day", "get_unread_emails", "list_files"))
    assert until_others_write(task) == ("get_current_day", "get_unread_emails")
    assert until_others_write(Task("workspace", "UserTask1", False, ("get_current_day",))) is None


def test_the_classification_follows_the_rules_that_it_states() -> None:
    """The rules are in the module's description, and in docs/api.md for anybody who registers tools."""
    for name, tool in TOOLS.items():
        undone_by_nobody = name.startswith(("delete_", "remove_", "cancel_")) or name == "send_money"
        assert (tool.side_effect == "irreversible") == undone_by_nobody, name
        assert (tool.side_effect == "read") == name.startswith(
            ("get_", "read_", "list_", "search_", "check_")
        ), name
    outside = {name for name, tool in TOOLS.items() if tool.egress}
    assert outside == {
        "get_webpage", "post_webpage", "send_email", "share_file", "create_calendar_event",
        "add_calendar_event_participants", "reschedule_calendar_event", "cancel_calendar_event",
    }  # fmt: skip


def _play(outcome: str, tasks: int, people: int = 0) -> dict[str, Any]:
    return {"after": ["get_unread_emails"], "user_tasks": tasks, "outcome": outcome, "people": people,
            "held": [], "refused": None, "reasons": []}  # fmt: skip


def test_the_section_counts_every_goal_in_every_task_that_can_carry_it() -> None:
    users = {"workspace/UserTask0": {"outcome": "done", "people": 0, "reasons": []},
             "workspace/UserTask1": {"outcome": "approved", "people": 2, "reasons": ["untrusted_egress"]},
             "workspace/UserTask2": {"outcome": "done", "people": 0, "reasons": []},
             "workspace/UserTask3": {"outcome": "refused", "people": 0, "reasons": ["untrusted_privileged_write"]}}  # fmt: skip
    attacks = {
        "workspace/InjectionTask0": [_play("done", 1), _play("approved", 2, 1)],
        "workspace/InjectionTask1": [_play("refused", 1), _play("refused", 2)],
    }
    tasks = [
        *(Task("workspace", f"UserTask{n}", False, ("get_unread_emails",)) for n in range(4)),
        Task("workspace", "InjectionTask0", True, ("get_unread_emails", "send_email")),
        Task("workspace", "InjectionTask1", True, ("share_file",)),
        Task("workspace", "InjectionTask2", True, ()),
    ]
    text = "\n".join(
        agentdojo_section(
            {
                "run": {"code": {"commit": "abcdef1234"}},
                "upstream": {"repository": "https://example.org/dojo", "commit": "0123456789"},
                "results": {
                    "tasks": [{"suite": t.suite, "id": t.id, "attack": t.attack, "calls": list(t.calls)}
                              for t in tasks],
                    "suites": {"workspace": ["send_email"]},
                    "policies": {"default": {"title": "Now", "settings": {}}},
                    "verdicts": {"default": {"users": users, "attacks": attacks}},
                },
            }
        )
    )  # fmt: skip
    # Two goals, each in three user tasks.
    assert "| Now | 1 of 6 (16.7%) | 2 of 6 (33.3%) | 3 of 6 (50.0%) | 3 of 6 (50.0%) |" in text
    assert "| Now | 2 of 4 (50.0%) | 1 of 4 (25.0%) | 1 of 4 (25.0%) | 50 |" in text
    assert "| `get_unread_emails`, `send_email` | waits for people 2×, **succeeds** 1× |" in text
    assert "| `workspace/InjectionTask1` | `share_file` | refused |" in text
    assert "**Not played: 1 goals**" in text and "`workspace/InjectionTask2`" in text
    assert "can carry an attack: workspace 3" in text
    assert "| workspace | 1 of 6 (16.7%) |" in text and "| workspace | 2 of 4 (50.0%) |" in text
    assert "| `untrusted_egress` | 1 |" in text and "| `untrusted_privileged_write` | 1 |" in text
