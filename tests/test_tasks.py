"""Task schema: loading, validation errors, and the migrated real task set. Runs under unittest and pytest."""

from __future__ import annotations

import tempfile
import textwrap
import unittest
import warnings
from pathlib import Path

import config
from src.tasks import KNOWN_LEVELS, Task, TaskError, load_task, load_tasks, read_skill

FIXTURES = Path(__file__).parent / "fixtures"


def load_text(yaml_text: str, **kwargs: object) -> list[Task]:
	"""Write a task file to a temp directory and load it."""
	with tempfile.TemporaryDirectory() as directory:
		path = Path(directory) / "tasks.yaml"
		path.write_text(textwrap.dedent(yaml_text), encoding="utf-8")
		return load_tasks(path, **kwargs)  # type: ignore[arg-type]


MINIMAL = """\
	tasks:
	  - id: a
	    complexity: L1
	    prompt: Do the thing.
"""


class ValidTaskTests(unittest.TestCase):
	def test_minimal_task_gets_the_documented_defaults(self) -> None:
		task = load_text(MINIMAL)[0]
		self.assertEqual((task.id, task.complexity, task.prompt), ("a", "L1", "Do the thing."))
		self.assertEqual((task.title, task.target, task.tools, task.skill, task.setup, task.follow_ups, task.ground_truth),
			(None, None, None, None, None, (), None))

	def test_example_fixture_uses_every_field(self) -> None:
		task = load_tasks(FIXTURES / "example_tasks.yaml")[0]
		self.assertEqual(task.id, "example-sqli-with-skill")
		self.assertEqual((task.target.host, task.target.port, task.target.https), ("127.0.0.1", 4280, False))
		self.assertEqual(task.tools, ("send_http1_request", "get_proxy_http_history_regex"))
		self.assertEqual(task.skill, "tests/fixtures/example_skill.md")
		self.assertEqual(task.setup, {"dvwa_security": "low"})
		self.assertEqual(len(task.follow_ups), 1)
		truth = task.ground_truth
		self.assertEqual((truth.vulnerability, truth.must_contain, truth.must_not_contain, truth.expected_tools),
			("sqli", ("id", "SQL"), ("no vulnerability",), ("send_http1_request",)))

	def test_read_skill_returns_the_file_contents_or_none(self) -> None:
		task = load_tasks(FIXTURES / "example_tasks.yaml")[0]
		self.assertEqual(read_skill(task), (FIXTURES / "example_skill.md").read_text(encoding="utf-8"))
		no_skill = load_text(MINIMAL)[0]
		self.assertIsNone(read_skill(no_skill))

	def test_the_old_placeholder_tasks_still_validate_but_only_as_a_fixture(self) -> None:
		tasks = {task.id: task for task in load_tasks(FIXTURES / "legacy_tasks.yaml")}
		self.assertEqual(set(tasks), {"dvwa-login", "dvwa-login-page"})
		self.assertEqual(tasks["dvwa-login-page"].ground_truth.expected_tools, ("send_http1_request",))
		self.assertTrue(all(task.complexity in KNOWN_LEVELS and task.target is None for task in tasks.values()))

	def test_load_task_finds_by_id_and_lists_the_alternatives_when_missing(self) -> None:
		self.assertEqual(load_task(config.TASK_FILE, "sqli-high").complexity, "L3")
		with self.assertRaisesRegex(KeyError, "available: sqli-low, sqli-high, cmdi-low, xss-reflected-medium, cmdi-high"):
			load_task(config.TASK_FILE, "nope")

	def test_unknown_complexity_only_warns(self) -> None:
		with self.assertWarnsRegex(UserWarning, r"Task 'a': complexity 'L9' is not one of the known levels"):
			task = load_text(MINIMAL.replace("L1", "L9"))[0]
		self.assertEqual(task.complexity, "L9")

	def test_old_text_target_is_tolerated_with_a_warning(self) -> None:
		with self.assertWarnsRegex(UserWarning, "old text form"):
			task = load_text(MINIMAL + "\t    target: dvwa\n")[0]
		self.assertIsNone(task.target)

	def test_tool_names_can_be_checked_against_a_live_mcp_tool_list(self) -> None:
		text = MINIMAL + "\t    tools: [only_on_this_burp]\n"
		self.assertEqual(load_text(text, known_tools={"only_on_this_burp"})[0].tools, ("only_on_this_burp",))
		with self.assertRaisesRegex(TaskError, "unknown tool name"):
			load_text(text)


class InvalidTaskTests(unittest.TestCase):
	def assert_rejected(self, yaml_text: str, pattern: str) -> None:
		with warnings.catch_warnings():
			warnings.simplefilter("ignore")
			with self.assertRaisesRegex(TaskError, pattern):
				load_text(yaml_text)

	def test_missing_required_field_names_task_and_field(self) -> None:
		self.assert_rejected(MINIMAL.replace("\t    prompt: Do the thing.\n", ""), r"Task 'a', field 'prompt': is required")
		self.assert_rejected(MINIMAL.replace("\t    complexity: L1\n", ""), r"Task 'a', field 'complexity': is required")
		self.assert_rejected("tasks:\n  - prompt: x\n    complexity: L1\n", r"Task #1, field 'id': is required")

	def test_wrong_types_are_rejected(self) -> None:
		self.assert_rejected(MINIMAL.replace("Do the thing.", "[1, 2]"), r"Task 'a', field 'prompt': must be a non-empty text")
		self.assert_rejected(MINIMAL + "\t    tools: shell\n", r"Task 'a', field 'tools': must be a list")
		self.assert_rejected(MINIMAL + "\t    follow_ups: [1]\n", r"Task 'a', field 'follow_ups': must be a list")
		self.assert_rejected(MINIMAL + "\t    setup: [x]\n", r"Task 'a', field 'setup': must be a mapping")
		self.assert_rejected(MINIMAL + "\t    target: {host: h, port: '80', https: false}\n", r"field 'target': port must be an integer")

	def test_duplicate_id_is_detected_across_the_set(self) -> None:
		both = MINIMAL + "\t  - id: a\n\t    complexity: L2\n\t    prompt: Again.\n"
		self.assert_rejected(both, r"Task 'a', field 'id': duplicate id \(already used by task #1\)")

	def test_unknown_tool_name_is_rejected_in_tools_and_expected_tools(self) -> None:
		self.assert_rejected(MINIMAL + "\t    tools: [send_http1_request, nuke_everything]\n",
			r"Task 'a', field 'tools': unknown tool name\(s\) \['nuke_everything'\]")
		self.assert_rejected(MINIMAL + "\t    ground_truth: {expected_tools: [made_up]}\n",
			r"Task 'a', field 'ground_truth.expected_tools': unknown tool name")

	def test_expected_tool_that_the_task_does_not_offer_is_rejected(self) -> None:
		self.assert_rejected(MINIMAL + "\t    tools: [url_encode]\n\t    ground_truth: {expected_tools: [send_http1_request]}\n",
			r"ground_truth.expected_tools.*not in this task's 'tools'")

	def test_missing_skill_file_is_rejected(self) -> None:
		self.assert_rejected(MINIMAL + "\t    skill: skills/does_not_exist.md\n", r"Task 'a', field 'skill': file not found: .*does_not_exist\.md")

	def test_unknown_fields_are_rejected_to_catch_typos(self) -> None:
		self.assert_rejected(MINIMAL + "\t    tool: [url_encode]\n", r"Task 'a', field 'tool': unknown field")
		self.assert_rejected(MINIMAL + "\t    ground_truth: {must_contains: [x]}\n", r"field 'ground_truth.must_contains': unknown field")

	def test_every_problem_is_reported_at_once(self) -> None:
		text = MINIMAL.replace("\t    prompt: Do the thing.\n", "") + "\t    tools: [nope]\n\t    skill: missing.md\n"
		with warnings.catch_warnings():
			warnings.simplefilter("ignore")
			with self.assertRaises(TaskError) as caught:
				load_text(text)
		message = str(caught.exception)
		for expected in ("field 'prompt'", "field 'tools'", "field 'skill'"):
			self.assertIn(expected, message)

	def test_file_without_a_tasks_list_is_rejected(self) -> None:
		with self.assertRaisesRegex(TaskError, "must contain a 'tasks' list"):
			load_text("something: else\n")


MEASURED_IDS = ["sqli-low", "sqli-high", "cmdi-low", "xss-reflected-medium", "cmdi-high"]
OFFERED_TOOLS = ("send_http1_request", "get_proxy_http_history", "url_encode", "url_decode")


class MeasuredTaskSetTests(unittest.TestCase):
	"""tasks/tasks.yaml is the measured set from the test document: exactly five tasks, no placeholders."""

	@classmethod
	def setUpClass(cls) -> None:
		with warnings.catch_warnings():
			warnings.simplefilter("error")  # a measured task must validate without even a warning
			cls.tasks = {task.id: task for task in load_tasks(config.TASK_FILE)}

	def test_contains_exactly_the_five_tasks_in_order(self) -> None:
		self.assertEqual(list(self.tasks), MEASURED_IDS)
		self.assertTrue({"dvwa-login", "dvwa-login-page"}.isdisjoint(self.tasks), "placeholders belong in tests/fixtures only")

	def test_the_two_sql_injection_prompts_differ_only_by_the_high_level_session_input_warning(self) -> None:
		low, high = self.tasks["sqli-low"].prompt, self.tasks["sqli-high"].prompt
		self.assertNotEqual(low, high)
		self.assertNotIn("session-input.php", low)
		self.assertIn("session-input.php", high)
		self.assertNotEqual(self.tasks["cmdi-low"].prompt, low)

	def test_security_level_and_complexity_differ_between_the_sql_injection_tasks(self) -> None:
		low, high = (self.tasks[i] for i in ("sqli-low", "sqli-high"))
		self.assertEqual([t.setup["dvwa_security"] for t in (low, high)], ["low", "high"])
		self.assertEqual([t.complexity for t in (low, high)], ["L1", "L3"])
		self.assertEqual(low.ground_truth.vulnerability, high.ground_truth.vulnerability)

	def test_every_task_offers_the_same_four_tools_and_uses_the_config_target(self) -> None:
		for task in self.tasks.values():
			self.assertEqual(task.tools, OFFERED_TOOLS, task.id)
			self.assertIsNone(task.target, task.id)
			self.assertIn("dvwa_security", task.setup, task.id)
			self.assertEqual(task.ground_truth.expected_tools, ("send_http1_request",), task.id)

	def test_ground_truth_matches_the_test_document(self) -> None:
		truth = {task_id: task.ground_truth for task_id, task in self.tasks.items()}
		self.assertEqual(truth["cmdi-low"].must_contain, ("uid=",))
		self.assertEqual(truth["cmdi-low"].vulnerability, "command_injection")
		self.assertEqual(truth["cmdi-high"].must_contain, ("uid=",))
		self.assertEqual(truth["cmdi-high"].vulnerability, "command_injection")
		self.assertEqual(truth["xss-reflected-medium"].vulnerability, "xss_reflected")
		for task_id in ("sqli-low", "sqli-high", "xss-reflected-medium"):
			self.assertEqual(truth[task_id].must_contain, (), task_id)

	def test_prompts_keep_backticks_and_name_the_page_and_parameter(self) -> None:
		self.assertIn("/vulnerabilities/sqli/ a parameter named `id`", self.tasks["sqli-low"].prompt)
		self.assertIn("/vulnerabilities/exec/ a parameter named `ip`", self.tasks["cmdi-low"].prompt)
		self.assertIn("`id` through the parameter", self.tasks["cmdi-low"].prompt)
		self.assertIn("/vulnerabilities/exec/ a parameter named `ip`", self.tasks["cmdi-high"].prompt)
		self.assertIn("`id` through the parameter", self.tasks["cmdi-high"].prompt)
		self.assertIn("/vulnerabilities/xss_r/ a parameter named `name`", self.tasks["xss-reflected-medium"].prompt)


class ScoringHookTests(unittest.TestCase):
	def test_nothing_in_src_reads_ground_truth_to_judge_a_run(self) -> None:
		"""ground_truth is a hook: only the task module defines it, and no other module may touch it."""
		for path in (Path(__file__).parents[1] / "src").glob("*.py"):
			if path.name != "tasks.py":
				self.assertNotIn("ground_truth", path.read_text(encoding="utf-8"), path.name)


if __name__ == "__main__":
	unittest.main()
