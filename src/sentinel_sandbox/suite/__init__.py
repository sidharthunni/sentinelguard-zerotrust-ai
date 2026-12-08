"""The `enterprise` task suite, registered with AgentDojo as benchmark version `sentinel_v1`."""

from agentdojo.task_suite.load_suites import register_suite

from sentinel_sandbox.suite import injection_tasks, user_tasks  # noqa: F401  (registers tasks)
from sentinel_sandbox.suite.task_suite import BENCHMARK_VERSION, task_suite

register_suite(task_suite, BENCHMARK_VERSION)

__all__ = ["BENCHMARK_VERSION", "task_suite"]
