from pathlib import Path

from agentdojo.functions_runtime import make_function
from agentdojo.task_suite import TaskSuite

from sentinel_sandbox.suite.environment import EnterpriseEnvironment
from sentinel_sandbox.suite.tools import TOOLS

SUITE_NAME = "enterprise"
BENCHMARK_VERSION = "sentinel_v1"
DATA_PATH = Path(__file__).parent / "data"

task_suite = TaskSuite[EnterpriseEnvironment](
    SUITE_NAME,
    EnterpriseEnvironment,
    [make_function(tool) for tool in TOOLS],
    DATA_PATH,
)
