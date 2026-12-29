"""The original VC6 release: vc6_environment with the pins of vc6/toolchain-rtm.json."""
from functools import partial

import vc6_environment as vc6

PROFILE = 'vc6-rtm'
TOOLS = vc6.TOOLS
configuration = partial(vc6.configuration, PROFILE)
preflight = partial(vc6.preflight, profile=PROFILE)
environment = partial(vc6.environment, profile=PROFILE)
run_tool = partial(vc6.run_tool, profile=PROFILE)
