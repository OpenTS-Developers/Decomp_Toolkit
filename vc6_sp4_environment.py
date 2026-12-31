"""VC6 with Service Pack 4: vc6_environment with the pins of vc6/toolchain-sp4.json."""
from functools import partial

import vc6_environment as vc6

PROFILE = 'vc6-sp4'
TOOLS = vc6.TOOLS
configuration = partial(vc6.configuration, PROFILE)
preflight = partial(vc6.preflight, profile=PROFILE)
environment = partial(vc6.environment, profile=PROFILE)
run_tool = partial(vc6.run_tool, profile=PROFILE)
