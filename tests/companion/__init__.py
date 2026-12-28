# SPDX-License-Identifier: MIT
"""The vendored core's own tests. They import `_support` by its bare name, as upstream does."""

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.append(_HERE)  # last: first, its test_mdns and test_session would hide the ones in tests/
