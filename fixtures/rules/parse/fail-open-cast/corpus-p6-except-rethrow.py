# SPDX-License-Identifier: Apache-2.0
# Negative fixture: except re-raises, so the handler fails closed
# (issue #118 p6). Python `raise` is not the throw-exclusion token; the
# handler stays quiet because no permissive return follows.

def load(raw):
    try:
        cfg = parse(raw)
    except Exception:
        raise
