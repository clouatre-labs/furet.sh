# SPDX-License-Identifier: Apache-2.0
# Positive fixture: bare except swallows the parse failure and returns a
# 5+-digit fallback default (issue #118 p6, .py path scope). Note: the
# parse call must be a standalone `parse` token — `parse_config` would
# not match the \bparse\b word boundary.

def retries(raw):
    try:
        cfg = parse(raw)
    except Exception:
        return 99999
