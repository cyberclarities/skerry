"""Suite-wide test setup.

LOCAL_MFA_REQUIRED defaults to true, which would stop every test that signs
in with a password at the authenticator step. It is off for the suite; the
MFA tests in test_review_2026_12_17.py turn it back on per app. Set here,
before any test module imports app.config, because Config reads the
environment once at import.
"""

import os

os.environ.setdefault("LOCAL_MFA_REQUIRED", "false")
