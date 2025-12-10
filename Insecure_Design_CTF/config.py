# config.py
#
# VULNERABILITY:
# This JWT secret is hard-coded and committed to source control.
# In a real application, secrets should come from a secure secret manager
# or environment variables, not from source code.

JWT_SECRET = "hardcoded-dev-secret-do-not-use-in-prod"  # <--- cryptographic failure
JWT_ALGORITHM = "HS256"

