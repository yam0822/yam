"""yam: solve beginner and intermediate CTF challenges."""

__version__ = "2.0.0a4"

# Load the engine first: it registers the checks, and their order matters.
from . import engine  # noqa: E402,F401
