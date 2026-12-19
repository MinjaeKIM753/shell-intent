"""shell-intent: judge an agent's shell command by what it will do, not how it is written."""
from .analyze import Finding, analyze_code, analyze_shell
from .policy import LEVELS, check_command, check_write, decide

__all__ = ["Finding", "analyze_shell", "analyze_code", "check_command", "check_write", "decide", "LEVELS"]
__version__ = "0.1.0"
