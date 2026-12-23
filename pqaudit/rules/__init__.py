"""What to look for in each language: the calls that use cryptography, and how to read them.

Every rule was written from the documentation of the library it covers. To add one, find the
function or class name in the language's module, decide whether its name says which algorithm
it is (`fixed`) or one of its arguments does (`named`), and add a line to `tests/detection/`.
Python has a parser of its own, so its tables (`python`) are read by `pqaudit.astscan`.
"""

from __future__ import annotations

from .c import C
from .core import Language, Rule
from .dotnet import CSHARP
from .go import GO
from .java import JAVA, KOTLIN
from .javascript import JS
from .php import PHP
from .ruby import RUBY
from .rust import RUST
from .solidity import SOLIDITY
from .swift import SWIFT

__all__ = ["LANGUAGES", "Language", "Rule"]

LANGUAGES: dict[str, Language] = {
    ".java": JAVA, ".kt": KOTLIN, ".kts": KOTLIN, ".scala": KOTLIN, ".go": GO,
    ".c": C, ".h": C, ".cc": C, ".cpp": C, ".cxx": C, ".hpp": C, ".hh": C, ".m": C, ".mm": C,
    ".js": JS, ".mjs": JS, ".cjs": JS, ".jsx": JS, ".ts": JS, ".tsx": JS, ".mts": JS, ".cts": JS,
    ".rs": RUST, ".cs": CSHARP, ".php": PHP, ".rb": RUBY, ".swift": SWIFT, ".sol": SOLIDITY,
}  # fmt: skip
