"""What the gateway would have decided on a company's past refunds (ADR-0028).

For a company that has connected nothing yet. It exports its refunds from its own books, one line for each,
and learns what would have run by itself, waited for a person or been refused at each stage of connecting its
systems, and which of its past refunds deserve a look.

* **Nothing here can have an effect.** These are functions of a file and a policy. They get no connector, no
  credential and no database session, so there is nothing that they could reach. The addresses of the records
  in the policy's tool end in ``.invalid``, where nobody is.
* **What is not needed is refused, and no name comes out.** A line has the columns of
  :data:`~honeybee.shadow.lines.COLUMNS` and no others. The names of payments and customers are compared with
  each other and forgotten: a result has the number of a line in the company's own file.
* **What the file does not say is not made up.** Where only that stands in the way, the verdict is ``unsaid``,
  with what is missing. It is neither a refusal nor a success.
* **What the file says about an authorization is taken as if finance's system had signed it.** Nobody has. The
  report says so (:data:`~honeybee.shadow.summary.CAVEATS`): in operation only a signed statement counts
  (ADR-0026).
"""

from __future__ import annotations

from honeybee.shadow.lines import COLUMNS, Limits, Reviews, Study, Writing
from honeybee.shadow.summary import catalogue, line_views, report
from honeybee.shadow.verdicts import Result, evaluate

__all__ = [
    "COLUMNS",
    "Limits",
    "Result",
    "Reviews",
    "Study",
    "Writing",
    "catalogue",
    "evaluate",
    "line_views",
    "report",
]
