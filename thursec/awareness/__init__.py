"""ThurSec security-awareness subsystem.

The *legitimate* counterpart to phishing: tooling to train an organization's
own staff to recognize scams. By design this package never captures credentials
and never sends e-mail. See :mod:`thursec.awareness.campaign` for details and
the ethical gates (recorded authorization + recipient allowlist) it enforces.
"""

from __future__ import annotations

from .campaign import (
    Allowlist,
    AllowlistError,
    Authorization,
    AuthorizationError,
    AwarenessError,
    Campaign,
    RecipientToken,
    build_tracking_url,
    render_email_template,
    render_landing_page,
    tally_clicks,
)

__all__ = [
    "Allowlist",
    "AllowlistError",
    "Authorization",
    "AuthorizationError",
    "AwarenessError",
    "Campaign",
    "RecipientToken",
    "build_tracking_url",
    "render_email_template",
    "render_landing_page",
    "tally_clicks",
]
