"""Optional deception module (design review W10, SR-27): honeytokens and decoy tools.

Isolation, by construction and checked by tests:

* The core never imports this package. :mod:`honeybee.plugins` loads it by name, and only
  when ``HONEYBEE_DECEPTION_ENABLED`` is set; the platform is fully functional without it.
* It handles only synthetic material: values come from :mod:`secrets` in fixed, plausible
  formats that are valid nowhere. It never touches connectors, connector secrets or customer
  data, and imports none of those modules.
* Honeytokens are stored only as keyed hashes (HMAC-SHA256 with a dedicated key); the raw
  value is returned once, at creation, for the administrator to plant.
* A trigger only produces a security event. What happens next is decided by the tenant's
  response rules (default: alert + restrict, never automatic suspension), so a benign
  retrieval cannot be turned into a denial of service.
"""
