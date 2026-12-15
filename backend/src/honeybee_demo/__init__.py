"""Enterprise demo: synthetic protected services, a seeded tenant and an attack scenario.

* :mod:`honeybee_demo.services` stands in for a customer's internal systems (CRM, payments,
  e-mail, documents, agent memory). It holds synthetic data only, never sends anything
  outside itself, and accepts a call only with the service credential that the gateway
  brokers *and* a fresh, single-use decision receipt signed by Honeybee.
* :mod:`honeybee_demo.receipts` is the reference receipt verifier a protected resource uses.
* :mod:`honeybee_demo.seed` configures a tenant through the public admin API.
* :mod:`honeybee_demo.scenario` plays compromised agents and a SOC analyst against the
  gateway and checks every outcome against the expected one.
* ``python -m honeybee_demo {services,seed,run}`` runs them; see ``docs/demo-scenario.md``.

The services, their data and the receipt verifier stand for the customer's side: they import
nothing from ``honeybee`` (enforced by ``tests/unit/test_module_isolation.py``). The seed and
the scenario talk to Honeybee over HTTP only, like any customer integration; the scenario uses
the reference delegation-token issuer, as a customer backend would.
"""
