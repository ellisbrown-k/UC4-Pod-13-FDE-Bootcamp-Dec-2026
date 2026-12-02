# Provenance: UC4

This pack is synthetic. It was generated from a seeded model of a fictional insurer so that every pod gets the same data and coaches know what is in it.

## Shared across all packs

- Calderwick Mutual, its staff, agencies, vendors (Relaywise, Brightdesk, Insightory) and customers are invented.
- Names come from the Faker library. Any resemblance to a real person is coincidence.
- Phones are +1-NXX-555-01XX. Email domains are .example. IP addresses and ASNs are documentation ranges.
- Scale: Calderwick has 2.8 million policyholders; this world holds a 120,000-person sample. Counts in the data are counts in this world, not Calderwick's real totals.
- The attack story is modeled on public reporting about ShinyHunters-linked campaigns (Google Threat Intelligence, Huntress, 2024 to 2026). No real indicators of compromise are used.

## Follows real formats

- Okta System Log event shape and event type names (user.session.start, user.authentication.sso, user.mfa.factor.activate, user.mfa.factor.reset_all, group.user_membership.add, device.enrollment.create). Confirm names against current Okta docs.
- CrowdStrike Falcon alert concepts (product, tactic, technique, status). Field names are simplified.

## Invented or simplified

- Calls, transcripts and simulator replies are invented. The simulators replace a real phone system and Teams.
- The Okta log keeps only sign-in, MFA, enrollment and group events, and only about half of users sign in each day.
- Airport, VPN, home and mobile addresses are documentation ranges with assigned locations.
