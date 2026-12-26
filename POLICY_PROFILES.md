# Security Policy Profiles (v1.3.0)

Module: `cybershield/intelligence/policy_profiles.py`.
10 reusable profiles seeded locally:
1. `soho` — Home and small office
2. `business` — Standard business
3. `finance` — Accounts and finance
4. `corporate` — Corporate workstation
5. `server` — Server environment
6. `manufacturing` — Manufacturing environment
7. `warehouse` — Warehouse and inventory
8. `restricted` — Restricted workstation
9. `offline_isolated` — Offline isolated computer
10. `custom` — Custom organization policy

Resolution precedence: `endpoint` > `group` > `department` > `organization` > `default:business`. Monitoring remains strictly read-only.
