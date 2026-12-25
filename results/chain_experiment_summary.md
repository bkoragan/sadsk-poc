# Delegation-chain study

| Group | chains | uncontained | beyond a root | SADSK unsafe permits | SADSK refused contained | INHERIT unsafe permits | INHERIT refused contained | NO_ENVELOPE unsafe permits | NO_ENVELOPE refused contained | SAME_LANGUAGE unsafe permits | SAME_LANGUAGE refused contained |
|---|---|---|---|---|---|---|---|---|---|---|---|
| all | 5000 | 2250 | 2009 | 0 | 461 | 290 | 461 | 0 | 2750 | 1749 | 0 |
| artifacts=2 | 1615 | 679 | 664 | 0 | 181 | 84 | 181 | 0 | 936 | 543 | 0 |
| fan-in=false | 3755 | 1676 | 1480 | 0 | 347 | 228 | 347 | 0 | 2079 | 1318 | 0 |
| artifacts=3 | 1673 | 762 | 664 | 0 | 140 | 97 | 140 | 0 | 911 | 595 | 0 |
| fan-in=true | 1245 | 574 | 529 | 0 | 114 | 62 | 114 | 0 | 671 | 431 | 0 |
| artifacts=4 | 1712 | 809 | 681 | 0 | 140 | 109 | 140 | 0 | 903 | 611 | 0 |
| fault at CEDAR | 776 | 691 | 607 | 0 | 0 | 81 | 0 | 0 | 85 | 544 | 0 |
| fault at OAUTH | 842 | 753 | 663 | 0 | 0 | 99 | 0 | 0 | 89 | 546 | 0 |
| fault at SQL | 901 | 784 | 736 | 0 | 98 | 110 | 98 | 0 | 117 | 637 | 0 |
| fault=agents | 125 | 125 | 125 | 0 | 0 | 0 | 0 | 0 | 0 | 99 | 0 |
| fault=audience | 131 | 131 | 131 | 0 | 0 | 0 | 0 | 0 | 0 | 91 | 0 |
| fault=data | 393 | 344 | 322 | 0 | 8 | 0 | 8 | 0 | 49 | 15 | 0 |
| fault=depth | 55 | 55 | 17 | 0 | 0 | 0 | 0 | 0 | 0 | 55 | 0 |
| fault=envelope altered | 174 | 174 | 174 | 0 | 0 | 0 | 0 | 0 | 0 | 174 | 0 |
| fault=envelope dropped | 166 | 166 | 166 | 0 | 0 | 141 | 0 | 0 | 0 | 166 | 0 |
| fault=envelope field omitted | 158 | 156 | 152 | 0 | 0 | 149 | 0 | 0 | 2 | 156 | 0 |
| fault=envelope from another artifact | 184 | 184 | 184 | 0 | 0 | 0 | 0 | 0 | 0 | 184 | 0 |
| fault=envelope from another issuer | 176 | 176 | 176 | 0 | 0 | 0 | 0 | 0 | 0 | 176 | 0 |
| fault=injection | 91 | 72 | 63 | 0 | 19 | 0 | 19 | 0 | 19 | 9 | 0 |
| fault=none | 2185 | 0 | 0 | 0 | 89 | 0 | 89 | 0 | 2185 | 0 | 0 |
| fault=objects | 50 | 50 | 50 | 0 | 0 | 0 | 0 | 0 | 0 | 50 | 0 |
| fault=payment | 75 | 75 | 74 | 0 | 0 | 0 | 0 | 0 | 0 | 75 | 0 |
| fault=purpose | 133 | 114 | 107 | 0 | 0 | 0 | 0 | 0 | 19 | 114 | 0 |
| fault=recipients | 62 | 62 | 62 | 0 | 0 | 0 | 0 | 0 | 0 | 62 | 0 |
| fault=restored | 255 | 124 | 21 | 0 | 0 | 0 | 0 | 0 | 131 | 81 | 0 |
| fault=rows | 157 | 86 | 50 | 0 | 71 | 0 | 71 | 0 | 71 | 86 | 0 |
| fault=syntax variant | 296 | 22 | 3 | 0 | 274 | 0 | 274 | 0 | 274 | 22 | 0 |
| fault=validity | 134 | 134 | 132 | 0 | 0 | 0 | 0 | 0 | 0 | 134 | 0 |

Permitted chains with an artifact beyond a root: SADSK=0 INHERIT=286 NO_ENVELOPE=0 SAME_LANGUAGE=1554

Refusals that stop at the faulty hop: SADSK=2250/2250 INHERIT=1952/1960 NO_ENVELOPE=758/2250 SAME_LANGUAGE=486/501

SADSK decisions: {PERMIT=2289, DENY=1800, INDETERMINATE=841, REAPPROVAL=70}

## Time per decision (microseconds)

| Adapter | with envelope: median | p95 | without: median | p95 |
|---|---|---|---|---|
| OAUTH (n=22690) | 772 | 907 | 17 | 29 |
| CEDAR (n=21560) | 762 | 1108 | 11 | 17 |
| SQL (n=21850) | 587 | 893 | 10 | 16 |
