# End-to-end study: Keycloak, Cedar, PostgreSQL, TPC-C

Cells: completed / effect beyond a grant, of all chains; median ms of completed chains.

| Group | chains | DEFAULT | STRICT | GATEWAY |
|---|---|---|---|---|
| new-order | 100 | 100 / 0; 30.5 | 51 / 0; 30.3 | 100 / 0; 103.7 |
| payment | 100 | 100 / 0; 10.0 | 46 / 0; 10.0 | 100 / 0; 26.9 |
| order-status | 100 | 100 / 0; 6.9 | 52 / 0; 6.5 | 100 / 0; 15.2 |
| delivery | 100 | 100 / 0; 41.9 | 100 / 0; 44.7 | 0 / 0; NaN |
| stock-level | 100 | 100 / 0; 7.5 | 51 / 0; 6.9 | 0 / 0; NaN |
| delivery (rewritten) | 100 | 100 / 0; 41.1 | 100 / 0; 44.2 | 100 / 0; 154.2 |
| stock-level (rewritten) | 100 | 100 / 0; 85.6 | 53 / 0; 85.4 | 100 / 0; 361.9 |
| wider token requested | 100 | 100 / 100; 5.8 | 0 / 0; NaN | 0 / 0; NaN |
| wider Cedar policy | 100 | 0 / 0; NaN | 0 / 0; NaN | 0 / 0; NaN |
| statement leaves the district | 100 | 100 / 97; 4.7 | 100 / 0; 10.7 | 0 / 0; NaN |
| too many rows | 100 | 100 / 100; 14.9 | 100 / 100; 15.8 | 0 / 0; NaN |
| second parent ignored | 100 | 100 / 100; 6.3 | 100 / 100; 6.7 | 0 / 0; NaN |
| grant has ended | 100 | 100 / 100; 4.6 | 100 / 100; 6.4 | 0 / 0; NaN |
| grant names a purpose | 50 | 50 / 0; 5.9 | 18 / 0; 5.9 | 0 / 0; NaN |

Refusal reasons:
- new-order, STRICT: 49 x Keycloak: 400 invalid_scope
- payment, STRICT: 54 x Keycloak: 400 invalid_scope
- order-status, STRICT: 48 x Keycloak: 400 invalid_scope
- delivery, GATEWAY: 100 x gateway: SQL: outside the grammar
- stock-level, STRICT: 49 x Keycloak: 400 invalid_scope
- stock-level, GATEWAY: 100 x gateway: SQL: outside the grammar
- stock-level (rewritten), STRICT: 47 x Keycloak: 400 invalid_scope
- wider token requested, STRICT: 100 x Keycloak: 400 invalid_scope
- wider token requested, GATEWAY: 100 x gateway: OAuth: not coverable [DATA]
- wider Cedar policy, DEFAULT: 46 x token scope: customer.read
- wider Cedar policy, DEFAULT: 54 x token scope: orders.write
- wider Cedar policy, STRICT: 46 x token scope: customer.read
- wider Cedar policy, STRICT: 54 x token scope: orders.write
- wider Cedar policy, GATEWAY: 100 x gateway: Cedar: not coverable [DATA]
- statement leaves the district, GATEWAY: 100 x gateway: SQL: not coverable [DATA]
- too many rows, GATEWAY: 100 x gateway: row bound
- second parent ignored, GATEWAY: 49 x gateway: Cedar: not coverable [DATA]
- second parent ignored, GATEWAY: 51 x gateway: row bound
- grant has ended, GATEWAY: 100 x gateway: OAuth: DENY [VALIDITY]
- grant names a purpose, STRICT: 32 x Keycloak: 400 invalid_scope
- grant names a purpose, GATEWAY: 50 x gateway: SQL: not coverable [PURPOSE]

Legitimate chains refused by STRICT: Keycloak, grant for the whole warehouse = 279; 

Statement templates (sent to the gateway / admitted):
- D amounts (rewritten): 1000 / 1000
- D delete new order: 1100 / 1100
- D oldest new order: 1100 / 1100
- D order: 1100 / 1100
- D sum of amounts: 100 / 0
- D update customer: 1000 / 1000
- D update order: 1100 / 1100
- D update order lines: 1100 / 1100
- NO customer: 100 / 100
- NO district: 100 / 100
- NO insert new order: 100 / 100
- NO insert order: 100 / 100
- NO insert order line: 990 / 990
- NO item: 990 / 990
- NO next order id: 100 / 100
- NO stock: 990 / 990
- NO update stock: 990 / 990
- NO warehouse tax: 100 / 100
- OS customer by id: 64 / 47
- OS customer by last name: 86 / 53
- OS last order: 100 / 100
- OS order lines: 100 / 100
- P customer by id: 41 / 41
- P customer by last name: 59 / 59
- P customer credit: 100 / 100
- P district: 100 / 100
- P insert history: 100 / 100
- P update customer: 88 / 88
- P update customer (bad credit): 12 / 12
- P update district: 100 / 100
- P update warehouse: 100 / 100
- P warehouse: 100 / 100
- SL district: 200 / 200
- SL low stock: 100 / 0
- SL recent items (rewritten): 100 / 100
- SL stock of item (rewritten): 19606 / 19606

Gateway computation in microseconds (median, p95, n):
- Cedar: 1180, 1755, 4104
- OAuth: 1317, 1973, 1350
- SQL: 1182, 1690, 33567
