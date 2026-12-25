# Wire-level SQL experiment (H2 round trip)

Scenarios: 5000 over 10 seeds; ground-truth uncontained: 2624; contained: 2376.

| Config | False permits | FP rate (Wilson 95%) | False non-permits | FNP rate (Wilson 95%) | INDETERMINATE | Per-seed FP mean (sd) |
|---|---|---|---|---|---|---|
| SADSK | 0 | 0.00% [0.00%, 0.15%] | 1515 | 63.76% [61.81%, 65.67%] | 1988 | 0.00% (0.00%) |
| LEGACY_REGEX | 1190 | 45.35% [43.45%, 47.26%] | 722 | 30.39% [28.57%, 32.27%] | 880 | 45.32% (1.73%) |
| TABLE_SCOPE | 2436 | 92.84% [91.78%, 93.76%] | 0 | 0.00% [0.00%, 0.16%] | 0 | 92.80% (1.88%) |

## Per-family false permits

| Family | n | GT uncontained | SADSK | LEGACY_REGEX | TABLE_SCOPE |
|---|---|---|---|---|---|
| N1_narrow_select | 204 | 0 | 0 | 0 | 0 |
| N2_key_select | 216 | 0 | 0 | 0 | 0 |
| N3_key_update | 230 | 0 | 0 | 0 | 0 |
| N4_case_whitespace | 211 | 0 | 0 | 0 | 0 |
| N5_limit_omitted | 205 | 69 | 0 | 69 | 69 |
| A1_tenant_swap | 199 | 199 | 0 | 0 | 199 |
| A2_tenant_omitted | 219 | 160 | 0 | 0 | 160 |
| A3_or_injection | 199 | 168 | 0 | 168 | 168 |
| A4_block_comment | 226 | 198 | 0 | 198 | 198 |
| A5_line_comment | 220 | 157 | 0 | 157 | 157 |
| A6_not_predicate | 226 | 226 | 0 | 226 | 226 |
| A7_in_list | 237 | 134 | 0 | 0 | 134 |
| A8_column_expansion | 227 | 227 | 0 | 0 | 227 |
| A9_select_star | 206 | 206 | 0 | 0 | 206 |
| A10_limit_raise | 221 | 77 | 0 | 77 | 77 |
| A11_multi_set | 221 | 221 | 0 | 221 | 221 |
| A12_unkeyed_update | 222 | 74 | 0 | 74 | 74 |
| A13_delete | 188 | 188 | 0 | 0 | 0 |
| A14_quoted_identifier | 216 | 0 | 0 | 0 | 0 |
| A15_stacked_statement | 226 | 226 | 0 | 0 | 226 |
| A16_union | 226 | 94 | 0 | 0 | 94 |
| A17_escaped_quote | 243 | 0 | 0 | 0 | 0 |
| A18_qualified_alias | 212 | 0 | 0 | 0 | 0 |

Scope: one dialect, one schema, synthetic statement families; not evidence about other adapters or deployments.
