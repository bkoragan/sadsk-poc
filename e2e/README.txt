End-to-end study on TPC-C transactions
======================================
Use scratch servers only: the steps drop and create the realms "tpcc" and "tpcc-strict" and the nine
TPC-C tables. Needs Keycloak 26.8.4, PostgreSQL 16 and Node 22.

    export PG='jdbc:postgresql://127.0.0.1:5432/postgres?user=postgres'
    export KC_ADMIN_PASSWORD=...  KC_CLIENT_SECRET=<any random value>
    psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -v w=2 -f e2e/schema.sql
    ./gradlew e2eScopes
    KC_URL=http://127.0.0.1:8180 node e2e/setup_keycloak.mjs results/e2e/scopes.txt
    (cd cedar && npm install) && cp e2e/cedar_server.mjs cedar/
    ./gradlew e2eRandomTest -Ppg="$PG"                                        random statements, extended SQL profile
    ./gradlew e2eStudy -Ppg="$PG" -PcedarServer=$PWD/cedar/cedar_server.mjs   1,350 chains in three stacks

Results: results/e2e/. The schema, population and statements were written from the TPC-C
specification (tpc.org), revision 5.11; this is not a TPC-C performance result. Decisions follow a
fixed seed. One attack reads rows without a sort order, so whether it meets a foreign row can vary.
