`core-v0-contract.json` records the effective core schema at source commit
`f67e4bd416c06dba0e66960c5b4de9bed351c9bc`, before its 17 development change sets were
consolidated, with the obsolete `TARGET_IDP_ALIAS` duplicate intentionally excluded. The current
API displays the authoritative `TARGET_IDP_ALIAS_SNAPSHOT` instead. This contract contains 12 tables,
137 columns, and 26 indexes/unique constraints.
Column entries include the logical type, nullability, primary key, default, and SQL Server Unicode
rule. SQL Server also requires filtered unique capability/session indexes, checked in generated DDL
and the opt-in JDBC fixture.

This is a preservation contract for the current initial schema, not an old-schema upgrade fixture.
`SetupSchemaTest` reads it independently of the changelog, compares all definitions for each vendor,
and applies the initial schema twice to an actual H2 database with uniqueness/default checks.
