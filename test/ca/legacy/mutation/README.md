# Mutation testing

This deterministic mutation harness injects one fault per TMO invariant and requires the validator to kill every mutant by returning INVALID. It complements the fast-check generative suite by verifying that weakening each critical invariant is observable to the tests.

Mutants cover LE-101 through LE-107 plus broken source addressability. `npm run test:ca:historical` executes deterministic tests, property-based tests, and mutation tests.
