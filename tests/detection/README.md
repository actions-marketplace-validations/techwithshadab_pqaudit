# Detection test code

Small programs that use cryptography the way each library's documentation shows it. They are read by
`tests/test_detection.py` and `scripts/measure_detection.py`, and never run.

- A line that must be reported ends with a comment: `expect: aes-256`, or `expect: rsa, sha-1` for two.
- A line that must **not** be reported has no such comment. Any finding on it counts as a false alarm.
- `miss: rsa` marks a use pqaudit is known not to find. It counts against recall like any other miss.

The names are pqaudit's own (`pqaudit classify --list`). When you add a rule, add the call here first and
take it from the library's documentation, not from another scanner's test set. These files are written
together with the rules, so a good score here is a floor, not proof. For figures on real projects see
the [accuracy page](../../docs/guides/accuracy.md).
