# weakpack (test fixture)

A deliberately insecure connector pack. It is the scanner's **negative control**:
`tests/unit/test_scan.py` asserts that every rule in `scan/rules.py` fires here,
which is what makes "zero findings on the shipped packs" meaningful evidence
rather than a scanner that simply never fires.

Not discoverable as a real pack — it lives under `tests/fixtures/`, so
`connectors list` and `policy ci` never see it.
