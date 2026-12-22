# ML-DSA vectors

`tokens-ml-dsa-1.json`: our own, made by `../make-ml-dsa-vectors.py` and signed by OpenSSL 3.5.5, whose
ML-DSA is another implementation than the one that verifies (aws-lc).

Not here yet: the published examples of RFC 9964. They sign a text and not our claims, so their place is
`../../src/token/tests.rs`, beside those of RFC 7515; a file of theirs goes here, with its source.
