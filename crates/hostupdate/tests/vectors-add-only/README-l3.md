# `l3-` vectors (a signature entry with padding inside dwLength)

The `l2-` UKI (same sections, same builder, `make_l2.py` unchanged) signed so that its certificate
table entry has the shape measured on a real image: one WIN_CERTIFICATE whose `dwLength` is 2000 =
8 header bytes + 1985 bytes of DER PKCS#7 + 7 zero bytes of padding counted inside `dwLength`; the
entry ends the file. The older vectors have the DER length plus 8 not a multiple of 8 as well
(1982 + 8 = 1990), but the `sbsign` used to make them writes the padding after the entry, outside
`dwLength`, so none of them had padding inside it.

Made with `python3 -I make_l3.py DIR` (`DIR` holds `pcr.pem`; a new throwaway key, deleted at the
end; `sbsign`, OpenSSL; `sbverify` accepts the UKI). The subject has one more character than
`l2-`'s, which makes the DER 1985 bytes (the script makes keys until it is). This `sbsign` leaves
`dwLength` at 8 + DER length, so the script sets it to the table's size afterwards: no signed
byte changes (Authenticode excludes the certificate table), the signature is `sbsign`'s own.

| File | What |
|------|------|
| `l3-image.crt` | The signing certificate (RSA 3072, `CN=hostupdate test l3 images signing`) |
| `l3-uki.efi` | The UKI, signed by `l3-image.crt`, `dwLength` 2000 with 7 bytes of padding inside |
| `l3-verity-sig.json` | The root hash's signature partition JSON, signed by `l3-image.crt` |
