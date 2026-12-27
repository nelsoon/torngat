# The examples of RFC 9964

`rfc9964-ml-dsa-44.json`, `-65` and `-87`: the JOSE examples of RFC 9964 (ML-DSA for JOSE and COSE),
appendix A.1. Each file is as upstream has it, unchanged.

- Repository: `https://github.com/cose-wg/draft-ietf-cose-dilithium`, the source of the RFC's draft
- Paths: `examples/jose/examples/ML_DSA_44.jose.json`, `ML_DSA_65.jose.json`, `ML_DSA_87.jose.json`
- Commit: `35b817a8914943dc0425d9a98f21dfa65c894816`

Licence: the Revised BSD License, for these three files only. The repository's `CONTRIBUTING.md` puts
its material under the IETF Trust's Legal Provisions (TLP), and RFC 9964's Copyright Notice says the
same. The examples are taken as code components because the TLP's list of code components names JSON;
the RFC does not mark them itself. The legend of TLP section 6.d:

> Copyright (c) 2026 IETF Trust and the persons identified as authors of the code. All rights
> reserved. Redistribution and use in source and binary forms, with or without modification, is
> permitted pursuant to, and subject to the license terms contained in, the Revised BSD License set
> forth in Section 4.c of the IETF Trust's Legal Provisions Relating to IETF Documents
> (https://trustee.ietf.org/license-info).

**Each file holds a private key, and it is a published test key**: its seed (`priv`) is 32 zero
bytes. It protects nothing.
