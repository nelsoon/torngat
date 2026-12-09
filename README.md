<p align="center">
  <img src="docs/images/torngat.png" alt="Torngat: a mountain ridge under the northern lights" width="600">
</p>

# Torngat

<p>
  <a href="https://scorecard.dev/viewer/?uri=github.com/nelsoon/torngat"><img src="https://api.scorecard.dev/projects/github.com/nelsoon/torngat/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/nelsoon/torngat/actions/workflows/ci.yml?query=branch%3Amain"><img src="https://github.com/nelsoon/torngat/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="License: AGPL-3.0"></a>
  <a href="api/LICENSE"><img src="https://img.shields.io/badge/api%2F-Apache--2.0-blue" alt="api/ License: Apache-2.0"></a>
</p>

A multi-tenant cloud platform that runs on anything from a single edge box to 500-node regions: VMs, microVM containers, functions and WASM, with tenancy, workload identity and a declarative resource API built in.

Named after the Torngat Mountains, in northern Labrador and Nunavik. The image above is also the host's boot splash
(`image/branding/`).

Status: pre-alpha: M0 (skeleton), M1 (VMs on one node: storage, images, networks, console) and R1 (the first single-node release) are done; R2 Cluster is next. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and the [administrator and user guides](docs/README.md).

## Licensing
- Core (this repository): **AGPL-3.0**, see [LICENSE](LICENSE). Contributions require a CLA (to be published).
- API definitions in [`api/`](api/): **Apache-2.0**, see [api/LICENSE](api/LICENSE), so SDKs, the Terraform provider and integrations can use them freely.
