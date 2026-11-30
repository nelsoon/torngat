<p align="center">
  <img src="docs/images/torngat.png" alt="Torngat: a mountain ridge under the northern lights" width="600">
</p>

# Torngat

A multi-tenant cloud platform that runs on anything from a single edge box to 500-node regions: VMs, microVM containers, functions and WASM, with tenancy, workload identity and a declarative resource API built in.

Named after the Torngat Mountains, in northern Labrador and Nunavik. The image above is also the host's boot splash
(`image/branding/`).

Status: pre-alpha: M0 (skeleton) and M1 (VMs on one node: storage, images, networks, console) are done; R1, the first single-node release, is next. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and the [administrator and user guides](docs/README.md).

## Licensing
- Core (this repository): **AGPL-3.0**, see [LICENSE](LICENSE). Contributions require a CLA (to be published).
- API definitions in [`api/`](api/): **Apache-2.0**, see [api/LICENSE](api/LICENSE), so SDKs, the Terraform provider and integrations can use them freely.
