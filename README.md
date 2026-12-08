# PQC_encrypt

A Silica Extension that implements all the algorithms for PQC 2.0 as expressed by the NSA of the US government.

The CNSA 2.0 cryptographic algorithms, written in pure [Silica](https://github.com/Silica-Language-and-Compiler/silica):

| Purpose | Algorithm |
|---|---|
| Key establishment | ML-KEM-1024 (FIPS 203) |
| Digital signatures | ML-DSA-87 (FIPS 204); LMS and XMSS (NIST SP 800-208) for software and firmware signing |
| Symmetric encryption | AES-256 |
| Hashing | SHA-384, SHA-512 |

The algorithms are Silica extensions (reusable packages written in Silica), plus applications where one is useful. [Project BEES](https://github.com/Silica-Language-and-Compiler/project-bees) is the first user, but nothing here is specific to BEES: any Silica application can use them. They are written to be small enough to run efficiently on the ST NUCLEO-L476RG board, and they build with the newest compilers in the Silica repository's `binaries/` directory for macOS (Apple Silicon) and Linux.

The algorithm list comes from [PQC-Gap-Analysis](https://github.com/Silica-Language-and-Compiler/PQC-Gap-Analysis).

## Status

Not yet implemented. The changes to Silica that would make the implementation fast and safe are listed in [docs/needed-silica-changes.md](docs/needed-silica-changes.md). [docs/cnsa2-flow.html](docs/cnsa2-flow.html) is a diagram of how CNSA 2.0 intends the algorithms to be used together.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
