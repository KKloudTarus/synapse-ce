# PR 2120 captures

Real `synapse-api` (in-memory store) behind the Vite console with `VITE_API_PROXY_TARGET` set, so no MSW.
Each capture exists in light and dark.

| File | Engagement | Job | State |
|---|---|---|---|
| `shot-api-norender-*` | `25c4b14f5ae3d57c3ac09d9d212efd20` | `f2a7ced6e78d0598342da97a0a62e6a1` | sandbox off: renderers unavailable, 4 inputs named. Taken before the counts fix, so the iac line shows `2 files unscanned` without `unrendered charts`. |
| `shot-sbx-renderfail-*` | `109fe0b430b5ab7963ef342836c5bda4` | `9a7f0cfe0627f8e994c6d3d035309d02` | sandbox on: renders failed, 3 inputs named, iac counts carry both measures. |
| `shot-sbx-empty-*` | `4c825ba4e92d9fee78adc70484495c16` | `1d538a11a3722292eba4302d48cddcec` | empty tree: iac complete with 0 findings, no unprocessed panel. |

Binary: local build of `feat/issue-1922`.
