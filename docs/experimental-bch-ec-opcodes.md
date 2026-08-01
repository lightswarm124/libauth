# Experimental BCH EC opcodes

This branch contains an experimental, locally modified Libauth implementation
of proposed BCH secp256k1 EC opcodes. It is intended for research,
benchmarking, and VM-behavior experiments only.

This is not the upstream Libauth implementation and it is not included in the
published `@bitauth/libauth` package. The implementation is maintained in the
`lightswarm124/libauth` fork on the
[`prototype/ec-opcodes-secp256k1`](https://github.com/lightswarm124/libauth/tree/prototype/ec-opcodes-secp256k1)
branch.

The initial prototype includes:

- `OP_ECADD`
- `OP_ECMUL`
- `OP_MODINV`
- `OP_ECMULTGEN`
- `OP_ECMULTMULTI`

The current implementation details matter when reading benchmark results:

- `OP_ECMULTGEN` uses a bounded four-bit fixed-generator table. The table is
  initialized from fixed secp256k1 constants and remains bounded in memory.
- `OP_ECMULTMULTI` validates the entire bounded flat list before arithmetic and
  uses a simultaneous bit-sliced multi-scalar path with mixed-coordinate
  additions. Existing generic per-term pricing remains in force as a
  conservative diagnostic price until the optimized operation vector is
  independently reviewed.
- Jacobian infinity is represented explicitly as an identity element during
  intermediate work. A batch such as `G + (-G) + 2G` is valid; only a final
  infinity result fails.
- All five operations use the current BigInt reference implementation and
  fixed-width 32-byte operands.

For `OP_ECMULTMULTI`, the stack is assembled in push order as:

```text
x1 y1 k1 x2 y2 k2 ... xn yn kn count
```

The count is therefore the top stack item when the opcode begins. The operation
charges a base cost, a per-term surcharge, and a per-combining-addition
surcharge. Invalid counts are charged at the maximum bounded batch cost before
failure.

The current diagnostic cost profile is:

| Operation | Cost |
| --- | ---: |
| `OP_ECADD` | 4,600 including base |
| `OP_ECMUL` | 37,100 including base |
| `OP_MODINV` | 4,600 including base |
| `OP_ECMULTGEN` | 37,100 including base |
| `OP_ECMULTMULTI(n)` | `100 + 37,000n + 4,500(n-1)` |

These values are useful for reproducible VM accounting tests. They are not
activation recommendations.

The experimental CHIPs VM also requires the P2SH/P2SH32 locking program to
evaluate truthy before it evaluates the redeem script. This matches BCHN's
transaction validation order and prevents a mismatched source hash from
reaching an otherwise valid redeem script. This is a VM-validation safety
fix used by the benchmark branch, not an EC arithmetic shortcut.

The operations are exposed only through the experimental BCH CHIPs
instruction set. They are not active in the legacy BCH instruction sets, and
their operation-cost surcharges are provisional diagnostic values. The
implementation and cost model have not completed independent review,
differential testing against multiple node implementations, fuzzing, or BCH
consensus proposal review.

ECMath benchmark records must identify the exact Libauth commit and generated
build hashes used for each run. Results produced with this branch must be
described as experimental benchmark evidence, not as evidence of deployed BCH
network behavior or a consensus cost recommendation.
