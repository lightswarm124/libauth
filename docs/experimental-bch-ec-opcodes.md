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
