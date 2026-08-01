/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unsafe-argument, @typescript-eslint/no-unsafe-assignment, @typescript-eslint/no-unsafe-member-access, @typescript-eslint/no-unsafe-return, @typescript-eslint/no-non-null-assertion, prefer-template, import/order */
import test from 'ava';
import { createHash } from 'node:crypto';
import {
  opEcAdd,
  opEcMul,
  opEcMultGen,
  opEcMultMulti,
  opModInv,
} from './bch-chips-ec.js';
import { createInstructionSetBCHCHIPs } from './bch-chips-instruction-set.js';
import { createVirtualMachineBCHCHIPs } from './bch-chips-vm.js';
import { OpcodesBCHCHIPs } from './bch-chips-opcodes.js';
import { AuthenticationErrorCommon } from '../../common/errors.js';
import {
  chargeOperationCostBCHCHIPs,
  maximumOperationCostBCHCHIPs,
} from './bch-chips-costs.js';
import {
  hashDigestIterations,
  incrementHashDigestIterations,
  opHash256ChipLimits,
} from './bch-chips-crypto.js';
import {
  conditionallyEvaluateChipLoops,
  pushOperationChipLoops,
} from './bch-chips-loops.js';
import { opDup } from '../../common/stack.js';
import { createInstructionSetBCH2023 } from '../2023/bch-2023-instruction-set.js';

const bin = (hex: string) => Uint8Array.from(Buffer.from(hex, 'hex'));
const state = (...stack: Uint8Array[]) =>
  ({
    controlStack: [true],
    error: undefined,
    hashDigestIterations: 0,
    operationCost: 0,
    program: {
      inputIndex: 0,
      transaction: { inputs: [{ unlockingBytecode: new Uint8Array(100) }] },
    },
    signedMessages: [],
    stack,
  }) as any;
const longBudgetState = (...stack: Uint8Array[]) => ({
  ...state(...stack),
  program: {
    inputIndex: 0,
    transaction: { inputs: [{ unlockingBytecode: new Uint8Array(200) }] },
  },
});
const Gx = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const Gy = '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8';
const NegGy =
  'b7c52588d95c3b9aa25b0403f1eef75702e84bb7597aabe663b82f6f04ef2777';
const TwoGx =
  'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5';
const TwoGy =
  '1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a';
const NegTwoGy =
  'e51e970159c23cc65c3a7be6b99315110809cd9acd992f1edc9bce55af301705';

test('OP_ECADD computes G + G', (t) => {
  const s = state(bin(Gx), bin(Gy), bin(Gx), bin(Gy));
  const result = opEcAdd(s);
  t.is(result.error, undefined);
  t.deepEqual(
    result.stack.map((v: Uint8Array) => Buffer.from(v).toString('hex')),
    [TwoGx, TwoGy],
  );
});

test('OP_ECMUL computes 2G', (t) => {
  const s = state(bin(Gx), bin(Gy), bin('00'.repeat(31) + '02'));
  const result = opEcMul(s);
  t.is(result.error, undefined);
  t.deepEqual(
    result.stack.map((v: Uint8Array) => Buffer.from(v).toString('hex')),
    [TwoGx, TwoGy],
  );
});

test('EC operations preserve lower stack items', (t) => {
  const marker = bin('01');
  const s = state(marker, bin(Gx), bin(Gy), bin(Gx), bin(Gy));
  const result = opEcAdd(s);
  t.is(result.stack.length, 3);
  t.deepEqual(result.stack[0], marker);
});

test('invalid points fail atomically', (t) => {
  const inputs = [
    bin('01'.padStart(64, '0')),
    bin('01'.padStart(64, '0')),
    bin(Gx),
    bin(Gy),
  ];
  const s = state(...inputs);
  const result = opEcAdd(s);
  t.truthy(result.error);
  t.deepEqual(result.stack, []);
});

test('invalid scalar fails atomically', (t) => {
  const inputs = [bin(Gx), bin(Gy), new Uint8Array(31)];
  const s = state(...inputs);
  const result = opEcMul(s);
  t.truthy(result.error);
  t.deepEqual(result.stack, []);
});

test('OP_ECADD rejects the point at infinity result', (t) => {
  const result = opEcAdd(state(bin(Gx), bin(Gy), bin(Gx), bin(NegGy)));
  t.truthy(result.error);
  t.deepEqual(result.stack, []);
});

test('OP_ECADD rejects infinity for a non-generator point', (t) => {
  const result = opEcAdd(
    state(bin(TwoGx), bin(TwoGy), bin(TwoGx), bin(NegTwoGy)),
  );
  t.truthy(result.error);
  t.deepEqual(result.stack, []);
});

test('P2SH32 rejects a redeem script whose source hash does not match', (t) => {
  const redeem = Uint8Array.of(OpcodesBCHCHIPs.OP_1);
  const hash = createHash('sha256')
    .update(createHash('sha256').update(redeem).digest())
    .digest();
  const sourceLockingBytecode = Uint8Array.from([
    OpcodesBCHCHIPs.OP_HASH256,
    0x20,
    ...hash,
    OpcodesBCHCHIPs.OP_EQUAL,
  ]);
  sourceLockingBytecode[2] ^= 1;
  const program = {
    transaction: {
      inputs: [
        {
          unlockingBytecode: Uint8Array.from([0x01, ...redeem]),
          outpointTransactionHash: new Uint8Array(32),
          outpointIndex: 0,
          sequenceNumber: 0xffffffff,
        },
      ],
      outputs: [{ lockingBytecode: new Uint8Array(50), valueSatoshis: 1n }],
    },
    sourceOutputs: [
      { lockingBytecode: sourceLockingBytecode, valueSatoshis: 100_000n },
    ],
    inputIndex: 0,
  } as any;
  const result = createVirtualMachineBCHCHIPs(false).verify(program);
  t.is(
    createVirtualMachineBCHCHIPs(false).verify({
      ...program,
      sourceOutputs: [
        {
          ...program.sourceOutputs[0],
          lockingBytecode: Uint8Array.from([
            OpcodesBCHCHIPs.OP_HASH256,
            0x20,
            ...hash,
            OpcodesBCHCHIPs.OP_EQUAL,
          ]),
        },
      ],
    }),
    true,
  );
  t.not(result, true);
});

test('OP_ECMULTMULTI permits intermediate infinity when the final result is valid', (t) => {
  const result = opEcMultMulti(
    longBudgetState(
      bin(Gx),
      bin(Gy),
      bin('00'.repeat(31) + '01'),
      bin(Gx),
      bin(Gy),
      bin('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140'),
      bin(Gx),
      bin(Gy),
      bin('00'.repeat(31) + '02'),
      bin('00'.repeat(31) + '03'),
    ),
  );
  t.is(result.error, undefined);
  t.deepEqual(
    result.stack.map((v: Uint8Array) => Buffer.from(v).toString('hex')),
    [TwoGx, TwoGy],
  );
});

test('scalar zero and scalar n fail before curve work', (t) => {
  const zero = opEcMul(state(bin(Gx), bin(Gy), new Uint8Array(32)));
  const order = opEcMultGen(
    state(
      bin('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141'),
    ),
  );
  t.truthy(zero.error);
  t.truthy(order.error);
});

test('OP_MODINV rejects zero and non-canonical field elements', (t) => {
  const zero = opModInv(state(new Uint8Array(32)));
  const fieldOrder = opModInv(
    state(
      bin('fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f'),
    ),
  );
  t.truthy(zero.error);
  t.truthy(fieldOrder.error);
});

test('OP_ECMULTMULTI rejects a large count and an invalid middle term', (t) => {
  const tooLarge = opEcMultMulti(
    state(
      bin(Gx),
      bin(Gy),
      bin('00'.repeat(31) + '01'),
      bin('00'.repeat(31) + '33'),
    ),
  );
  const invalidMiddle = opEcMultMulti(
    state(
      bin(Gx),
      bin(Gy),
      bin('00'.repeat(31) + '01'),
      bin('01'.padStart(64, '0')),
      bin('01'.padStart(64, '0')),
      bin('00'.repeat(31) + '01'),
      bin('00'.repeat(31) + '02'),
    ),
  );
  t.truthy(tooLarge.error);
  t.truthy(invalidMiddle.error);
  t.is(invalidMiddle.stack.length, 0);
});

test('BCH operation cost is density-bounded and cumulative', (t) => {
  const initial = state();
  t.is(maximumOperationCostBCHCHIPs(initial), 112800);
  const charged = chargeOperationCostBCHCHIPs(initial, 112700);
  t.is(charged.error, undefined);
  const exceeded = chargeOperationCostBCHCHIPs(charged, 101);
  t.is(
    exceeded.error,
    'Program attempted an operation that would exceed the BCH operation-cost limit.',
  );
});

test('activated VM limits accept 576-byte stack items and charge pushed bytes', (t) => {
  const data = new Uint8Array(576);
  const result = pushOperationChipLoops<any>(10000)({
    ...state(),
    instructions: [{ data, opcode: OpcodesBCHCHIPs.OP_PUSHDATA_2 }],
    ip: 0,
    maximumStackItemLength: 10000,
    stackPushedBytes: 0,
  });
  t.is(result.error, undefined);
  t.is(result.stack[0]!.length, 576);
  t.is(result.operationCost, 676);
});

test('activated VM limits reject stack items above 10000 bytes', (t) => {
  const data = new Uint8Array(10001);
  const result = pushOperationChipLoops<any>(10000)({
    ...state(),
    instructions: [{ data, opcode: OpcodesBCHCHIPs.OP_PUSHDATA_4 }],
    ip: 0,
    maximumStackItemLength: 10000,
    stackPushedBytes: 0,
  });
  t.truthy(result.error);
  t.is(result.stack.length, 0);
  t.is(result.operationCost, 100);
});

test('stack combinator accounting charges only newly materialized bytes', (t) => {
  const data = new Uint8Array(576);
  const result = conditionallyEvaluateChipLoops(opDup)({
    ...state(data),
    instructions: [{ opcode: OpcodesBCHCHIPs.OP_DUP }],
    ip: 0,
    maximumStackItemLength: 10000,
    stackPushedBytes: 0,
  });
  t.is(result.error, undefined);
  t.is(result.operationCost, 100 + 576);
  t.is(result.stack.length, 2);
});

test('hash digest work contributes to cumulative operation cost', (t) => {
  const result = incrementHashDigestIterations({
    messageLength: 56,
    operation: (nextState) => nextState,
    state: state(),
  });
  t.is(hashDigestIterations(56), 2);
  t.is(result.hashDigestIterations, 2);
  t.is(result.operationCost, 384);
});

test('consensus hash pricing and double hashing are explicit', (t) => {
  const consensus = incrementHashDigestIterations({
    messageLength: 0,
    operation: (nextState) => nextState,
    state: { ...state(), hashDigestIterationCost: 64 },
  });
  t.is(consensus.hashDigestIterations, 1);
  t.is(consensus.operationCost, 64);

  const doubleHash = opHash256ChipLimits()(state(new Uint8Array()));
  t.is(doubleHash.hashDigestIterations, 2);
  t.is(doubleHash.operationCost, 384);
});

test('OP_MODINV computes the field inverse', (t) => {
  const s = state(bin('00'.repeat(31) + '02'));
  const result = opModInv(s);
  t.is(
    Buffer.from(result.stack[0]!).toString('hex'),
    '7fffffffffffffffffffffffffffffffffffffffffffffffffffffff7ffffe18',
  );
});

test('OP_ECMULTGEN computes 2G', (t) => {
  const s = state(bin('00'.repeat(31) + '02'));
  const result = opEcMultGen(s);
  t.deepEqual(
    result.stack.map((v: Uint8Array) => Buffer.from(v).toString('hex')),
    [TwoGx, TwoGy],
  );
});

test('fixed-window ECMULTGEN agrees with generic ECMUL', (t) => {
  for (const scalar of [
    '00'.repeat(31) + '01',
    '00'.repeat(31) + '02',
    '00'.repeat(31) + '03',
    'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140',
  ]) {
    const fixed = opEcMultGen(state(bin(scalar)));
    const generic = opEcMul(state(bin(Gx), bin(Gy), bin(scalar)));
    t.is(fixed.error, undefined);
    t.is(generic.error, undefined);
    t.deepEqual(fixed.stack, generic.stack);
  }
});

test('OP_ECMULTMULTI computes G + G', (t) => {
  const s = state(
    bin(Gx),
    bin(Gy),
    bin('00'.repeat(31) + '01'),
    bin(Gx),
    bin(Gy),
    bin('00'.repeat(31) + '01'),
    bin('00'.repeat(31) + '02'),
  );
  const result = opEcMultMulti(s);
  t.is(result.error, undefined);
  t.deepEqual(
    result.stack.map((v: Uint8Array) => Buffer.from(v).toString('hex')),
    [TwoGx, TwoGy],
  );
});

test('all proposed opcodes are registered in the BCH CHIPs instruction set', (t) => {
  // eslint-disable-next-line @typescript-eslint/prefer-destructuring
  const operations = createInstructionSetBCHCHIPs(false).operations;
  t.is(typeof operations[OpcodesBCHCHIPs.OP_ECADD], 'function');
  t.is(typeof operations[OpcodesBCHCHIPs.OP_ECMUL], 'function');
  t.is(typeof operations[OpcodesBCHCHIPs.OP_MODINV], 'function');
  t.is(typeof operations[OpcodesBCHCHIPs.OP_ECMULTGEN], 'function');
  t.is(typeof operations[OpcodesBCHCHIPs.OP_ECMULTMULTI], 'function');
  t.is(
    operations[OpcodesBCHCHIPs.OP_RESERVED1]!(state()).error,
    AuthenticationErrorCommon.unknownOpcode,
  );
  t.is(
    operations[OpcodesBCHCHIPs.OP_RESERVED2]!(state()).error,
    AuthenticationErrorCommon.unknownOpcode,
  );
});

test('EC codepoints are inactive outside the experimental instruction set', (t) => {
  const legacyOperations = createInstructionSetBCH2023(false).operations;
  const ecCodepoints = [
    OpcodesBCHCHIPs.OP_ECADD,
    OpcodesBCHCHIPs.OP_ECMUL,
    OpcodesBCHCHIPs.OP_MODINV,
    OpcodesBCHCHIPs.OP_ECMULTGEN,
    OpcodesBCHCHIPs.OP_ECMULTMULTI,
  ];
  t.deepEqual(
    ecCodepoints.map((opcode) => legacyOperations[opcode]),
    ecCodepoints.map(() => undefined),
  );
});
