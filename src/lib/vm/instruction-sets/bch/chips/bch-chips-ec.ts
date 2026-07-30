/* eslint-disable functional/no-loop-statements, functional/no-let, functional/no-expression-statements, functional/immutable-data, functional/no-conditional-statements, no-bitwise, @typescript-eslint/no-magic-numbers, @typescript-eslint/no-non-null-assertion, complexity */
import {
  pushToStack,
  useFourStackItems,
  useOneStackItem,
  useThreeStackItems,
} from '../../common/common.js';
import { applyError } from '../../common/errors.js';

import {
  chargeOperationCostBCHCHIPs,
  ConsensusOperationCostBCHCHIPs,
} from './bch-chips-costs.js';
import { AuthenticationErrorBCHCHIPs } from './bch-chips-errors.js';
import type { AuthenticationProgramStateBCHCHIPs } from './bch-chips-types.js';

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = {
  x: 55066263022277343669578718895168534326250603453777594175500187360389116729240n,
  y: 32670510020758816978083085130507043184471273380659243275938904335757337482424n,
};
const ZERO = 0n;
const ONE = 1n;
const TWO = 2n;
const WORD_BYTES = 32;
const SCALAR_BITS = 256;

type Point = { x: bigint; y: bigint };
type JacobianPoint = { x: bigint; y: bigint; z: bigint };

const mod = (value: bigint) => {
  const result = value % P;
  return result < ZERO ? result + P : result;
};

const read = (value: Uint8Array): bigint | undefined => {
  if (value.length !== WORD_BYTES) return undefined;
  let result = ZERO;
  for (const byte of value) result = (result << 8n) | BigInt(byte);
  return result;
};

const write = (value: bigint) => {
  const result = new Uint8Array(WORD_BYTES);
  let remaining = mod(value);
  for (let index = WORD_BYTES - 1; index >= 0; index -= 1) {
    result[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return result;
};

/** Fixed 256-bit exponentiation. The exponent is public and fixed. */
const power = (base: bigint, exponent: bigint) => {
  let result = ONE;
  let factor = mod(base);
  let value = exponent;
  for (let index = 0; index < SCALAR_BITS; index += 1) {
    if ((value & ONE) !== ZERO) result = mod(result * factor);
    factor = mod(factor * factor);
    value >>= ONE;
  }
  return result;
};

const inverse = (value: bigint) => power(value, P - TWO);

const isPoint = (value: Point) =>
  value.x >= ZERO &&
  value.x < P &&
  value.y >= ZERO &&
  value.y < P &&
  mod(value.y * value.y - value.x * value.x * value.x - 7n) === ZERO;

const decodePoint = (
  xBytes: Uint8Array,
  yBytes: Uint8Array,
): Point | undefined => {
  const x = read(xBytes);
  const y = read(yBytes);
  if (x === undefined || y === undefined) return undefined;
  const point = { x, y };
  return isPoint(point) ? point : undefined;
};

const toJacobian = (point: Point): JacobianPoint => ({
  x: point.x,
  y: point.y,
  z: ONE,
});

const jacobianDouble = (point: JacobianPoint): JacobianPoint | undefined => {
  if (point.y === ZERO) return undefined;
  const yy = mod(point.y * point.y);
  const yyyy = mod(yy * yy);
  const xx = mod(point.x * point.x);
  const s = mod(4n * point.x * yy);
  const m = mod(3n * xx);
  const x = mod(m * m - 2n * s);
  const y = mod(m * (s - x) - 8n * yyyy);
  const z = mod(2n * point.y * point.z);
  return { x, y, z };
};

/** Jacobian addition, including explicit equal and inverse-point handling. */
const jacobianAdd = (
  first: JacobianPoint,
  second: JacobianPoint,
): JacobianPoint | undefined => {
  const z1z1 = mod(first.z * first.z);
  const z2z2 = mod(second.z * second.z);
  const u1 = mod(first.x * z2z2);
  const u2 = mod(second.x * z1z1);
  const s1 = mod(first.y * second.z * z2z2);
  const s2 = mod(second.y * first.z * z1z1);
  const h = mod(u2 - u1);
  const r = mod(s2 - s1);

  if (h === ZERO) {
    if (r !== ZERO) return undefined;
    return jacobianDouble(first);
  }

  const i = mod(4n * h * h);
  const j = mod(h * i);
  const doubledR = mod(2n * r);
  const v = mod(u1 * i);
  const x = mod(doubledR * doubledR - j - 2n * v);
  const y = mod(doubledR * (v - x) - 2n * s1 * j);
  const z = mod(((first.z + second.z) ** 2n - z1z1 - z2z2) * h);
  return { x, y, z };
};

const fromJacobian = (point: JacobianPoint): Point | undefined => {
  if (point.z === ZERO) return undefined;
  const zInverse = inverse(point.z);
  const zInverseSquared = mod(zInverse * zInverse);
  const x = mod(point.x * zInverseSquared);
  const y = mod(point.y * zInverseSquared * zInverse);
  const result = { x, y };
  return isPoint(result) ? result : undefined;
};

const add = (a: Point, b: Point): Point | undefined =>
  fromJacobian(
    jacobianAdd(toJacobian(a), toJacobian(b)) ?? { x: ZERO, y: ONE, z: ZERO },
  );

/** Fixed 256-step left-to-right binary scalar multiplication. */
const multiply = (point: Point, scalar: bigint): Point | undefined => {
  if (scalar < ONE || scalar >= N) return undefined;
  // eslint-disable-next-line @typescript-eslint/init-declarations
  let result: JacobianPoint | undefined;
  const base = toJacobian(point);
  for (let bit = SCALAR_BITS - 1; bit >= 0; bit -= 1) {
    if (result !== undefined) result = jacobianDouble(result);
    if (((scalar >> BigInt(bit)) & ONE) !== ZERO)
      result = result === undefined ? base : jacobianAdd(result, base);
  }
  return result === undefined ? undefined : fromJacobian(result);
};

const multiplyJacobian = (
  point: Point,
  scalar: bigint,
): JacobianPoint | undefined => {
  if (scalar < ONE || scalar >= N) return undefined;
  // eslint-disable-next-line @typescript-eslint/init-declarations
  let result: JacobianPoint | undefined;
  const base = toJacobian(point);
  for (let bit = SCALAR_BITS - 1; bit >= 0; bit -= 1) {
    if (result !== undefined) result = jacobianDouble(result);
    if (((scalar >> BigInt(bit)) & ONE) !== ZERO)
      result = result === undefined ? base : jacobianAdd(result, base);
  }
  return result;
};

const failure = (state: AuthenticationProgramStateBCHCHIPs, detail: string) =>
  applyError(
    state,
    `${AuthenticationErrorBCHCHIPs.invalidEcOperand} ${detail}`,
  );

const pointResult = (
  state: AuthenticationProgramStateBCHCHIPs,
  value: Point | undefined,
  operation: string,
) =>
  value === undefined
    ? failure(
        state,
        `${operation} produced the point at infinity or an invalid point.`,
      )
    : pushToStack(state, write(value.x), write(value.y));

/** Maps xA, yA, xB, yB to xR, yR. */
export const opEcAdd = (state: AuthenticationProgramStateBCHCHIPs) =>
  useFourStackItems(state, (nextState, [xB, yB, xA, yA]) => {
    const charged = chargeOperationCostBCHCHIPs(
      nextState,
      ConsensusOperationCostBCHCHIPs.ecAddSurcharge,
    );
    if (charged.error !== undefined) return charged;
    const a = decodePoint(xA, yA);
    const b = decodePoint(xB, yB);
    return a === undefined || b === undefined
      ? failure(charged, 'OP_ECADD received a non-canonical or invalid point.')
      : pointResult(charged, add(a, b), 'OP_ECADD');
  });

/** Maps x, y, scalar to xR, yR. */
export const opEcMul = (state: AuthenticationProgramStateBCHCHIPs) =>
  useThreeStackItems(state, (nextState, [x, y, scalarBytes]) => {
    const charged = chargeOperationCostBCHCHIPs(
      nextState,
      ConsensusOperationCostBCHCHIPs.ecMulSurcharge,
    );
    if (charged.error !== undefined) return charged;
    const point = decodePoint(x, y);
    const scalar = read(scalarBytes);
    return point === undefined || scalar === undefined
      ? failure(
          charged,
          'OP_ECMUL received a non-canonical or invalid operand.',
        )
      : pointResult(charged, multiply(point, scalar), 'OP_ECMUL');
  });

/** Maps a field value to its inverse over secp256k1. */
export const opModInv = (state: AuthenticationProgramStateBCHCHIPs) =>
  useOneStackItem(state, (nextState, [value]) => {
    const charged = chargeOperationCostBCHCHIPs(
      nextState,
      ConsensusOperationCostBCHCHIPs.modInvSurcharge,
    );
    if (charged.error !== undefined) return charged;
    const number = read(value);
    return number === undefined || number === ZERO || number >= P
      ? failure(
          charged,
          'OP_MODINV received a non-canonical or invalid field element.',
        )
      : pushToStack(charged, write(inverse(number)));
  });

/** Maps a scalar to scalar times G. */
export const opEcMultGen = (state: AuthenticationProgramStateBCHCHIPs) =>
  useOneStackItem(state, (nextState, [scalarBytes]) => {
    const charged = chargeOperationCostBCHCHIPs(
      nextState,
      ConsensusOperationCostBCHCHIPs.ecMultGenSurcharge,
    );
    if (charged.error !== undefined) return charged;
    const scalar = read(scalarBytes);
    return scalar === undefined
      ? failure(charged, 'OP_ECMULTGEN received a non-canonical scalar.')
      : pointResult(charged, multiply(G, scalar), 'OP_ECMULTGEN');
  });

/** Maps x_1, y_1, scalar_1, ..., x_n, y_n, scalar_n, count to xR, yR. */
export const opEcMultMulti = (state: AuthenticationProgramStateBCHCHIPs) =>
  useOneStackItem(state, (nextState, [countBytes]) => {
    const count = read(countBytes);
    const maximumSurcharge =
      ConsensusOperationCostBCHCHIPs.maximumEcMultMultiTerms *
        ConsensusOperationCostBCHCHIPs.ecMultMultiTermSurcharge +
      (ConsensusOperationCostBCHCHIPs.maximumEcMultMultiTerms - 1) *
        ConsensusOperationCostBCHCHIPs.ecMultMultiAddSurcharge;
    if (
      count === undefined ||
      count < ONE ||
      count > BigInt(ConsensusOperationCostBCHCHIPs.maximumEcMultMultiTerms)
    ) {
      const charged = chargeOperationCostBCHCHIPs(nextState, maximumSurcharge);
      if (charged.error !== undefined) return charged;
      return failure(charged, 'OP_ECMULTMULTI received an invalid count.');
    }
    const termCount = Number(count);
    const charged = chargeOperationCostBCHCHIPs(
      nextState,
      termCount * ConsensusOperationCostBCHCHIPs.ecMultMultiTermSurcharge +
        (termCount - 1) *
          ConsensusOperationCostBCHCHIPs.ecMultMultiAddSurcharge,
    );
    if (charged.error !== undefined) return charged;
    if (charged.stack.length < termCount * 3)
      return failure(charged, 'OP_ECMULTMULTI received too few terms.');
    const terms = charged.stack.splice(-termCount * 3);
    const parsed: { point: Point; scalar: bigint }[] = [];
    // eslint-disable-next-line @typescript-eslint/init-declarations
    let total: JacobianPoint | undefined;
    for (let index = 0; index < termCount; index += 1) {
      const x = terms[index * 3]!;
      const y = terms[index * 3 + 1]!;
      const scalarBytes = terms[index * 3 + 2]!;
      const point = decodePoint(x, y);
      const scalar = read(scalarBytes);
      if (point === undefined || scalar === undefined)
        return failure(charged, 'OP_ECMULTMULTI received an invalid term.');
      if (scalar < ONE || scalar >= N)
        return failure(charged, 'OP_ECMULTMULTI received an invalid scalar.');
      parsed.push({ point, scalar });
    }
    for (const termInput of parsed) {
      const term = multiplyJacobian(termInput.point, termInput.scalar);
      if (term === undefined)
        return failure(charged, 'OP_ECMULTMULTI received an invalid scalar.');
      total = total === undefined ? term : jacobianAdd(total, term);
      if (total === undefined)
        return failure(
          charged,
          'OP_ECMULTMULTI produced the point at infinity.',
        );
    }
    return pointResult(
      charged,
      total === undefined ? undefined : fromJacobian(total),
      'OP_ECMULTMULTI',
    );
  });
