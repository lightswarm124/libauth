/* eslint-disable @typescript-eslint/no-duplicate-enum-values */
import { applyError } from '../../common/errors.js';

import { AuthenticationErrorBCHCHIPs } from './bch-chips-errors.js';

type OperationCostState = {
  error?: string;
  operationCost: number;
  program: {
    inputIndex: number;
    transaction: { inputs: { unlockingBytecode: Uint8Array }[] };
  };
};

/**
 * BCH-2021-05 operation-cost accounting constants.
 *
 * The base and density values follow the BCH VM accounting model. The EC
 * surcharges are conservative experimental values for this prototype; they
 * are not consensus recommendations until the algorithm vectors and
 * independent implementation review are complete.
 */
export enum ConsensusOperationCostBCHCHIPs {
  baseInstructionCost = 100,
  operationCostPerDensityByte = 800,
  densityControlOverhead = 41,
  consensusHashDigestIterationCost = 64,
  standardHashDigestIterationCost = 192,
  signatureCheckCost = 26000,
  maximumEcMultMultiTerms = 32,
  ecAddSurcharge = 4500,
  ecMulSurcharge = 37000,
  modInvSurcharge = 4500,
  ecMultGenSurcharge = 37000,
  ecMultMultiTermSurcharge = 37000,
  ecMultMultiAddSurcharge = 4500,
}

export const maximumHashDigestIterationsBCHCHIPs = (
  unlockingBytecodeLength: number,
  standard: boolean,
) =>
  Math.floor(
    ((ConsensusOperationCostBCHCHIPs.densityControlOverhead +
      unlockingBytecodeLength) *
      // eslint-disable-next-line @typescript-eslint/no-magic-numbers
      (standard ? 1 : 7)) /
      // eslint-disable-next-line @typescript-eslint/no-magic-numbers
      2,
  );

export const hashDigestIterationCostBCHCHIPs = (state: {
  hashDigestIterationCost?: number;
}) =>
  state.hashDigestIterationCost ??
  ConsensusOperationCostBCHCHIPs.standardHashDigestIterationCost;

export const maximumOperationCostBCHCHIPs = <State extends OperationCostState>(
  state: State,
) =>
  (ConsensusOperationCostBCHCHIPs.densityControlOverhead +
    // eslint-disable-next-line @typescript-eslint/no-non-null-assertion
    state.program.transaction.inputs[state.program.inputIndex]!
      .unlockingBytecode.length) *
  ConsensusOperationCostBCHCHIPs.operationCostPerDensityByte;

export const chargeOperationCostBCHCHIPs = <State extends OperationCostState>(
  state: State,
  cost: number,
): State => {
  const nextCost = state.operationCost + cost;
  return nextCost > maximumOperationCostBCHCHIPs(state)
    ? applyError(state, AuthenticationErrorBCHCHIPs.excessiveOperationCost)
    : ({ ...state, operationCost: nextCost } as State);
};

export const chargeEcOperationCostBCHCHIPs = <State extends OperationCostState>(
  state: State,
  surcharge: number,
): State =>
  chargeOperationCostBCHCHIPs(
    state,
    ConsensusOperationCostBCHCHIPs.baseInstructionCost + surcharge,
  );
