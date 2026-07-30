import type {
  AuthenticationInstruction,
  AuthenticationProgramBCH,
  AuthenticationProgramCommon,
  AuthenticationProgramStateAlternateStack,
  AuthenticationProgramStateCodeSeparator,
  AuthenticationProgramStateControlStack,
  AuthenticationProgramStateError,
  AuthenticationProgramStateMinimum,
  AuthenticationProgramStateSignatureAnalysis,
  AuthenticationProgramStateStack,
  AuthenticationProgramStateTransactionContext,
  AuthenticationVirtualMachine,
  ResolvedTransactionBCH,
} from '../../../../lib.js';
import {
  cloneAuthenticationInstruction,
  cloneAuthenticationProgramCommon,
  cloneStack,
} from '../../common/common.js';

/**
 * Consensus settings for the `BCH_CHIPs` instruction set.
 */
export enum ConsensusBCHCHIPs {
  maximumTransactionVersion = 2,
  bannedTransactionSize = 64,
  maximumHashDigestIterations = 660,
  maximumStackItemLength = 10000,
  maximumControlStackDepth = 100,
}

export type AuthenticationProgramStateControlStackCHIPs =
  AuthenticationProgramStateControlStack<boolean | number>;

export type AuthenticationProgramStateResourceLimitsBCHCHIPs = {
  /** Cumulative BCH-2021-05 operation cost for this transaction input. */
  operationCost: number;
  /**
   * An unsigned integer counter used by `OP_UNTIL` to prevent excessive use of
   * loops.
   */
  repeatedBytes: number;
  /**
   * An unsigned integer counter use to count the total number of hash digest
   * iterations that required during this evaluation.
   */
  hashDigestIterations: number;
  /** Hash surcharge selected for consensus or standard validation. */
  hashDigestIterationCost?: number;
  /** Density-derived per-input hash limit selected for consensus or standard validation. */
  maximumHashDigestIterations?: number;
  /** Maximum stack-item length under CHIP-2021-05. */
  maximumStackItemLength: number;
  /** Bytes pushed by the current opcode, for CHIP-2021-05 accounting. */
  stackPushedBytes: number;
  /** Set when an operation attempts to push an oversized stack item. */
  stackItemLengthExceeded?: number;
};

export type AuthenticationProgramStateBCHCHIPs =
  AuthenticationProgramStateAlternateStack &
    AuthenticationProgramStateCodeSeparator &
    AuthenticationProgramStateControlStackCHIPs &
    AuthenticationProgramStateError &
    AuthenticationProgramStateMinimum &
    AuthenticationProgramStateResourceLimitsBCHCHIPs &
    AuthenticationProgramStateSignatureAnalysis &
    AuthenticationProgramStateStack &
    AuthenticationProgramStateTransactionContext;

export type AuthenticationVirtualMachineBCHCHIPs = AuthenticationVirtualMachine<
  ResolvedTransactionBCH,
  AuthenticationProgramBCH,
  AuthenticationProgramStateBCHCHIPs
>;

/**
 * @deprecated use `structuredClone` instead
 */
export const cloneAuthenticationProgramStateBCHCHIPs = <
  State extends AuthenticationProgramStateBCHCHIPs,
>(
  state: State,
) => ({
  ...(state.error === undefined ? {} : { error: state.error }),
  alternateStack: cloneStack(state.alternateStack),
  controlStack: state.controlStack.slice(),
  hashDigestIterations: state.hashDigestIterations,
  ...(state.hashDigestIterationCost === undefined
    ? {}
    : { hashDigestIterationCost: state.hashDigestIterationCost }),
  ...(state.maximumHashDigestIterations === undefined
    ? {}
    : { maximumHashDigestIterations: state.maximumHashDigestIterations }),
  instructions: state.instructions.map(cloneAuthenticationInstruction),
  ip: state.ip,
  lastCodeSeparator: state.lastCodeSeparator,
  maximumStackItemLength: state.maximumStackItemLength,
  operationCost: state.operationCost,
  program: cloneAuthenticationProgramCommon(state.program),
  repeatedBytes: state.repeatedBytes,
  ...(state.stackItemLengthExceeded === undefined
    ? {}
    : { stackItemLengthExceeded: state.stackItemLengthExceeded }),
  signedMessages: state.signedMessages.map((item) => ({
    digest: item.digest.slice(),
    ...('serialization' in item
      ? { serialization: item.serialization.slice() }
      : { message: item.message.slice() }),
  })),
  stack: cloneStack(state.stack),
  stackPushedBytes: state.stackPushedBytes,
});

export const createAuthenticationProgramStateBCHCHIPs = ({
  program,
  instructions,
  stack,
  operationCost = 0,
  hashDigestIterations = 0,
  hashDigestIterationCost,
  maximumHashDigestIterations,
  maximumStackItemLength = ConsensusBCHCHIPs.maximumStackItemLength,
  stackPushedBytes = 0,
  stackItemLengthExceeded,
}: {
  program: AuthenticationProgramCommon;
  instructions: AuthenticationInstruction[];
  stack: Uint8Array[];
  operationCost?: number;
  hashDigestIterations?: number;
  hashDigestIterationCost?: number;
  maximumHashDigestIterations?: number;
  maximumStackItemLength?: number;
  stackPushedBytes?: number;
  stackItemLengthExceeded?: number;
}): AuthenticationProgramStateBCHCHIPs => ({
  alternateStack: [],
  controlStack: [],
  hashDigestIterations,
  ...(hashDigestIterationCost === undefined ? {} : { hashDigestIterationCost }),
  ...(maximumHashDigestIterations === undefined
    ? {}
    : { maximumHashDigestIterations }),
  instructions,
  ip: 0,
  lastCodeSeparator: -1,
  maximumStackItemLength,
  operationCost,
  program,
  repeatedBytes: 0,
  stackPushedBytes,
  ...(stackItemLengthExceeded === undefined ? {} : { stackItemLengthExceeded }),
  signedMessages: [],
  stack,
});
