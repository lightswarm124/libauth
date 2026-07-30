/* eslint-disable complexity, functional/no-let, functional/no-conditional-statements, functional/no-expression-statements, no-negated-condition, @typescript-eslint/no-magic-numbers */
import type {
  AuthenticationInstructionPush,
  AuthenticationProgramStateBCHCHIPs,
  AuthenticationProgramStateControlStackCHIPs,
  AuthenticationProgramStateError,
  AuthenticationProgramStateStack,
  Operation,
} from '../../../../lib.js';
import {
  applyError,
  AuthenticationErrorCommon,
  ConsensusCommon,
  encodeAuthenticationInstructions,
  isMinimalDataPush,
  pushToStack,
  stackItemIsTruthy,
  useOneStackItem,
  vmNumberToBigInt,
} from '../../common/common.js';

import {
  chargeOperationCostBCHCHIPs,
  ConsensusOperationCostBCHCHIPs,
} from './bch-chips-costs.js';
import { AuthenticationErrorBCHCHIPs } from './bch-chips-errors.js';
import { OpcodesBCHCHIPs } from './bch-chips-opcodes.js';
import { ConsensusBCHCHIPs } from './bch-chips-types.js';

const executionIsActive = <
  State extends AuthenticationProgramStateControlStackCHIPs,
>(
  state: State,
) => state.controlStack.every((item) => item !== false);

const sumStackItemLengths = (items: Uint8Array[]) =>
  items.reduce((total, item) => total + item.length, 0);

/**
 * Libauth's stack combinators remove and re-add some unchanged stack items.
 * BCHN charges only the newly materialized bytes, so adjust the tracked
 * output bytes for those operations before applying the cost.
 */
const stackPushCostChipLoops = (
  opcode: number | undefined,
  inputStack: Uint8Array[],
  trackedPushBytes: number,
) => {
  const top = (count: number) => sumStackItemLengths(inputStack.slice(-count));
  switch (opcode) {
    case OpcodesBCHCHIPs.OP_DUP:
    case OpcodesBCHCHIPs.OP_IFDUP:
    case OpcodesBCHCHIPs.OP_SIZE:
      return Math.max(0, trackedPushBytes - top(1));
    case OpcodesBCHCHIPs.OP_OVER:
      return Math.max(0, trackedPushBytes - top(2));
    case OpcodesBCHCHIPs.OP_2DUP:
      return Math.max(0, trackedPushBytes - top(2));
    case OpcodesBCHCHIPs.OP_3DUP:
      return Math.max(0, trackedPushBytes - top(3));
    case OpcodesBCHCHIPs.OP_2OVER:
      return Math.max(0, trackedPushBytes - top(4));
    case OpcodesBCHCHIPs.OP_2ROT:
      return sumStackItemLengths(inputStack.slice(-6, -4));
    case OpcodesBCHCHIPs.OP_2SWAP:
    case OpcodesBCHCHIPs.OP_NIP:
    case OpcodesBCHCHIPs.OP_ROT:
    case OpcodesBCHCHIPs.OP_SWAP:
      return 0;
    case OpcodesBCHCHIPs.OP_TUCK:
      return Math.max(0, trackedPushBytes - top(2));
    default:
      return trackedPushBytes;
  }
};

/**
 * An implementation of {@link conditionallyEvaluate} that supports
 * `CHIP-2021-05-loops`.
 */
export const conditionallyEvaluateChipLoops =
  (
    operation: Operation<AuthenticationProgramStateBCHCHIPs>,
  ): Operation<AuthenticationProgramStateBCHCHIPs> =>
  (state: AuthenticationProgramStateBCHCHIPs) => {
    const charged = chargeOperationCostBCHCHIPs(
      state,
      ConsensusOperationCostBCHCHIPs.baseInstructionCost,
    );
    if (charged.error !== undefined) return charged;
    const inputStack = state.stack.map((item) => item);
    const tracked = {
      ...charged,
      stackItemLengthExceeded: undefined,
      stackPushedBytes: 0,
    };
    const evaluated = executionIsActive(tracked) ? operation(tracked) : tracked;
    if (evaluated.stackItemLengthExceeded !== undefined) {
      return applyError(
        evaluated,
        `${AuthenticationErrorCommon.exceededMaximumStackItemLength} Item length: ${evaluated.stackItemLengthExceeded} bytes; maximum: ${evaluated.maximumStackItemLength} bytes.`,
      );
    }
    const opcode = state.instructions[state.ip]?.opcode;
    const pushedBytes = executionIsActive(tracked)
      ? stackPushCostChipLoops(opcode, inputStack, evaluated.stackPushedBytes)
      : 0;
    let additionalCost = pushedBytes;
    if (
      opcode === OpcodesBCHCHIPs.OP_1ADD ||
      opcode === OpcodesBCHCHIPs.OP_1SUB ||
      opcode === OpcodesBCHCHIPs.OP_NEGATE ||
      opcode === OpcodesBCHCHIPs.OP_ABS ||
      opcode === OpcodesBCHCHIPs.OP_ADD ||
      opcode === OpcodesBCHCHIPs.OP_SUB ||
      opcode === OpcodesBCHCHIPs.OP_MUL ||
      opcode === OpcodesBCHCHIPs.OP_DIV ||
      opcode === OpcodesBCHCHIPs.OP_MOD ||
      opcode === OpcodesBCHCHIPs.OP_MIN ||
      opcode === OpcodesBCHCHIPs.OP_MAX
    ) {
      additionalCost += pushedBytes;
    }
    if (
      opcode === OpcodesBCHCHIPs.OP_MUL ||
      opcode === OpcodesBCHCHIPs.OP_DIV ||
      opcode === OpcodesBCHCHIPs.OP_MOD
    ) {
      additionalCost +=
        (inputStack[inputStack.length - 2]?.length ?? 0) *
        (inputStack[inputStack.length - 1]?.length ?? 0);
    }
    if (opcode === OpcodesBCHCHIPs.OP_ROLL) {
      const depth = vmNumberToBigInt(
        inputStack[inputStack.length - 1] ?? Uint8Array.of(),
      );
      if (typeof depth === 'bigint' && depth >= 0n) {
        additionalCost += Number(depth);
      }
    }
    const finalState = chargeOperationCostBCHCHIPs(evaluated, additionalCost);
    return { ...finalState, stackPushedBytes: 0 };
  };

/** Charge an instruction while allowing the operation to manage inactive branches. */
export const chargeInstructionCostChipLoops =
  (
    operation: Operation<AuthenticationProgramStateBCHCHIPs>,
  ): Operation<AuthenticationProgramStateBCHCHIPs> =>
  (state) => {
    const charged = chargeOperationCostBCHCHIPs(
      state,
      ConsensusOperationCostBCHCHIPs.baseInstructionCost,
    );
    return charged.error !== undefined ? charged : operation(charged);
  };

export const undefinedOperationChipLoops = conditionallyEvaluateChipLoops(
  <
    State extends AuthenticationProgramStateControlStackCHIPs &
      AuthenticationProgramStateError,
  >(
    state: State,
  ) => applyError(state, AuthenticationErrorCommon.unknownOpcode),
);

export const pushOperationChipLoops =
  <State extends AuthenticationProgramStateBCHCHIPs>(
    maximumPushSize = ConsensusCommon.maximumStackItemLength as number,
  ): Operation<State> =>
  (state: State) => {
    const instruction = state.instructions[
      state.ip
    ] as AuthenticationInstructionPush;
    const charged = chargeOperationCostBCHCHIPs(
      state,
      ConsensusOperationCostBCHCHIPs.baseInstructionCost,
    ) as unknown as State;
    if (charged.error !== undefined) return charged;
    if (instruction.data.length > maximumPushSize) {
      return applyError(
        charged,
        `${AuthenticationErrorCommon.exceededMaximumStackItemLength} Item length: ${instruction.data.length} bytes; maximum: ${maximumPushSize} bytes.`,
      );
    }
    if (!executionIsActive(charged)) return charged;
    if (!isMinimalDataPush(instruction.opcode, instruction.data)) {
      return applyError(charged, AuthenticationErrorCommon.nonMinimalPush);
    }
    const pushCost = chargeOperationCostBCHCHIPs(
      charged,
      instruction.data.length,
    ) as unknown as State;
    if (pushCost.error !== undefined) return pushCost;
    return { ...pushToStack(pushCost, instruction.data), stackPushedBytes: 0 };
  };

/**
 * Return the provided state with the provided value pushed to its control stack.
 * @param state - the state to update and return
 * @param data - the value to push to the stack
 */
export const pushToControlStackChipLoops = <
  State extends AuthenticationProgramStateControlStackCHIPs,
>(
  state: State,
  value: boolean | number,
) => {
  // eslint-disable-next-line functional/immutable-data
  state.controlStack.push(value);
  return state;
};

export const opIfChipLoops = <
  State extends AuthenticationProgramStateControlStackCHIPs &
    AuthenticationProgramStateError &
    AuthenticationProgramStateStack,
>(
  state: State,
) => {
  if (state.controlStack.length >= ConsensusBCHCHIPs.maximumControlStackDepth) {
    return applyError(
      state,
      AuthenticationErrorBCHCHIPs.excessiveControlStackDepth,
    );
  }
  if (executionIsActive(state)) {
    return useOneStackItem(state, (nextState, [item]) =>
      pushToControlStackChipLoops(nextState, stackItemIsTruthy(item)),
    );
  }
  return pushToControlStackChipLoops(state, false);
};

export const opNotIfChipLoops = <
  State extends AuthenticationProgramStateControlStackCHIPs &
    AuthenticationProgramStateError &
    AuthenticationProgramStateStack,
>(
  state: State,
) => {
  if (state.controlStack.length >= ConsensusBCHCHIPs.maximumControlStackDepth) {
    return applyError(
      state,
      AuthenticationErrorBCHCHIPs.excessiveControlStackDepth,
    );
  }
  if (executionIsActive(state)) {
    return useOneStackItem(state, (nextState, [item]) =>
      pushToControlStackChipLoops(nextState, !stackItemIsTruthy(item)),
    );
  }
  return pushToControlStackChipLoops(state, false);
};

export const opEndIfChipLoops = <
  State extends AuthenticationProgramStateControlStackCHIPs &
    AuthenticationProgramStateError,
>(
  state: State,
) => {
  // eslint-disable-next-line functional/immutable-data
  const element = state.controlStack.pop();
  if (typeof element !== 'boolean') {
    return applyError(state, AuthenticationErrorCommon.unexpectedEndIf);
  }
  return state;
};

export const opElseChipLoops = <
  State extends AuthenticationProgramStateControlStackCHIPs &
    AuthenticationProgramStateError,
>(
  state: State,
) => {
  const top = state.controlStack[state.controlStack.length - 1];
  if (typeof top !== 'boolean') {
    return applyError(state, AuthenticationErrorCommon.unexpectedElse);
  }
  // eslint-disable-next-line functional/immutable-data
  state.controlStack[state.controlStack.length - 1] = !top;
  return state;
};

export const opBegin = <State extends AuthenticationProgramStateBCHCHIPs>(
  state: State,
) => pushToControlStackChipLoops(state, state.ip);

export const opUntil = <State extends AuthenticationProgramStateBCHCHIPs>(
  state: State,
) => {
  // eslint-disable-next-line functional/immutable-data
  const controlValue = state.controlStack.pop();
  if (typeof controlValue !== 'number') {
    return applyError(state, AuthenticationErrorBCHCHIPs.unexpectedUntil);
  }
  // eslint-disable-next-line functional/immutable-data
  state.repeatedBytes += encodeAuthenticationInstructions(
    state.instructions.slice(controlValue, state.ip),
  ).length;
  const activeBytecodeLength = encodeAuthenticationInstructions(
    state.instructions,
  ).length;
  if (
    state.repeatedBytes + activeBytecodeLength >
    ConsensusCommon.maximumBytecodeLength
  ) {
    return applyError(
      state,
      AuthenticationErrorBCHCHIPs.excessiveLooping,
      `Repeated bytes: ${state.repeatedBytes}; active bytecode length: ${activeBytecodeLength}`,
    );
  }
  return useOneStackItem(state, (nextState, [item]) => {
    if (item.length === 1 && item[0] === 1) {
      return nextState;
    }
    // eslint-disable-next-line functional/immutable-data
    nextState.ip = controlValue - 1;
    return nextState;
  });
};
