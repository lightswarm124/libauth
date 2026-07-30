export enum AuthenticationErrorBCHCHIPs {
  invalidBoolean = 'Invalid input: this operation requires a valid boolean (VM Number 0 or VM Number 1).',
  unexpectedUntil = 'Encountered an OP_UNTIL that is not following a matching OP_BEGIN.',
  excessiveHashing = 'Program attempted a hashing operation that would exceed the density-derived hashing limit.',
  excessiveLooping = 'Program attempted an OP_UNTIL operation that would exceed the limit of repeated bytes (10,000 bytes minus active bytecode length).',
  excessiveOperationCost = 'Program attempted an operation that would exceed the BCH operation-cost limit.',
  excessiveControlStackDepth = 'Program exceeded the maximum conditional stack depth (100).',
  invalidEcOperand = 'Invalid EC operand:',
}
