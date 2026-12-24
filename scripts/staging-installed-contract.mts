import {
  Status,
  validateCode,
  type PrimeCode,
  type ValidationResult,
  type TrustedGenesis,
  type CheckpointStore,
  type SignedAudit,
  initializeGenesis,
  SqliteAuditHistory,
  AuditRuntime,
  AuditRuntimeWriter,
  DEFAULT_AUDIT_RUNTIME_LIMITS,
  type AuditRuntimeLimits,
  type AuditRuntimeTrust,
  type AuditGenesisTrust,
  type AuditAppendTrust,
  type AuditRuntimeResult,
  type AuditWriteResult,
  type AuthenticatedHistory
} from '@jamiekinney/tmo-validation';

const code: PrimeCode = {composite:2n,primes:[2],roles:[1],mapping:new Map([[0,2]])};
const result: ValidationResult = validateCode(code);
const status: Status = result.status;

// @ts-expect-error composite must be bigint
validateCode({...code,composite:2});

const initializer: (
  record: SignedAudit,
  trust: TrustedGenesis,
  store: CheckpointStore
) => Promise<boolean> = initializeGenesis;
const historyStore: SqliteAuditHistory = new SqliteAuditHistory(':memory:');
const checkpoint: { readonly length: number; readonly head: string } | null = historyStore.readCheckpoint('contract');
const runtimeLimits: AuditRuntimeLimits = {...DEFAULT_AUDIT_RUNTIME_LIMITS, maxHistoryRecords: 10};
const runtime: AuditRuntime = new AuditRuntime(historyStore, runtimeLimits);
const writer: AuditRuntimeWriter = new AuditRuntimeWriter(historyStore, runtimeLimits);
const reconstruct: (trust: AuditRuntimeTrust) => AuditRuntimeResult = runtime.reconstruct.bind(runtime);
const initialize: (record: unknown, trust: AuditGenesisTrust) => AuditWriteResult = writer.initialize.bind(writer);
const append: (record: unknown, trust: AuditAppendTrust) => AuditWriteResult = writer.append.bind(writer);
function verifiedHistory(result: AuditRuntimeResult): AuthenticatedHistory | null {
  return result.status === 'VERIFIED' ? result.history : null;
}
// @ts-expect-error resource limits must be numeric
new AuditRuntime(historyStore, {...runtimeLimits, maxHistoryRecords: '10'});
historyStore.close();

import { LE_PROFILE_ID } from '@jamiekinney/tmo-validation/profiles/le';
import { CA_PROFILE_VERSION, caProfile, createLEAuditResolver } from '@jamiekinney/tmo-validation/profiles/ca';
import { ED_PROFILE_VERSION, evaluateProductionQA, type ProductionQAInput } from '@jamiekinney/tmo-validation/profiles/ed';
const le: typeof LE_PROFILE_ID = 'LE';
const ca: typeof CA_PROFILE_VERSION = CA_PROFILE_VERSION;
const ed: typeof ED_PROFILE_VERSION = ED_PROFILE_VERSION;
const edEvaluator: (input: ProductionQAInput) => ReturnType<typeof evaluateProductionQA> = evaluateProductionQA;
void [le, ca, ed, edEvaluator, caProfile, createLEAuditResolver];

import { qualifyLEReview, verifyLEBoundReview, type LEBoundReview, type LEBoundReviewInput, type LEReviewTrust } from '@jamiekinney/tmo-validation/profiles/le';
const leQualifier: (input: LEBoundReviewInput, trust: LEReviewTrust) => LEBoundReview = qualifyLEReview;
const leReplay: (receipt: unknown, input: LEBoundReviewInput, trust: LEReviewTrust) => boolean = verifyLEBoundReview;
void [leQualifier, leReplay];

import { consumeLEContextProof,deriveLEProofContext,leProofCheckpointSnapshot,LE_CONTEXT_PROOF_SCHEMA,type LEContextProofTrust,type LEContextBoundProof,type LEProofIssuance,type LEProofContext,type LEContextProofOutcome } from '@jamiekinney/tmo-validation/profiles/le';
const redeem: (receipt: unknown,input: LEBoundReviewInput,trust: LEContextProofTrust)=>Promise<LEContextProofOutcome>=consumeLEContextProof;
const derive: (input: LEBoundReviewInput,issuance: LEProofIssuance,trust: Pick<LEContextProofTrust,'review'|'actor'|'now'|'maxLifetimeMs'>)=>LEProofContext|null=deriveLEProofContext;
const proofSchema: LEContextBoundProof['schema']=LE_CONTEXT_PROOF_SCHEMA;
void [redeem,derive,proofSchema,leProofCheckpointSnapshot];
