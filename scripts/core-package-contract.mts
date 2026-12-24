import { CORE_OUTPUT_CONTRACT, CORE_OUTPUT_VERSION, CoreOutputStatus, asCoreEvaluationId, asCoreAuditRef, asCoreEvidenceRef, attachCoreDigest, computeCoreDigest, validateCoreBoundary, type CoreOutputEnvelope, type UnsignedCoreEnvelope, type CoreDigest, type CoreBoundaryResult } from '@jamiekinney/tmo-validation/core';
import type { CoreOutputEnvelope as AliasEnvelope, CoreEvaluationId } from '@jamiekinney/tmo-validation/core/contract';
import type { CoreOutputEnvelope as RootEnvelope } from '@jamiekinney/tmo-validation';
import type { CoreOutputEnvelope as CAEnvelope } from '@jamiekinney/tmo-validation/profiles/ca';
import type { CoreOutputEnvelope as EDEnvelope } from '@jamiekinney/tmo-validation/profiles/ed';
const version: '1.0.0'=CORE_OUTPUT_VERSION;
const id: CoreEvaluationId=asCoreEvaluationId('synthetic');
const payload: UnsignedCoreEnvelope={contract:CORE_OUTPUT_CONTRACT,contractVersion:version,evaluationId:id,status:CoreOutputStatus.VALID,assertions:[{id:'obs',kind:'OBSERVATION',statement:'Synthetic',evidence:[asCoreEvidenceRef('source')],confidence:{status:'ESTABLISHED',basis:'DERIVED'}}],auditRef:asCoreAuditRef('audit'),limitations:[],generatedAt:'2026-12-24T00:00:00.000Z'};
const output:CoreOutputEnvelope=attachCoreDigest(payload);
const aliases:[AliasEnvelope,RootEnvelope,CAEnvelope,EDEnvelope]=[output,output,output,output];
const identical:CoreOutputEnvelope=aliases[0];
const d:CoreDigest=computeCoreDigest(payload);
const result:CoreBoundaryResult=validateCoreBoundary(identical);
// @ts-expect-error evaluation IDs must be branded.
const invalid:CoreEvaluationId='unbranded';
// @ts-expect-error Core contract version is exactly 1.0.0.
const badVersion:CoreOutputEnvelope={...output,contractVersion:'1.1.0'};
// @ts-expect-error digest is required on a complete Core envelope.
const missing:CoreOutputEnvelope=payload;
void [d,result,invalid,badVersion,missing];
