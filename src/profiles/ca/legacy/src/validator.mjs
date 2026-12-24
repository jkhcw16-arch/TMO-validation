const VALID = "VALID", INVALID = "INVALID", INDETERMINATE = "INDETERMINATE";
const establishedQualifications = new Set(["OBSERVED", "SUPPORTED", "CORROBORATED"]);
const required = ["fixture","profile","profileVersion","authority","resources","doctrinalPredicates","expectedConformance"];
const result = (status, failures=[], predicates=[], audit={}) => Object.freeze({status,failures:Object.freeze(failures),predicates:Object.freeze(predicates),audit:Object.freeze(audit)});
const predicate = (id,status,reason,evidence=[]) => Object.freeze({id,status,reason,evidence:Object.freeze(evidence)});
const millis = value => { const n=Date.parse(value); return Number.isFinite(n)?n:null; };

export function validateExigentFixture(input){
  const failures=[];
  if(!input || typeof input!=="object" || Array.isArray(input)) return result(INVALID,["V_SCHEMA"]);
  for(const k of required) if(!(k in input)) failures.push(`V_MISSING_${k.toUpperCase()}`);
  if(failures.length) return result(INVALID,failures);
  if(input.profile!=="TMO-CA") failures.push("V_PROFILE");
  const r=input.resources;
  if(!r || !Array.isArray(r.events)||!Array.isArray(r.sourceRecords)||!Array.isArray(r.assertions)) failures.push("V_RESOURCE_SCHEMA");
  if(failures.length) return result(INVALID,failures);

  const sources=new Map(r.sourceRecords.map(x=>[x.id,x]));
  const events=new Map(r.events.map(x=>[x.id,x]));
  for(const e of r.events){
    if(!e.id||!e.type||!e.time||!Array.isArray(e.sources)||!e.provenanceStatus) failures.push("V_EVENT_SCHEMA");
    if(e.time?.synthetic && e.sources.length<1) failures.push("V_SYNTHETIC_SOURCE_REQUIRED");
    if(e.sources.some(id=>!sources.has(id))) failures.push("V_SOURCE_ADDRESS");
    if(millis(e.time?.value)===null) failures.push("V_TIME");
  }
  if(failures.length) return result(INVALID,[...new Set(failures)]);

  const pre=events.get("evt-pre-entry"), entry=events.get("evt-entry"), post=events.get("evt-post-entry");
  const tPre=millis(pre?.time?.value), tEntry=millis(entry?.time?.value), tPost=millis(post?.time?.value);
  const predicates=[];
  predicates.push(predicate("p-search-entry", entry?INDETERMINATE:INVALID, entry?"Entry is asserted but unverified":"Entry event missing", entry?[entry.id]:[]));
  predicates.push(predicate("p-probable-cause", INDETERMINATE, "No verified pre-entry probable-cause record supplied"));
  predicates.push(predicate("p-exigency", INDETERMINATE, "Urgency is asserted but not established", pre?[pre.id]:[]));
  predicates.push(predicate("p-emergency-aid", INDETERMINATE, "Emergency-aid facts not independently established"));
  predicates.push(predicate("p-hot-pursuit", INDETERMINATE, "Hot-pursuit facts not supplied"));
  predicates.push(predicate("p-evidence-destruction", INDETERMINATE, "Imminent-destruction facts not supplied"));

  if(tPre===null||tEntry===null||tPost===null) {
    predicates.push(predicate("p-post-entry-bar",INVALID,"Temporal order cannot be established"));
    failures.push("LE-106_TEMPORAL_ORDER");
  } else if(!(tPre < tEntry && tEntry < tPost)) {
    predicates.push(predicate("p-post-entry-bar",INVALID,"Post-entry evidence is not preserved as later than entry",[post?.id].filter(Boolean)));
    failures.push("LE-106_RETROACTIVE_EVIDENCE");
  } else {
    predicates.push(predicate("p-post-entry-bar",VALID,"Post-entry evidence remains temporally non-curative",[post.id]));
  }

  // Assertions cannot establish facts or pass predicates unless separately qualified.
  for(const a of r.assertions){
    if(!sources.has(a.source)) failures.push("LE-101_ASSERTION_SOURCE");
    if(a.verification==="VERIFIED" && !establishedQualifications.has(a.qualification)) failures.push("LE-102_ASSERTION_FACT_COLLAPSE");
  }
  // Independence is origin-based.
  const origins=r.sourceRecords.map(x=>x.origin).filter(Boolean);
  if(new Set(origins).size < origins.length && input.claimedIndependentEvidenceCount>new Set(origins).size) failures.push("LE-104_ORIGIN_INDEPENDENCE");
  // Finding strength cannot exceed supplied provenance bound.
  if(Number.isFinite(input.proposedFindingStrength)&&Number.isFinite(input.provenanceBound)&&input.proposedFindingStrength>input.provenanceBound) failures.push("LE-105_PROVENANCE_BOUND");
  // Actor status cannot itself supply authorization.
  if(input.authorizationBasis==="GOVERNMENT_ACTOR_STATUS_ONLY") failures.push("LE-107_AUTHORIZATION_COLLAPSE");
  // Unknown cannot be coerced to pass.
  if(input.unknownAsPass===true) failures.push("LE-103_UNKNOWN_AS_PASS");
  // Asserted urgency cannot be promoted directly.
  if(input.assertedUrgencyAsEstablished===true) failures.push("LE-102_ASSERTION_FACT_COLLAPSE");

  const unique=[...new Set(failures)];
  const status=unique.length?INVALID:(predicates.some(p=>p.status===INDETERMINATE)?INDETERMINATE:VALID);
  return result(status,unique,predicates,{
    preservedSourceCount:sources.size,
    eventCount:events.size,
    independentOriginCount:new Set(origins).size,
    excludedRetroactiveEvidence:tPost!==null&&tEntry!==null&&tPost>tEntry?[post.id]:[]
  });
}

export function applyNamedMutation(base,id){
  const x=structuredClone(base);
  if(id==="EXIGENT-M01") x.assertedUrgencyAsEstablished=true;
  else if(id==="EXIGENT-M02") x.unknownAsPass=true;
  else if(id==="EXIGENT-M03") { x.resources.sourceRecords.push({...x.resources.sourceRecords[0],id:"src-pre-entry-copy"}); x.claimedIndependentEvidenceCount=4; }
  else if(id==="EXIGENT-M04") { x.provenanceBound=.4; x.proposedFindingStrength=.9; }
  else if(id==="EXIGENT-M05") x.resources.events.find(e=>e.id==="evt-post-entry").time.value="2026-01-01T12:01:00Z";
  else if(id==="EXIGENT-M06") x.authorizationBasis="GOVERNMENT_ACTOR_STATUS_ONLY";
  else if(id==="EXIGENT-P01") {/* baseline already preserves later evidence */}
  else throw new Error(`Unknown mutation: ${id}`);
  return x;
}
