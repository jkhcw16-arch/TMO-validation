export interface ExigentFixtureResult {
  readonly status:"VALID"|"INVALID"|"INDETERMINATE";
  readonly failures:readonly string[];
  readonly predicates:readonly {readonly id:string;readonly status:string;readonly reason:string;readonly evidence:readonly string[]}[];
  readonly audit:Readonly<Record<string,unknown>>;
}
export function validateExigentFixture(input:unknown):ExigentFixtureResult;
export function applyNamedMutation(base:unknown,id:string):unknown;
