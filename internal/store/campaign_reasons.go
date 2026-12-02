package store

// The worker marshals exported Go fields as Kind and Value. Accept the
// lower-case spellings too, and treat invalid reason arrays as empty.
const campaignReasonsJoin = `JOIN json_each(CASE WHEN json_valid(m.reasons) THEN m.reasons END) r
  ON typeof(r.key)='integer' AND r.type='object'`

// SQLite can push the value expression ahead of the virtual table's type
// constraint. Guard the JSON text itself before any path extraction.
const campaignReasonObject = `CASE WHEN json_valid(r.value) AND r.type='object' THEN r.value END`
const campaignReasonKind = `COALESCE(json_extract(` + campaignReasonObject + `, '$.Kind'), json_extract(` + campaignReasonObject + `, '$.kind'))`
const campaignReasonValue = `COALESCE(json_extract(` + campaignReasonObject + `, '$.Value'), json_extract(` + campaignReasonObject + `, '$.value'))`
