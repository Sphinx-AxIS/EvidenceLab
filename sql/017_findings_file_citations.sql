-- File-based citations for findings.
--
-- evidence_ids points at integer database record ids. When a task's evidence
-- is a raw file under the evidence mount (read through the RLM evidence-file
-- tools) there is no record id to cite, so a finding carries its file
-- references here instead: "path" or "path:line" relative to the evidence root.
-- Idempotent: applied on every bootstrap.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS file_citations TEXT[] DEFAULT '{}';
