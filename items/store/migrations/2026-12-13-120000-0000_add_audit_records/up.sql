-- The audit log (`audit.*`): one record per control-plane change that
-- succeeded, written in its transaction. Records hold ids, never bodies.
create table audit_record (
    id uuid primary key,
    recorded_at timestamptz not null default now(),
    -- The operator's subject and session; both null for the bootstrap token.
    actor_subject_id uuid,
    actor_session_id uuid,
    -- Method and route, such as `PUT /v1/subjects/{id}`.
    operation text not null,
    path text not null,
    -- The ids the path names, by parameter name.
    targets jsonb not null default '{}',
    -- The id of what the request created, when its answer names one.
    created_id text,
    -- Every id the record names, the path's and the created one, to find
    -- the records about an object.
    target_ids text[] not null default '{}',
    status smallint not null,
    batch_id uuid
);

create index audit_record_recorded on audit_record (recorded_at);
create index audit_record_actor on audit_record (actor_subject_id, id);
create index audit_record_target_ids on audit_record using gin (target_ids);

-- Records never change (`audit.append-only`); only retention deletes them.
create function audit_record_unchanged() returns trigger language plpgsql as $$
begin
    raise exception 'audit records are append-only';
end;
$$;

create trigger audit_record_unchanged
before update on audit_record
for each row execute function audit_record_unchanged();

insert into catalog_action (name, description, builtin) values
    ('konklav:audit:read', 'Read the audit log', true);
