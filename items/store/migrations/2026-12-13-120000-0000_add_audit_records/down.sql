delete from catalog_action where name = 'konklav:audit:read';
drop table audit_record;
drop function audit_record_unchanged();
