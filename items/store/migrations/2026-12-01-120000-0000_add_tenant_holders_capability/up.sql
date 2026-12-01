-- A tenant capability: granted through tenant roles, it lets a service
-- principal list the holders of the tenant's roles on the relying surface.
insert into catalog_action (name, description, builtin) values
    ('konklav:tenant:holders', 'List the holders of the tenant''s roles on the relying surface', true);
