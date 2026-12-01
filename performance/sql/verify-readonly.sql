-- Ejecutar autenticado COMO soclite_perf_ro. Sólo inspección, sin DML de prueba.
SELECT current_user, current_database(), current_setting('default_transaction_read_only') AS read_only,
       current_setting('statement_timeout') AS statement_timeout;
SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
FROM pg_roles WHERE rolname = current_user;
SELECT n.nspname, c.relname,
       has_table_privilege(current_user, c.oid, 'INSERT') AS can_insert,
       has_table_privilege(current_user, c.oid, 'UPDATE') AS can_update,
       has_table_privilege(current_user, c.oid, 'DELETE') AS can_delete,
       has_table_privilege(current_user, c.oid, 'TRUNCATE') AS can_truncate,
       has_any_column_privilege(current_user, c.oid, 'UPDATE') AS can_update_column
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND c.relkind IN ('r','p')
ORDER BY n.nspname, c.relname;
SELECT pg_has_role(current_user, oid, 'MEMBER') AS member_of_other_role, rolname
FROM pg_roles WHERE rolname <> current_user AND pg_has_role(current_user, oid, 'MEMBER');
SELECT has_schema_privilege(current_user, 'soclite', 'CREATE') AS can_create_soclite,
       has_schema_privilege(current_user, 'public', 'CREATE') AS can_create_public,
       has_database_privilege(current_user, current_database(), 'CREATE') AS can_create_database_objects,
       has_database_privilege(current_user, current_database(), 'TEMP') AS can_create_temp;
-- Exigir todos los can_insert/update/delete/truncate y can_update_column = false.
-- Si PUBLIC concede escritura/funciones SECURITY DEFINER, el DBA debe revisarlo:
-- default_transaction_read_only NO es una barrera de autorización por sí solo.
