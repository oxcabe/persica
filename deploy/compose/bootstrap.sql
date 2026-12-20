-- Use a database-specific role for local migrations and runtime queries.
\getenv password POSTGRES_PASSWORD
ALTER ROLE postgres PASSWORD NULL;
CREATE ROLE persica LOGIN PASSWORD :'password';
ALTER DATABASE persica OWNER TO persica;
