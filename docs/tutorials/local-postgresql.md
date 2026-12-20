# Prepare a Local PostgreSQL Database

Create an empty database for [two Persica replicas](../how-to/deploy-with-postgresql.md). You will give one login ownership of the database and use another to serve requests. If you already have a dedicated PostgreSQL 18 database and both logins, go straight to the replica guide.

## Set Up the Working Directory

From the repository root, enter the development shell. It includes PostgreSQL 18, curl, and jq.

```sh
nix develop
```

Use a fresh shell without PostgreSQL connection settings such as `PGHOSTADDR` or `PGSERVICE`. Build Persica and make a private working directory outside the checkout.

```sh
cargo build --locked -p persica-server
mkdir -m 700 ~/persica-lab
```

If the directory already exists, stop and choose a new name. The directory will hold your database, signing keys, and administrative token. Copy the server and its [database grants](../../deploy/postgres/grant-runtime.sql) into it.

```sh
cp target/debug/persica deploy/postgres/grant-runtime.sql ~/persica-lab/
cd ~/persica-lab
```

## Keep the Database Local

Initialize a cluster in `pgdata`. The [local trust setting](https://www.postgresql.org/docs/18/auth-trust.html) lets anyone who can reach the socket connect as any database role. Keep the socket inside the private directory.

```sh
initdb -D pgdata --no-locale --encoding=UTF8 \
  --auth-local=trust --auth-host=reject
pwd
```

Open `pgdata/postgresql.conf` and add these two lines at the end. Replace `/Users/river/persica-lab` with the absolute path that `pwd` printed. The empty address list disables TCP.

```ini
listen_addresses = ''
unix_socket_directories = '/Users/river/persica-lab'
```

Start the database.

```sh
pg_ctl -D pgdata -l postgres.log start
```

Wait for `server started`. If startup fails, check `postgres.log` and the socket directory.

## Create the Two Logins

Use `-h "$PWD"` to connect through the socket in your working directory. Create the two logins and give only `persica_migrator` ownership of the database.

```sh
createuser -h "$PWD" persica_migrator
createuser -h "$PWD" persica_app
createdb -h "$PWD" -O persica_migrator persica
```

Connect as the owner and check the database name.

```sh
psql -X -h "$PWD" -U persica_migrator -d persica \
  -c 'SELECT current_database(), current_user'
```

Expect `persica` and `persica_migrator`. Leave this terminal open and [run two replicas](../how-to/deploy-with-postgresql.md). You grant the application login access after the migration creates the tables.

## Stop the Database

When all Persica processes have stopped, run this command from `~/persica-lab`.

```sh
pg_ctl -D pgdata stop
```

The database stays on disk. To resume, run the same start command. To discard the exercise, check the directory path and remove only the private directory you created, including any backups.
