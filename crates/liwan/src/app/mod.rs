mod core;
mod db;

#[cfg(feature = "import")]
pub mod import;
pub mod models;
pub use core::reports;
pub use core::{
    ExternalAccount, ExternalAuthError, ExternalAuthLogin, ExternalAuthStart, LinkOutcome, LiwanExternalAuth,
    MAX_LOGOUT_BODY, MAX_WEBHOOK_BODY, Rejection, SET_CONTENT_TYPE, WebhookError, email_domain,
};
use std::sync::Arc;

use crate::{config::Config, utils::writable::check_directory_writable};

use crate::utils::r2d2_sqlite::SqliteConnectionManager;
use anyhow::{Context, Result};
pub use core::PasswordUpdateOutcome;
use core::{
    LiwanApiKeys, LiwanEntities, LiwanEvents, LiwanOnboarding, LiwanProjectSettings, LiwanProjects, LiwanSessions,
    LiwanSettings, LiwanTeams, LiwanUsers,
};
use duckdb::DuckdbConnectionManager;

pub type DuckDBConn = r2d2::PooledConnection<DuckdbConnectionManager>;
pub type DuckDBPool = r2d2::Pool<DuckdbConnectionManager>;
pub type SqlitePool = r2d2::Pool<SqliteConnectionManager>;
#[cfg(feature = "import")]
pub use core::IMPORTED_VISITOR_PREFIX;
pub use core::{ApiKeyAccess, PruneStats};

pub struct Liwan {
    pub(crate) events_pool: DuckDBPool,

    pub events: LiwanEvents,
    pub api_keys: LiwanApiKeys,
    pub users: LiwanUsers,
    pub sessions: LiwanSessions,
    pub external_auth: LiwanExternalAuth,
    pub onboarding: LiwanOnboarding,
    pub entities: LiwanEntities,
    pub projects: LiwanProjects,
    pub teams: LiwanTeams,
    pub settings: LiwanSettings,
    pub project_settings: LiwanProjectSettings,
    pub geoip: Arc<core::LiwanGeoIP>,
    pub config: Config,
}

#[rustfmt::skip]
mod embedded {
    pub(super) mod app { refinery::embed_migrations!("src/migrations/app"); }
    pub(super) mod events { refinery::embed_migrations!("src/migrations/events"); }
}

impl Liwan {
    pub fn try_new(config: Config) -> Result<Arc<Self>> {
        tracing::debug!("Initializing app");
        let dir = std::path::Path::new(&config.data_dir);

        if !dir.exists() {
            tracing::debug!(path = config.data_dir, "Creating data directory since it doesn't exist");
            std::fs::create_dir_all(dir).context("Failed to create data directory")?;
        }
        check_directory_writable(dir);

        tracing::debug!("Initializing databases");
        let conn_app = db::init_sqlite(&dir.join("liwan-app.sqlite"), embedded::app::migrations::runner())?;
        let conn_events = db::init_duckdb(
            &dir.join("liwan-events.duckdb"),
            config.duckdb.clone(),
            embedded::events::migrations::runner(),
        )?;

        Self::from_pools(config, conn_app, conn_events)
    }

    pub fn new_memory(config: Config) -> Result<Arc<Self>> {
        tracing::debug!("Initializing app in memory");
        let conn_app = db::init_sqlite_mem(embedded::app::migrations::runner())?;
        let conn_events = db::init_duckdb_mem(embedded::events::migrations::runner())?;

        Self::from_pools(config, conn_app, conn_events)
    }

    fn from_pools(config: Config, conn_app: SqlitePool, conn_events: DuckDBPool) -> Result<Arc<Self>> {
        Ok(Self {
            geoip: core::LiwanGeoIP::try_new(config.clone())?.into(),

            events: LiwanEvents::try_new(conn_events.clone(), conn_app.clone(), config.visitor_group_rotation_hour)?,
            api_keys: LiwanApiKeys::new(conn_app.clone()),
            onboarding: LiwanOnboarding::try_new(&conn_app)?,
            sessions: LiwanSessions::new(conn_app.clone()),
            external_auth: LiwanExternalAuth::try_new(conn_app.clone(), &config)?,
            entities: LiwanEntities::new(conn_app.clone()),
            projects: LiwanProjects::new(conn_app.clone()),
            teams: LiwanTeams::new(conn_app.clone()),
            settings: LiwanSettings::try_new(conn_app.clone())?,
            project_settings: LiwanProjectSettings::new(conn_app.clone()),
            users: LiwanUsers::new(conn_app),

            events_pool: conn_events,
            config,
        }
        .into())
    }

    pub fn events_conn(&self) -> Result<DuckDBConn> {
        Ok(self.events_pool.get()?)
    }

    pub fn run_background_tasks(&self) {
        if !self.config.disable_ntp_check {
            tokio::task::spawn(async {
                if let Ok(result) = rsntp::AsyncSntpClient::new().synchronize("pool.ntp.org").await {
                    let offset_seconds = result.clock_offset().as_secs_f64();
                    if offset_seconds.abs() >= 5.0 * 60.0 {
                        tracing::warn!(
                            offset_seconds,
                            "System clock is not synchronized; analytics timestamps may be inaccurate"
                        );
                    }
                }
            });
        }
        tokio::task::spawn(core::keep_updated(self.geoip.clone()));
    }

    pub fn shutdown(&self) -> Result<()> {
        self.events_pool.get()?.execute("FORCE CHECKPOINT", [])?; // normal checkpoints don't seem to work consistently on shutdown
        tracing::info!("Shutting down");
        Ok(())
    }
}

#[cfg(any(debug_assertions, test))]
impl Liwan {
    pub fn seed_database(&self, count_per_entity: usize) -> Result<()> {
        use jiff::{SignedDuration, Timestamp};
        use models::{AccessPermission, AccessScope, ApiKeyExpiration, UserRole};

        let entities = vec![
            (
                "entity-1",
                "Entity 1",
                "example.com",
                vec!["public-project".to_string(), "private-project".to_string(), "clients".to_string()],
            ),
            ("entity-2", "Entity 2", "test.example.com", vec!["clients".to_string()]),
            ("entity-3", "Entity 3", "example.org", vec!["clients".to_string()]),
        ];
        let projects = [
            ("public-project", "Public Project", true),
            ("private-project", "Private Project", false),
            ("clients", "Clients", true),
        ];
        let users = [("admin", "admin", UserRole::Admin), ("user", "user", UserRole::User)];

        for (username, password, role) in users {
            self.users.create(username, password, role)?;
        }

        for (project_id, display_name, public) in projects {
            self.projects.create(
                &models::Project {
                    id: project_id.to_string(),
                    display_name: display_name.to_string(),
                    visibility: if public {
                        models::ProjectVisibility::Public
                    } else {
                        models::ProjectVisibility::Private
                    },
                    secret: None,
                },
                &[],
            )?;
        }

        let start = Timestamp::now().checked_sub(SignedDuration::from_hours(8760)).unwrap();
        let end = Timestamp::now();
        for (entity_id, display_name, fqdn, project_ids) in entities {
            self.entities.create(
                &models::Entity { id: entity_id.to_string(), display_name: display_name.to_string() },
                &project_ids,
            )?;
            let events = crate::utils::seed::random_events((start, end), entity_id, fqdn, count_per_entity);
            let now = std::time::Instant::now();
            self.events.append(events)?;

            tracing::info!("Seeded entity {} in {:?}", entity_id, now.elapsed());
        }

        let (key, _) = self.api_keys.create(
            "Expired example",
            &AccessScope::Selected(vec!["entity-1".into()]),
            &AccessScope::Selected(vec![]),
            &[AccessPermission::EventsBatch],
            ApiKeyExpiration::SevenDays,
        )?;
        self.api_keys.expire_for_seed(&key.id)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::{r2d2_sqlite::SqliteConnectionManager, refinery_sqlite::RqlConnection, timestamp::SqlTimestamp};
    use jiff::Timestamp;

    /// `V6` carries the fork's `users.oidc_issuer`/`oidc_subject` links over to
    /// `external_identities`, `V8`/`V9` apply upstream's api keys and teams on
    /// top of a fork database without losing accounts or sessions, and `V10`
    /// adds the account details and clears sessions.
    #[test]
    fn migrations_carry_a_fork_database_to_v10() {
        let pool = r2d2::Pool::new(SqliteConnectionManager::memory()).unwrap();
        let mut runner = embedded::app::migrations::runner();
        runner.set_migration_table_name("migrations");
        runner.set_target(refinery::Target::Version(5)).run(&mut RqlConnection(pool.get().unwrap())).unwrap();

        {
            let conn = pool.get().unwrap();
            conn.execute(
                "insert into users (username, password_hash, role, projects, auth) values ('bob', 'hash', 'admin', 'p1', 'password')",
                [],
            )
            .unwrap();
            conn.execute(
                "insert into users (username, password_hash, role, projects, email, oidc_issuer, oidc_subject, auth)
                 values ('alice', null, 'user', '', 'a@b.com', 'https://idp.example.com', 'sub-1', 'oidc')",
                [],
            )
            .unwrap();
            for (id, username) in [("s-bob", "bob"), ("s-alice", "alice")] {
                conn.execute(
                    "insert into sessions (id, username, expires_at) values (?, ?, ?)",
                    rusqlite::params![
                        id,
                        username,
                        SqlTimestamp(Timestamp::now() + jiff::SignedDuration::from_hours(1))
                    ],
                )
                .unwrap();
            }
        }

        let mut runner = embedded::app::migrations::runner();
        runner.set_migration_table_name("migrations");
        runner.set_target(refinery::Target::Version(7)).run(&mut RqlConnection(pool.get().unwrap())).unwrap();

        {
            let conn = pool.get().unwrap();
            conn.execute(
                "insert into users (username, password_hash, role, projects) values ('carol', 'hash', 'user', 'p1')",
                [],
            )
            .unwrap();
            conn.execute(
                "insert into users (username, password_hash, role, projects) values ('dave', null, 'user', '')",
                [],
            )
            .unwrap();
            conn.execute(
                "insert into external_identities (provider_key, subject, username) values ('company', 'sub-2', 'dave')",
                [],
            )
            .unwrap();
            for (id, username, sid) in [("s-carol", "carol", None), ("s-dave", "dave", Some("sid-dave"))] {
                conn.execute(
                    "insert into sessions (id, username, expires_at, external_sid) values (?, ?, ?, ?)",
                    rusqlite::params![
                        id,
                        username,
                        SqlTimestamp(Timestamp::now() + jiff::SignedDuration::from_hours(1)),
                        sid
                    ],
                )
                .unwrap();
            }
            conn.execute(
                "insert into projects (id, display_name, public, unlisted, secret) values ('p1', 'P1', 1, 1, null)",
                [],
            )
            .unwrap();
        }

        let mut runner = embedded::app::migrations::runner();
        runner.set_migration_table_name("migrations");
        runner.set_target(refinery::Target::Version(9)).run(&mut RqlConnection(pool.get().unwrap())).unwrap();

        let conn = pool.get().unwrap();
        let identities: Vec<(String, String, String)> = conn
            .prepare("select provider_key, subject, username from external_identities order by username")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            identities,
            vec![
                ("https://idp.example.com".to_string(), "sub-1".to_string(), "alice".to_string()),
                ("company".to_string(), "sub-2".to_string(), "dave".to_string()),
            ]
        );

        let columns: Vec<String> = conn
            .prepare("select name from pragma_table_info('users')")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(columns, vec!["username", "password_hash", "role"]);

        assert!(
            !conn.prepare("select 1 from sqlite_master where name = 'oidc_auth_state'").unwrap().exists([]).unwrap()
        );
        let sessions: u32 = conn.query_row("select count(*) from sessions", [], |row| row.get(0)).unwrap();
        assert_eq!(sessions, 4);
        let sid: Option<String> =
            conn.query_row("select external_sid from sessions where id = 's-dave'", [], |row| row.get(0)).unwrap();
        assert_eq!(sid.as_deref(), Some("sid-dave"));

        for table in ["teams", "team_users", "team_projects", "team_entities", "api_keys"] {
            assert!(
                conn.prepare("select 1 from sqlite_master where type = 'table' and name = ?")
                    .unwrap()
                    .exists([table])
                    .unwrap(),
                "{table} missing"
            );
        }
        let visibility: String =
            conn.query_row("select visibility from projects where id = 'p1'", [], |row| row.get(0)).unwrap();
        assert_eq!(visibility, "unlisted");
        drop(conn);

        let mut runner = embedded::app::migrations::runner();
        runner.set_migration_table_name("migrations");
        runner.run(&mut RqlConnection(pool.get().unwrap())).unwrap();

        let conn = pool.get().unwrap();
        let sessions: u32 = conn.query_row("select count(*) from sessions", [], |row| row.get(0)).unwrap();
        assert_eq!(sessions, 0);
        let columns = |table: &str| -> Vec<String> {
            conn.prepare("select name from pragma_table_info(?)")
                .unwrap()
                .query_map([table], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        assert_eq!(
            columns("users"),
            vec!["username", "password_hash", "role", "display_name", "provider_display_name"]
        );
        for column in ["last_used_at", "country", "device", "city"] {
            assert!(columns("sessions").iter().any(|name| name == column), "sessions.{column} missing");
        }
    }
}
