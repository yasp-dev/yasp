//! Dashboard users. Identity is `(OIDC issuer, subject)`, never the email (plan §9.1).

use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set};
use yasp_model::{Role, UnixMs, UserId};

use super::parse;
use crate::entity::users;
use crate::{Error, Result};

const T: &str = "users";

/// What a login tells us about a user.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Login {
    /// ID-token `iss`.
    pub issuer: String,
    /// ID-token `sub`.
    pub subject: String,
    /// Email, if the IdP sent one.
    pub email: Option<String>,
    /// Display name.
    pub name: Option<String>,
    /// Role mapped from the role claim at this login (`None`: the claim granted nothing).
    pub claim_role: Option<Role>,
    /// Values of the groups claim at this login.
    pub groups: Vec<String>,
    /// The IdP vouches for the email (lets a sign-in claim a SCIM-provisioned account).
    pub email_verified: bool,
}

/// A user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    /// Id.
    pub id: UserId,
    /// OIDC issuer.
    pub issuer: String,
    /// OIDC subject.
    pub subject: String,
    /// Email at last login.
    pub email: Option<String>,
    /// Name at last login.
    pub name: Option<String>,
    /// Role from the IdP claim at last login.
    pub claim_role: Option<Role>,
    /// Role granted locally by an admin (or `yasp admin grant`).
    pub local_role: Option<Role>,
    /// Disabled users can't log in and lose their sessions.
    pub disabled: bool,
    /// Last login.
    pub last_login_at: Option<UnixMs>,
    /// First login.
    pub created_at: UnixMs,
    /// Groups from the IdP's claim at the last sign-in.
    pub idp_groups: Vec<String>,
    /// The id the IdP's provisioning (SCIM) knows this user by.
    pub external_id: Option<String>,
    /// Created or updated by SCIM provisioning.
    pub scim_managed: bool,
}

impl User {
    /// The effective role: the higher of the claim role and the local grant.
    #[must_use]
    pub fn role(&self) -> Option<Role> {
        self.claim_role.max(self.local_role)
    }
}

fn decode(m: users::Model) -> Result<User> {
    Ok(User {
        id: m.id.into(),
        claim_role: m
            .claim_role
            .map(|r| parse(T, "claim_role", &r))
            .transpose()?,
        local_role: m
            .local_role
            .map(|r| parse(T, "local_role", &r))
            .transpose()?,
        issuer: m.oidc_issuer,
        subject: m.oidc_subject,
        email: m.email,
        name: m.name,
        disabled: m.disabled,
        last_login_at: m.last_login_at,
        created_at: m.created_at,
        idp_groups: m
            .idp_groups
            .and_then(|g| serde_json::from_value(g).ok())
            .unwrap_or_default(),
        external_id: m.external_id,
        scim_managed: m.scim_managed,
    })
}

/// Issuer of accounts that sign in with emailed links; their subject is the address.
pub const EMAIL_ISSUER: &str = "email";

/// The email-link account for `email`, if one was invited.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn email_account<C: ConnectionTrait>(db: &C, email: &str) -> Result<Option<User>> {
    users::Entity::find()
        .filter(users::Column::OidcIssuer.eq(EMAIL_ISSUER))
        .filter(users::Column::OidcSubject.eq(email.trim().to_ascii_lowercase()))
        .one(db)
        .await?
        .map(decode)
        .transpose()
}

/// Invites someone to sign in with emailed links: creates their account with `role`, or
/// sets the role of an existing one (and re-enables it).
///
/// # Errors
/// [`Error::Invalid`] for a malformed address, or database errors.
pub async fn invite_email<C: ConnectionTrait>(
    db: &C,
    email: &str,
    role: Role,
    now: UnixMs,
) -> Result<User> {
    let email = email.trim().to_ascii_lowercase();
    let ok = email.len() <= 254
        && email
            .split_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !d.starts_with('.'))
        && !email
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "<>\",;".contains(c));
    if !ok {
        return Err(Error::Invalid {
            field: "email",
            reason: format!("{email:?} is not an email address"),
        });
    }
    if let Some(u) = email_account(db, &email).await? {
        users::Entity::update_many()
            .col_expr(users::Column::LocalRole, Expr::value(role.as_str()))
            .col_expr(users::Column::Disabled, Expr::value(false))
            .filter(users::Column::Id.eq(u.id.uuid()))
            .exec(db)
            .await?;
        return Ok(User {
            local_role: Some(role),
            disabled: false,
            ..u
        });
    }
    let m = users::ActiveModel {
        id: Set(UserId::new().uuid()),
        oidc_issuer: Set(EMAIL_ISSUER.into()),
        oidc_subject: Set(email.clone()),
        email: Set(Some(email)),
        name: Set(None),
        claim_role: Set(None),
        local_role: Set(Some(role.as_str().to_owned())),
        disabled: Set(false),
        last_login_at: Set(None),
        created_at: Set(now),
        idp_groups: Set(Some(serde_json::json!([]))),
        external_id: Set(None),
        scim_managed: Set(false),
    };
    let row = users::Entity::insert(m).exec_with_returning(db).await?;
    decode(row)
}

/// Issuer of the shared account that demo visitors sign in as (`[demo]`).
pub const DEMO_ISSUER: &str = "demo";

/// The shared demo account, created on first use. It has the admin role so visitors can open
/// every screen; the dashboard refuses every change it tries to make.
///
/// # Errors
/// Database errors.
pub async fn ensure_demo_account<C: ConnectionTrait>(db: &C, now: UnixMs) -> Result<User> {
    use users::Column as C;
    users::Entity::insert(users::ActiveModel {
        id: Set(UserId::new().uuid()),
        oidc_issuer: Set(DEMO_ISSUER.into()),
        oidc_subject: Set("visitor".into()),
        email: Set(None),
        name: Set(Some("Demo visitor".into())),
        claim_role: Set(None),
        local_role: Set(Some(Role::Admin.as_str().to_owned())),
        disabled: Set(false),
        last_login_at: Set(None),
        created_at: Set(now),
        idp_groups: Set(Some(serde_json::json!([]))),
        external_id: Set(None),
        scim_managed: Set(false),
    })
    .on_conflict(
        OnConflict::columns([C::OidcIssuer, C::OidcSubject])
            .update_columns([C::LocalRole, C::Disabled])
            .to_owned(),
    )
    .exec_without_returning(db)
    .await?;
    users::Entity::find()
        .filter(C::OidcIssuer.eq(DEMO_ISSUER))
        .filter(C::OidcSubject.eq("visitor"))
        .one(db)
        .await?
        .ok_or(Error::NotFound("user"))
        .and_then(decode)
}

/// Subject placeholder for users SCIM created before their first sign-in.
pub const SCIM_SUBJECT_PREFIX: &str = "scim:";

/// Creates the user on first login, or refreshes email, name and claim role.
///
/// # Errors
/// Database errors.
pub async fn record_login<C: ConnectionTrait>(db: &C, login: &Login, now: UnixMs) -> Result<User> {
    use users::Column as C;
    // first sign-in of a user SCIM provisioned: take over the placeholder row (matched by
    // verified email) so their groups and role carry over
    if login.email_verified
        && login.issuer != EMAIL_ISSUER
        && let Some(email) = &login.email
        && users::Entity::find()
            .filter(C::OidcIssuer.eq(&login.issuer))
            .filter(C::OidcSubject.eq(&login.subject))
            .one(db)
            .await?
            .is_none()
        && let Some(placeholder) = users::Entity::find()
            .filter(C::Email.eq(email.as_str()))
            .filter(C::ScimManaged.eq(true))
            .filter(C::OidcSubject.starts_with(SCIM_SUBJECT_PREFIX))
            .one(db)
            .await?
    {
        users::Entity::update_many()
            .col_expr(C::OidcIssuer, Expr::value(login.issuer.clone()))
            .col_expr(C::OidcSubject, Expr::value(login.subject.clone()))
            .filter(C::Id.eq(placeholder.id))
            .exec(db)
            .await?;
    }
    users::Entity::insert(users::ActiveModel {
        id: Set(UserId::new().uuid()),
        oidc_issuer: Set(login.issuer.clone()),
        oidc_subject: Set(login.subject.clone()),
        email: Set(login.email.clone()),
        name: Set(login.name.clone()),
        claim_role: Set(login.claim_role.map(|r| r.as_str().to_owned())),
        local_role: Set(None),
        disabled: Set(false),
        last_login_at: Set(Some(now)),
        created_at: Set(now),
        idp_groups: Set(Some(serde_json::json!(login.groups))),
        external_id: Set(None),
        scim_managed: Set(false),
    })
    .on_conflict(
        OnConflict::columns([C::OidcIssuer, C::OidcSubject])
            .update_columns([
                C::Email,
                C::Name,
                C::ClaimRole,
                C::LastLoginAt,
                C::IdpGroups,
            ])
            .to_owned(),
    )
    .exec_without_returning(db)
    .await?;
    users::Entity::find()
        .filter(C::OidcIssuer.eq(&login.issuer))
        .filter(C::OidcSubject.eq(&login.subject))
        .one(db)
        .await?
        .ok_or(Error::NotFound("user"))
        .and_then(decode)
}

/// One user.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn get<C: ConnectionTrait>(db: &C, id: UserId) -> Result<Option<User>> {
    users::Entity::find_by_id(id.uuid())
        .one(db)
        .await?
        .map(decode)
        .transpose()
}

/// Users with this email (several IdP accounts may share one).
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn find_by_email<C: ConnectionTrait>(db: &C, email: &str) -> Result<Vec<User>> {
    users::Entity::find()
        .filter(users::Column::Email.eq(email))
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// All users, by email.
///
/// # Errors
/// Database errors or corrupt rows.
pub async fn list<C: ConnectionTrait>(db: &C) -> Result<Vec<User>> {
    users::Entity::find()
        .order_by_asc(users::Column::Email)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect()
}

/// Grants or removes a local role.
///
/// # Errors
/// [`Error::NotFound`] or a database error.
pub async fn set_local_role<C: ConnectionTrait>(
    db: &C,
    id: UserId,
    role: Option<Role>,
) -> Result<()> {
    let res = users::Entity::update_many()
        .col_expr(
            users::Column::LocalRole,
            Expr::value(role.map(|r| r.as_str().to_owned())),
        )
        .filter(users::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("user"));
    }
    Ok(())
}

/// Sets the role mapped from the IdP's groups (claim and SCIM).
///
/// # Errors
/// Database errors.
pub async fn set_claim_role<C: ConnectionTrait>(
    db: &C,
    id: UserId,
    role: Option<Role>,
) -> Result<()> {
    users::Entity::update_many()
        .col_expr(
            users::Column::ClaimRole,
            Expr::value(role.map(|r| r.as_str().to_owned())),
        )
        .filter(users::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    Ok(())
}

/// Enables or disables a user. Disabling also ends their sessions.
///
/// # Errors
/// [`Error::NotFound`] or a database error.
pub async fn set_disabled<C: super::Db>(db: &C, id: UserId, disabled: bool) -> Result<()> {
    let txn = crate::migrate::begin_write(db).await?;
    let res = users::Entity::update_many()
        .col_expr(users::Column::Disabled, Expr::value(disabled))
        .filter(users::Column::Id.eq(id.uuid()))
        .exec(&txn)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("user"));
    }
    if disabled {
        super::sessions::delete_for_user(&txn, id).await?;
    }
    txn.commit().await?;
    Ok(())
}

/// Every group a user belongs to: the IdP's groups claim at their last sign-in, plus groups
/// pushed by SCIM.
///
/// # Errors
/// Database errors.
pub async fn groups<C: ConnectionTrait>(db: &C, id: UserId) -> Result<Vec<String>> {
    let mut out = get(db, id).await?.map(|u| u.idp_groups).unwrap_or_default();
    for g in super::scim::groups_of(db, id).await? {
        if !out.contains(&g) {
            out.push(g);
        }
    }
    Ok(out)
}
