//! SCIM provisioning storage: users the identity provider creates, updates and removes,
//! and the groups it pushes with their members. Users SCIM creates before their first
//! sign-in hold a placeholder subject until that sign-in claims the row (matched by
//! verified email, see [`super::users::record_login`]).

use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder,
    QuerySelect, Set,
};
use yasp_model::{UnixMs, UserId};

use super::users::{self, SCIM_SUBJECT_PREFIX, User};
use crate::entity::{scim_group_members as gm, scim_groups as g, users as u};
use crate::{Error, Result};

/// What SCIM sends for a user.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserInput {
    /// `userName`: the email the user signs in with.
    pub user_name: String,
    /// Display name.
    pub name: Option<String>,
    /// The IdP's id for the user.
    pub external_id: Option<String>,
    /// `active: false` disables the user and ends their sessions.
    pub active: bool,
}

/// A group pushed by SCIM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// Id.
    pub id: uuid::Uuid,
    /// Name, matched against pages' allowed groups.
    pub display_name: String,
    /// The IdP's id for the group.
    pub external_id: Option<String>,
    /// Members.
    pub members: Vec<UserId>,
    /// Created.
    pub created_at: UnixMs,
    /// Last change.
    pub updated_at: UnixMs,
}

fn check_user(i: &UserInput) -> Result<()> {
    let n = i.user_name.trim();
    if n.is_empty() || n.len() > 320 {
        return Err(Error::Invalid {
            field: "userName",
            reason: "required, up to 320 characters".into(),
        });
    }
    Ok(())
}

/// Provisions a user. An existing user with the same email is linked instead of duplicated.
///
/// # Errors
/// [`Error::Invalid`] or database errors.
pub async fn create_user<C: super::Db>(
    db: &C,
    issuer: &str,
    i: &UserInput,
    now: UnixMs,
) -> Result<User> {
    check_user(i)?;
    let email = i.user_name.trim().to_owned();
    let existing = u::Entity::find()
        .filter(u::Column::Email.eq(email.as_str()))
        .one(db)
        .await?;
    let id = if let Some(m) = existing {
        m.id
    } else {
        let id = UserId::new().uuid();
        u::Entity::insert(u::ActiveModel {
            id: Set(id),
            oidc_issuer: Set(issuer.to_owned()),
            oidc_subject: Set(format!("{SCIM_SUBJECT_PREFIX}{email}")),
            email: Set(Some(email.clone())),
            name: Set(i.name.clone()),
            claim_role: Set(None),
            local_role: Set(None),
            disabled: Set(!i.active),
            last_login_at: Set(None),
            created_at: Set(now),
            idp_groups: Set(None),
            external_id: Set(i.external_id.clone()),
            scim_managed: Set(true),
        })
        .exec_without_returning(db)
        .await?;
        id
    };
    update_user(db, id.into(), i).await?;
    users::get(db, id.into())
        .await?
        .ok_or(Error::NotFound("user"))
}

/// Replaces a provisioned user's attributes. Deactivating ends their sessions.
///
/// # Errors
/// [`Error::NotFound`], [`Error::Invalid`] or database errors.
pub async fn update_user<C: super::Db>(db: &C, id: UserId, i: &UserInput) -> Result<User> {
    check_user(i)?;
    let res = u::Entity::update_many()
        .col_expr(u::Column::Email, Expr::value(i.user_name.trim().to_owned()))
        .col_expr(u::Column::Name, Expr::value(i.name.clone()))
        .col_expr(u::Column::ExternalId, Expr::value(i.external_id.clone()))
        .col_expr(u::Column::ScimManaged, Expr::value(true))
        .filter(u::Column::Id.eq(id.uuid()))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("user"));
    }
    users::set_disabled(db, id, !i.active).await?;
    users::get(db, id).await?.ok_or(Error::NotFound("user"))
}

/// Removes a user and their sessions.
///
/// # Errors
/// Database errors.
pub async fn delete_user<C: super::Db>(db: &C, id: UserId) -> Result<bool> {
    super::sessions::delete_for_user(db, id).await?;
    Ok(u::Entity::delete_by_id(id.uuid())
        .exec(db)
        .await?
        .rows_affected
        > 0)
}

/// Users, optionally filtered by `userName` or `externalId`, a page at a time
/// (`start` is 1-based, as in SCIM). Returns the total and the page.
///
/// # Errors
/// Database errors.
pub async fn list_users<C: ConnectionTrait>(
    db: &C,
    user_name: Option<&str>,
    external_id: Option<&str>,
    start: u64,
    count: u64,
) -> Result<(u64, Vec<User>)> {
    let mut q = u::Entity::find()
        .order_by_asc(u::Column::CreatedAt)
        .order_by_asc(u::Column::Id);
    if let Some(n) = user_name {
        q = q.filter(u::Column::Email.eq(n));
    }
    if let Some(x) = external_id {
        q = q.filter(u::Column::ExternalId.eq(x));
    }
    let total = q.clone().count(db).await?;
    let rows = q
        .offset(start.saturating_sub(1))
        .limit(count)
        .all(db)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        if let Some(user) = users::get(db, r.id.into()).await? {
            out.push(user);
        }
    }
    Ok((total, out))
}

// ------------------------------------------------------------------------- groups ---

async fn load_group<C: ConnectionTrait>(db: &C, m: g::Model) -> Result<Group> {
    let members = gm::Entity::find()
        .filter(gm::Column::GroupId.eq(m.id))
        .all(db)
        .await?
        .into_iter()
        .map(|r| r.user_id.into())
        .collect();
    Ok(Group {
        id: m.id,
        display_name: m.display_name,
        external_id: m.external_id,
        members,
        created_at: m.created_at,
        updated_at: m.updated_at,
    })
}

fn check_group(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.len() > 200 {
        return Err(Error::Invalid {
            field: "displayName",
            reason: "required, up to 200 characters".into(),
        });
    }
    Ok(())
}

/// One group.
///
/// # Errors
/// Database errors.
pub async fn get_group<C: ConnectionTrait>(db: &C, id: uuid::Uuid) -> Result<Option<Group>> {
    match g::Entity::find_by_id(id).one(db).await? {
        Some(m) => Ok(Some(load_group(db, m).await?)),
        None => Ok(None),
    }
}

/// Groups, optionally filtered by `displayName` or `externalId`, a page at a time.
///
/// # Errors
/// Database errors.
pub async fn list_groups<C: ConnectionTrait>(
    db: &C,
    display_name: Option<&str>,
    external_id: Option<&str>,
    start: u64,
    count: u64,
) -> Result<(u64, Vec<Group>)> {
    let mut q = g::Entity::find().order_by_asc(g::Column::DisplayName);
    if let Some(n) = display_name {
        q = q.filter(g::Column::DisplayName.eq(n));
    }
    if let Some(x) = external_id {
        q = q.filter(g::Column::ExternalId.eq(x));
    }
    let total = q.clone().count(db).await?;
    let mut out = Vec::new();
    for m in q
        .offset(start.saturating_sub(1))
        .limit(count)
        .all(db)
        .await?
    {
        out.push(load_group(db, m).await?);
    }
    Ok((total, out))
}

/// Creates a group with its members.
///
/// # Errors
/// [`Error::Invalid`], [`Error::Conflict`] (name taken) or database errors.
pub async fn create_group<C: super::Db>(
    db: &C,
    name: &str,
    external_id: Option<&str>,
    members: &[UserId],
    now: UnixMs,
) -> Result<Group> {
    check_group(name)?;
    let id = uuid::Uuid::now_v7();
    let txn = crate::migrate::begin_write(db).await?;
    g::Entity::insert(g::ActiveModel {
        id: Set(id),
        display_name: Set(name.trim().to_owned()),
        external_id: Set(external_id.map(str::to_owned)),
        created_at: Set(now),
        updated_at: Set(now),
    })
    .exec_without_returning(&txn)
    .await
    .map_err(crate::conflict(&format!("a group named {name:?}")))?;
    add_members(&txn, id, members).await?;
    txn.commit().await?;
    get_group(db, id).await?.ok_or(Error::NotFound("group"))
}

/// Renames a group and, when given, replaces its members.
///
/// # Errors
/// [`Error::NotFound`], [`Error::Invalid`], [`Error::Conflict`] or database errors.
pub async fn update_group<C: super::Db>(
    db: &C,
    id: uuid::Uuid,
    name: Option<&str>,
    external_id: Option<Option<&str>>,
    members: Option<&[UserId]>,
    now: UnixMs,
) -> Result<Group> {
    let txn = crate::migrate::begin_write(db).await?;
    let mut q = g::Entity::update_many().col_expr(g::Column::UpdatedAt, Expr::value(now));
    if let Some(n) = name {
        check_group(n)?;
        q = q.col_expr(g::Column::DisplayName, Expr::value(n.trim().to_owned()));
    }
    if let Some(x) = external_id {
        q = q.col_expr(g::Column::ExternalId, Expr::value(x.map(str::to_owned)));
    }
    let res = q
        .filter(g::Column::Id.eq(id))
        .exec(&txn)
        .await
        .map_err(crate::conflict("a group with that name"))?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("group"));
    }
    if let Some(m) = members {
        gm::Entity::delete_many()
            .filter(gm::Column::GroupId.eq(id))
            .exec(&txn)
            .await?;
        add_members(&txn, id, m).await?;
    }
    txn.commit().await?;
    get_group(db, id).await?.ok_or(Error::NotFound("group"))
}

/// Adds members (unknown users and existing members are skipped).
///
/// # Errors
/// Database errors.
pub async fn add_members<C: ConnectionTrait>(
    db: &C,
    group: uuid::Uuid,
    members: &[UserId],
) -> Result<()> {
    for m in members {
        let known = u::Entity::find_by_id(m.uuid()).one(db).await?.is_some();
        let have = gm::Entity::find_by_id((group, m.uuid()))
            .one(db)
            .await?
            .is_some();
        if known && !have {
            gm::Entity::insert(gm::ActiveModel {
                group_id: Set(group),
                user_id: Set(m.uuid()),
            })
            .exec_without_returning(db)
            .await?;
        }
    }
    Ok(())
}

/// Removes members.
///
/// # Errors
/// Database errors.
pub async fn remove_members<C: ConnectionTrait>(
    db: &C,
    group: uuid::Uuid,
    members: &[UserId],
) -> Result<()> {
    let ids: Vec<uuid::Uuid> = members.iter().map(|m| m.uuid()).collect();
    gm::Entity::delete_many()
        .filter(gm::Column::GroupId.eq(group))
        .filter(gm::Column::UserId.is_in(ids))
        .exec(db)
        .await?;
    Ok(())
}

/// Deletes a group.
///
/// # Errors
/// Database errors.
pub async fn delete_group<C: ConnectionTrait>(db: &C, id: uuid::Uuid) -> Result<bool> {
    Ok(g::Entity::delete_by_id(id).exec(db).await?.rows_affected > 0)
}

/// Names of the SCIM groups a user is in.
///
/// # Errors
/// Database errors.
pub async fn groups_of<C: ConnectionTrait>(db: &C, user: UserId) -> Result<Vec<String>> {
    let ids: Vec<uuid::Uuid> = gm::Entity::find()
        .filter(gm::Column::UserId.eq(user.uuid()))
        .all(db)
        .await?
        .into_iter()
        .map(|r| r.group_id)
        .collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(g::Entity::find()
        .filter(g::Column::Id.is_in(ids))
        .order_by_asc(g::Column::DisplayName)
        .all(db)
        .await?
        .into_iter()
        .map(|m| m.display_name)
        .collect())
}
