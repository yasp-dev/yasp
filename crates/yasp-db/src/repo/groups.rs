//! Component groups: headings on the status page that collect related components ("Europe",
//! "Core API"). A group shows the worst status of its members and can start collapsed;
//! a collapsed group opens by itself while one of its members has a problem.

use std::collections::HashMap;

use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Set,
};
use uuid::Uuid;
use yasp_model::{ComponentId, PageId};

use super::validate_name;
use crate::entity::{component_groups as g, page_components as pc};
use crate::{Error, Result};

/// A group on a page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// Id.
    pub id: Uuid,
    /// Heading.
    pub name: String,
    /// Order on the page.
    pub position: i32,
    /// Starts collapsed (opens while a member has a problem).
    pub collapsed: bool,
}

fn decode(m: g::Model) -> Group {
    Group {
        id: m.id,
        name: m.name,
        position: m.position,
        collapsed: m.collapsed_default,
    }
}

/// Groups of `page`, in page order.
///
/// # Errors
/// Database errors.
pub async fn list<C: ConnectionTrait>(db: &C, page: PageId) -> Result<Vec<Group>> {
    Ok(g::Entity::find()
        .filter(g::Column::PageId.eq(page.uuid()))
        .order_by_asc(g::Column::Position)
        .order_by_asc(g::Column::Name)
        .all(db)
        .await?
        .into_iter()
        .map(decode)
        .collect())
}

/// Adds a group at the end of the page.
///
/// # Errors
/// [`Error::Invalid`] for a bad name, or database errors.
pub async fn create<C: ConnectionTrait>(db: &C, page: PageId, name: &str) -> Result<Group> {
    validate_name(name)?;
    let next = list(db, page)
        .await?
        .iter()
        .map(|g| g.position)
        .max()
        .unwrap_or(0)
        + 1;
    let m = g::ActiveModel {
        id: Set(Uuid::now_v7()),
        page_id: Set(page.uuid()),
        name: Set(name.trim().to_owned()),
        description: Set(None),
        position: Set(next),
        collapsed_default: Set(false),
    }
    .insert(db)
    .await?;
    Ok(decode(m))
}

/// Renames a group and sets whether it starts collapsed.
///
/// # Errors
/// [`Error::Invalid`], [`Error::NotFound`] or database errors.
pub async fn update<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
    name: &str,
    collapsed: bool,
) -> Result<()> {
    validate_name(name)?;
    let res = g::Entity::update_many()
        .col_expr(g::Column::Name, Expr::value(name.trim()))
        .col_expr(g::Column::CollapsedDefault, Expr::value(collapsed))
        .filter(g::Column::Id.eq(id))
        .exec(db)
        .await?;
    if res.rows_affected == 0 {
        return Err(Error::NotFound("group"));
    }
    Ok(())
}

/// Moves a group one place up (`-1`) or down (`1`).
///
/// # Errors
/// Database errors.
pub async fn shift<C: ConnectionTrait>(db: &C, page: PageId, id: Uuid, by: i32) -> Result<()> {
    let mut all = list(db, page).await?;
    let Some(i) = all.iter().position(|g| g.id == id) else {
        return Err(Error::NotFound("group"));
    };
    let j = i
        .saturating_add_signed(isize::try_from(by).unwrap_or(0))
        .min(all.len() - 1);
    all.swap(i, j);
    for (n, grp) in all.iter().enumerate() {
        g::Entity::update_many()
            .col_expr(
                g::Column::Position,
                Expr::value(i32::try_from(n).unwrap_or(0)),
            )
            .filter(g::Column::Id.eq(grp.id))
            .exec(db)
            .await?;
    }
    Ok(())
}

/// Deletes a group; its members stay on the page, ungrouped.
///
/// # Errors
/// Database errors.
pub async fn delete<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<bool> {
    pc::Entity::update_many()
        .col_expr(pc::Column::GroupId, Expr::value(Option::<Uuid>::None))
        .filter(pc::Column::GroupId.eq(id))
        .exec(db)
        .await?;
    Ok(g::Entity::delete_by_id(id).exec(db).await?.rows_affected > 0)
}

/// Which group each component of `page` is in.
///
/// # Errors
/// Database errors.
pub async fn placements<C: ConnectionTrait>(
    db: &C,
    page: PageId,
) -> Result<HashMap<ComponentId, Uuid>> {
    Ok(pc::Entity::find()
        .filter(pc::Column::PageId.eq(page.uuid()))
        .all(db)
        .await?
        .into_iter()
        .filter_map(|r| Some((ComponentId::from(r.component_id), r.group_id?)))
        .collect())
}

/// Puts a component in a group (`None`: ungrouped).
///
/// # Errors
/// Database errors.
pub async fn place<C: ConnectionTrait>(
    db: &C,
    page: PageId,
    component: ComponentId,
    group: Option<Uuid>,
) -> Result<()> {
    pc::Entity::insert(pc::ActiveModel {
        page_id: Set(page.uuid()),
        component_id: Set(component.uuid()),
        group_id: Set(group),
        position: Set(0),
    })
    .on_conflict(
        OnConflict::columns([pc::Column::PageId, pc::Column::ComponentId])
            .update_column(pc::Column::GroupId)
            .to_owned(),
    )
    .exec_without_returning(db)
    .await?;
    Ok(())
}

/// Each component's group and position on `page` (components never arranged are absent).
///
/// # Errors
/// Database errors.
pub async fn layout<C: ConnectionTrait>(
    db: &C,
    page: PageId,
) -> Result<HashMap<ComponentId, (Option<Uuid>, i32)>> {
    Ok(pc::Entity::find()
        .filter(pc::Column::PageId.eq(page.uuid()))
        .all(db)
        .await?
        .into_iter()
        .map(|r| (ComponentId::from(r.component_id), (r.group_id, r.position)))
        .collect())
}

/// Saves the whole arrangement at once: groups in `groups` order, and every component in
/// `components` order with its group (`None`: ungrouped). Unknown groups are ignored.
///
/// # Errors
/// Database errors.
pub async fn save_layout<C: super::Db>(
    db: &C,
    page: PageId,
    groups: &[Uuid],
    components: &[(ComponentId, Option<Uuid>)],
) -> Result<()> {
    let txn = db.begin().await?;
    let known: std::collections::HashSet<Uuid> =
        list(&txn, page).await?.into_iter().map(|g| g.id).collect();
    for (n, id) in groups.iter().filter(|g| known.contains(g)).enumerate() {
        g::Entity::update_many()
            .col_expr(
                g::Column::Position,
                Expr::value(i32::try_from(n).unwrap_or(0)),
            )
            .filter(g::Column::Id.eq(*id))
            .exec(&txn)
            .await?;
    }
    for (n, (c, group)) in components.iter().enumerate() {
        let group = group.filter(|g| known.contains(g));
        pc::Entity::insert(pc::ActiveModel {
            page_id: Set(page.uuid()),
            component_id: Set(c.uuid()),
            group_id: Set(group),
            position: Set(i32::try_from(n).unwrap_or(0)),
        })
        .on_conflict(
            OnConflict::columns([pc::Column::PageId, pc::Column::ComponentId])
                .update_columns([pc::Column::GroupId, pc::Column::Position])
                .to_owned(),
        )
        .exec_without_returning(&txn)
        .await
        .map_err(|e| match e.sql_err() {
            Some(sea_orm::SqlErr::ForeignKeyConstraintViolation(_)) => Error::NotFound("component"),
            _ => Error::Db(e),
        })?;
    }
    txn.commit().await?;
    Ok(())
}

/// Sorts components into page order: arranged ones by position, the rest after them by name.
pub fn sort_by_layout<T>(
    items: &mut [T],
    id: impl Fn(&T) -> ComponentId,
    name: impl Fn(&T) -> String,
    layout: &HashMap<ComponentId, (Option<Uuid>, i32)>,
) {
    items.sort_by_key(|t| {
        (
            layout.get(&id(t)).map_or(i32::MAX, |(_, p)| *p),
            name(t).to_lowercase(),
        )
    });
}
