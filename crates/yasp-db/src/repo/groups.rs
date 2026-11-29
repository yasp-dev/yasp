//! Component groups: headings on the status page that collect related components ("Europe",
//! "Core API"). A group shows the worst status of its members and can start collapsed;
//! a collapsed group opens by itself while one of its members has a problem.
//!
//! Order: groups and ungrouped components share one sequence of positions per page, so they
//! interleave freely (a component above a group, between two groups, or below them all). A
//! group's members follow the group's own position. [`arrange`] reads the sequence;
//! [`save_arrangement`] writes it.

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
    let next = next_position(db, page).await?;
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

/// Moves a group one place up (`-1`) or down (`1`) among the page's top-level entries
/// (other groups and ungrouped components).
///
/// # Errors
/// Database errors.
pub async fn shift<C: super::Db>(db: &C, page: PageId, id: Uuid, by: i32) -> Result<()> {
    let mut items = load_arrangement(db, page).await?;
    let Some(i) = items
        .iter()
        .position(|p| matches!(p, Placed::Group(g, _) if *g == id))
    else {
        return Err(Error::NotFound("group"));
    };
    let j = i
        .saturating_add_signed(isize::try_from(by).unwrap_or(0))
        .min(items.len() - 1);
    items.swap(i, j);
    save_arrangement(db, page, &items).await
}

/// The position after everything on `page`, for appending.
async fn next_position<C: ConnectionTrait>(db: &C, page: PageId) -> Result<i32> {
    let groups = list(db, page).await?.iter().map(|g| g.position).max();
    let comps = layout(db, page).await?.values().map(|(_, p)| *p).max();
    Ok(groups.max(comps).map_or(0, |p| p.saturating_add(1)))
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
    let position = next_position(db, page).await?;
    pc::Entity::insert(pc::ActiveModel {
        page_id: Set(page.uuid()),
        component_id: Set(component.uuid()),
        group_id: Set(group),
        position: Set(position),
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

/// Saves an arrangement given as group order plus components in order with their group
/// (`None`: ungrouped), as config import has it. Each group goes where its first member is;
/// groups without members go last, in `groups` order. Unknown groups are ignored.
///
/// # Errors
/// Database errors.
pub async fn save_layout<C: super::Db>(
    db: &C,
    page: PageId,
    groups: &[Uuid],
    components: &[(ComponentId, Option<Uuid>)],
) -> Result<()> {
    let known: std::collections::HashSet<Uuid> =
        list(db, page).await?.into_iter().map(|g| g.id).collect();
    let mut items: Vec<Placed> = Vec::new();
    for (c, group) in components {
        match group.filter(|g| known.contains(g)) {
            None => items.push(Placed::Component(*c)),
            Some(g) => {
                if let Some(Placed::Group(_, members)) = items
                    .iter_mut()
                    .find(|p| matches!(p, Placed::Group(x, _) if *x == g))
                {
                    members.push(*c);
                } else {
                    items.push(Placed::Group(g, vec![*c]));
                }
            }
        }
    }
    for g in groups.iter().filter(|g| known.contains(g)) {
        if !items
            .iter()
            .any(|p| matches!(p, Placed::Group(x, _) if x == g))
        {
            items.push(Placed::Group(*g, Vec::new()));
        }
    }
    save_arrangement(db, page, &items).await
}

/// One top-level entry of a page's arrangement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placed {
    /// An ungrouped component.
    Component(ComponentId),
    /// A group and its members, in order.
    Group(Uuid, Vec<ComponentId>),
}

/// The top-level order of a page: ungrouped components and groups, interleaved by position.
/// `components` are the page's components, already in [`sort_by_layout`] order (components
/// never arranged sort last, by name); every group appears, even without members.
#[must_use]
pub fn arrange(
    groups: &[Group],
    components: &[ComponentId],
    layout: &HashMap<ComponentId, (Option<Uuid>, i32)>,
) -> Vec<Placed> {
    let group_of = |c: &ComponentId| {
        layout
            .get(c)
            .and_then(|(g, _)| *g)
            .filter(|g| groups.iter().any(|x| x.id == *g))
    };
    // (position, order seen, entry)
    let mut keyed: Vec<(i32, usize, Placed)> = Vec::new();
    for (n, c) in components.iter().enumerate() {
        if group_of(c).is_none() {
            let pos = layout.get(c).map_or(i32::MAX, |(_, p)| *p);
            keyed.push((pos, n, Placed::Component(*c)));
        }
    }
    for g in groups {
        let members = components
            .iter()
            .filter(|c| group_of(c) == Some(g.id))
            .copied()
            .collect();
        keyed.push((g.position, usize::MAX, Placed::Group(g.id, members)));
    }
    keyed.sort_by_key(|(pos, n, _)| (*pos, *n));
    keyed.into_iter().map(|(_, _, p)| p).collect()
}

/// [`arrange`] for `page`, over the components it has rows for.
async fn load_arrangement<C: ConnectionTrait>(db: &C, page: PageId) -> Result<Vec<Placed>> {
    let groups = list(db, page).await?;
    let lay = layout(db, page).await?;
    let mut comps: Vec<(ComponentId, i32)> = lay.iter().map(|(c, (_, p))| (*c, *p)).collect();
    comps.sort_by_key(|(c, p)| (*p, c.uuid()));
    let ids: Vec<ComponentId> = comps.into_iter().map(|(c, _)| c).collect();
    Ok(arrange(&groups, &ids, &lay))
}

/// Saves a page's whole arrangement: positions are numbered in order, a group's members
/// right after the group. Groups not on `page` are ignored (their members become ungrouped).
///
/// # Errors
/// [`Error::NotFound`] for an unknown component, or database errors.
pub async fn save_arrangement<C: super::Db>(db: &C, page: PageId, items: &[Placed]) -> Result<()> {
    let txn = db.begin().await?;
    write_arrangement(&txn, page, items).await?;
    txn.commit().await?;
    Ok(())
}

/// [`save_arrangement`] without its own transaction (for migrations).
pub(crate) async fn write_arrangement<C: ConnectionTrait>(
    db: &C,
    page: PageId,
    items: &[Placed],
) -> Result<()> {
    use sea_orm::QuerySelect;
    // ids only: migrations call this, so it must not depend on later columns
    let known: std::collections::HashSet<Uuid> = g::Entity::find()
        .select_only()
        .column(g::Column::Id)
        .filter(g::Column::PageId.eq(page.uuid()))
        .into_tuple::<Uuid>()
        .all(db)
        .await?
        .into_iter()
        .collect();
    let mut n: i32 = 0;
    let mut next = || {
        n += 1;
        n - 1
    };
    for item in items {
        match item {
            Placed::Component(c) => upsert_row(db, page, *c, None, next()).await?,
            Placed::Group(g, members) => {
                let group = known.contains(g).then_some(*g);
                if let Some(g) = group {
                    g::Entity::update_many()
                        .col_expr(g::Column::Position, Expr::value(next()))
                        .filter(g::Column::Id.eq(g))
                        .exec(db)
                        .await?;
                }
                for c in members {
                    upsert_row(db, page, *c, group, next()).await?;
                }
            }
        }
    }
    Ok(())
}

async fn upsert_row<C: ConnectionTrait>(
    db: &C,
    page: PageId,
    component: ComponentId,
    group: Option<Uuid>,
    position: i32,
) -> Result<()> {
    pc::Entity::insert(pc::ActiveModel {
        page_id: Set(page.uuid()),
        component_id: Set(component.uuid()),
        group_id: Set(group),
        position: Set(position),
    })
    .on_conflict(
        OnConflict::columns([pc::Column::PageId, pc::Column::ComponentId])
            .update_columns([pc::Column::GroupId, pc::Column::Position])
            .to_owned(),
    )
    .exec_without_returning(db)
    .await
    .map_err(|e| match e.sql_err() {
        Some(sea_orm::SqlErr::ForeignKeyConstraintViolation(_)) => Error::NotFound("component"),
        _ => Error::Db(e),
    })?;
    Ok(())
}

/// Renumbers every page from the old order, where ungrouped components came first and groups
/// after them, into one shared sequence (migration `000010`). Pages look the same afterwards:
/// on the main page, components never arranged (formerly listed with the ungrouped ones, by
/// name) are placed there too. Reads only the columns it needs, so later schema changes can't
/// break it.
pub(crate) async fn renumber_legacy<C: ConnectionTrait>(db: &C) -> Result<()> {
    use crate::entity::{components as cm, pages as pg};
    use sea_orm::QuerySelect;
    let rows: Vec<(Uuid, Uuid, Option<Uuid>, i32)> = pc::Entity::find()
        .select_only()
        .columns([
            pc::Column::PageId,
            pc::Column::ComponentId,
            pc::Column::GroupId,
            pc::Column::Position,
        ])
        .into_tuple()
        .all(db)
        .await?;
    let all_groups: Vec<(Uuid, Uuid, i32)> = g::Entity::find()
        .select_only()
        .columns([g::Column::Id, g::Column::PageId, g::Column::Position])
        .into_tuple()
        .all(db)
        .await?;
    let pages: Vec<(Uuid, bool)> = pg::Entity::find()
        .select_only()
        .columns([pg::Column::Id, pg::Column::IsDefault])
        .into_tuple()
        .all(db)
        .await?;
    let mut names: Vec<(Uuid, String)> = cm::Entity::find()
        .select_only()
        .columns([cm::Column::Id, cm::Column::Name])
        .into_tuple()
        .all(db)
        .await?;
    names.sort_by_key(|(id, n)| (n.to_lowercase(), *id));
    for (page, is_default) in pages {
        let mut groups: Vec<(Uuid, i32)> = all_groups
            .iter()
            .filter(|(_, p, _)| *p == page)
            .map(|(id, _, pos)| (*id, *pos))
            .collect();
        groups.sort_by_key(|(id, pos)| (*pos, *id));
        let mut mine: Vec<(Uuid, Option<Uuid>, i32)> = rows
            .iter()
            .filter(|r| r.0 == page)
            .map(|r| (r.1, r.2, r.3))
            .collect();
        mine.sort_by_key(|(c, _, pos)| (*pos, *c));
        let in_group =
            |gid: &Option<Uuid>| gid.is_some_and(|gid| groups.iter().any(|(g, _)| *g == gid));
        let mut items: Vec<Placed> = mine
            .iter()
            .filter(|(_, gid, _)| !in_group(gid))
            .map(|(c, _, _)| Placed::Component(ComponentId::from(*c)))
            .collect();
        if is_default {
            items.extend(
                names
                    .iter()
                    .filter(|(id, _)| !mine.iter().any(|(c, _, _)| c == id))
                    .map(|(id, _)| Placed::Component(ComponentId::from(*id))),
            );
        }
        for (gid, _) in &groups {
            let members = mine
                .iter()
                .filter(|(_, g, _)| *g == Some(*gid))
                .map(|(c, _, _)| ComponentId::from(*c))
                .collect();
            items.push(Placed::Group(*gid, members));
        }
        if !items.is_empty() {
            write_arrangement(db, PageId::from(page), &items).await?;
        }
    }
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
