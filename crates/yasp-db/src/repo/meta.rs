//! Small key/value facts about the instance (`meta` table).

use sea_orm::sea_query::OnConflict;
use sea_orm::{ConnectionTrait, EntityTrait, Set};

use crate::Result;
use crate::entity::meta;

/// Reads a value.
///
/// # Errors
/// Database errors.
pub async fn get<C: ConnectionTrait>(db: &C, key: &str) -> Result<Option<String>> {
    Ok(meta::Entity::find_by_id(key)
        .one(db)
        .await?
        .map(|m| m.value))
}

/// Writes a value.
///
/// # Errors
/// Database errors.
pub async fn set<C: ConnectionTrait>(db: &C, key: &str, value: &str) -> Result<()> {
    meta::Entity::insert(meta::ActiveModel {
        key: Set(key.to_owned()),
        value: Set(value.to_owned()),
    })
    .on_conflict(
        OnConflict::column(meta::Column::Key)
            .update_column(meta::Column::Value)
            .to_owned(),
    )
    .exec_without_returning(db)
    .await?;
    Ok(())
}
