use super::*;
use crate::wireguard::egress;
use axum::Extension;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(list).post(create))
        .route("/{node}", get(status).patch(update))
        .route("/{node}/rotate", post(rotate))
        .route("/{node}/devices", post(register))
        .route("/{node}/devices/{device}", axum::routing::patch(edit))
        .route("/{node}/devices/{device}/rekey", post(rekey))
}

async fn list(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
) -> ApiResult<Vec<egress::Status>> {
    Ok(Json(
        database(state.store, move |db| db.wireguard_exits(&actor)).await?,
    ))
}

async fn status(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Path(node): Path<String>,
) -> ApiResult<egress::Status> {
    Ok(Json(
        database(state.store, move |db| db.wireguard_exit(&actor, &node)).await?,
    ))
}

async fn create(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Json(input): Json<egress::Create>,
) -> ApiResult<egress::Status> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_wireguard_exit(&actor, input)
        })
        .await?,
    ))
}

async fn update(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Path(node): Path<String>,
    Json(input): Json<egress::Update>,
) -> ApiResult<egress::Status> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_wireguard_exit(&actor, &node, input)
        })
        .await?,
    ))
}

async fn register(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Path(node): Path<String>,
    Json(input): Json<egress::Register>,
) -> ApiResult<egress::Status> {
    Ok(Json(
        database(state.store, move |db| {
            db.register_exit_device(&actor, &node, input)
        })
        .await?,
    ))
}

async fn edit(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Path((node, id)): Path<(String, String)>,
    Json(input): Json<egress::Edit>,
) -> ApiResult<egress::Status> {
    Ok(Json(
        database(state.store, move |db| {
            db.edit_exit_device(&actor, &node, &id, input)
        })
        .await?,
    ))
}

async fn rekey(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Path((node, id)): Path<(String, String)>,
    Json(input): Json<egress::Rekey>,
) -> ApiResult<egress::Status> {
    Ok(Json(
        database(state.store, move |db| {
            db.rekey_exit_device(&actor, &node, &id, input)
        })
        .await?,
    ))
}

async fn rotate(
    State(state): State<AppState>,
    Extension(actor): Extension<Actor>,
    Path(node): Path<String>,
    Json(input): Json<egress::Rotate>,
) -> ApiResult<egress::Status> {
    Ok(Json(
        database(state.store, move |db| db.rotate_exit(&actor, &node, input)).await?,
    ))
}
