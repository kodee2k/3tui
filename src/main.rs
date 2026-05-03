mod app;
mod consumer_transport;
mod identity_backup;
mod md_transport;
mod storage;
mod ui;

use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    let paths = storage::Paths::resolve()?;
    let data = storage::load(&paths)?;
    ui::run(paths, data).await
}
