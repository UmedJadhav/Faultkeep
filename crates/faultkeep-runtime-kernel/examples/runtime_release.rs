//! Minimal internal runtime example.

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use faultkeep_runtime_kernel::async_resource::File;
    use faultkeep_runtime_kernel::io_driver::FileOpenOptions;
    use faultkeep_runtime_kernel::runtime::{Runtime, RuntimeConfig, WorkClass};
    use std::time::{Duration, Instant};

    let runtime = Runtime::new(RuntimeConfig::default())?;
    runtime.dispatcher().dispatch(WorkClass::Mailbox, || {})?;

    let resources = runtime.resources();
    let path = std::env::temp_dir().join("faultkeep-runtime-example");
    runtime.block_on(async move {
        let file = File::open(
            &path,
            FileOpenOptions {
                read: true,
                write: true,
                append: false,
                truncate: true,
                create: true,
                create_new: false,
            },
            resources,
        )
        .await?;
        file.write(b"runtime ready".to_vec()).await?;
        std::fs::remove_file(path)?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })??;

    let report = runtime.shutdown(Instant::now() + Duration::from_secs(2));
    if !report.is_clean() {
        return Err(format!("runtime shutdown was incomplete: {report:?}").into());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("the integrated runtime example requires Linux");
}
