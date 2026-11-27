fn main() -> Result<(), Box<dyn std::error::Error>> {
    // FROZEN contract (proto/README.md, 2026-11-11): the FUSE metadata/control
    // plane is protobuf/gRPC. Compile the shared proto in place; do not copy it.
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    let include = protoc_bin_vendored::include_path()?;
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile(
            &["../../proto/fuse/v1/fuse.proto"],
            &[std::path::Path::new("../../proto"), &include],
        )?;
    println!("cargo:rerun-if-changed=../../proto/fuse/v1/fuse.proto");
    Ok(())
}
