fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed=proto");

    let protos = [
        "sluice_probe.proto",
        "virtax/machine/machine.proto",
        "virtax/machine/model.proto",
        "virtax/cluster/access.proto",
        "virtax/cluster/storage.proto",
        "virtax/cluster/ingress.proto",
        "virtax/cluster/changes.proto",
        "virtax/cluster/cluster.proto",
        "virtax/cluster/hosted.proto",
        "virtax/init/init.proto",
        "virtax/init/guest.proto",
        "virtax/control/cluster.proto",
        "virtax/control/machine.proto",
        "virtax/control/point.proto",
        "virtax/control/disk.proto",
        "virtax/control/network.proto",
        "virtax/control/inside.proto",
        "virtax/control/fs.proto",
        "virtax/control/port.proto",
        "virtax/control/host.proto",
    ];

    let files = protox::compile(protos, ["proto"])?;

    tonic_prost_build::configure()
        .generate_default_stubs(true)
        .compile_fds(files)?;

    Ok(())
}
