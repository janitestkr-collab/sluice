//! Generated protobuf and gRPC definitions compiled via pure-Rust `protox` + `tonic-prost-build`.

#[allow(clippy::all, dead_code, unused_imports, unused_qualifications)]
pub mod sluice {
    pub mod probe {
        tonic::include_proto!("sluice.probe");
    }
}

#[allow(clippy::all, dead_code, unused_imports, unused_qualifications)]
pub mod virtax {
    pub mod machine {
        tonic::include_proto!("virtax.machine");
    }

    pub mod cluster {
        tonic::include_proto!("virtax.cluster");
    }

    pub mod init {
        tonic::include_proto!("virtax.init");
    }

    pub mod control {
        pub mod cluster {
            tonic::include_proto!("virtax.control.cluster");
        }
        pub mod disk {
            tonic::include_proto!("virtax.control.disk");
        }
        pub mod fs {
            tonic::include_proto!("virtax.control.fs");
        }
        pub mod host {
            tonic::include_proto!("virtax.control.host");
        }
        pub mod inside {
            tonic::include_proto!("virtax.control.inside");
        }
        pub mod machine {
            tonic::include_proto!("virtax.control.machine");
        }
        pub mod network {
            tonic::include_proto!("virtax.control.network");
        }
        pub mod point {
            tonic::include_proto!("virtax.control.point");
        }
        pub mod port {
            tonic::include_proto!("virtax.control.port");
        }
    }
}
